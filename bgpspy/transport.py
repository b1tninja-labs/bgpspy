"""asyncio TCP for a passive :class:`~bgpspy.session.Session`. It listens and never dials.

One :class:`Listener` serves one peer: a fresh :class:`~bgpspy.session.Session` per connection,
and a second connection while one is up is closed. It binds the loopback address unless told
otherwise, and a non-loopback bind requires ``allow_peer``, the one address accepted.

``gtsm=True`` is the Generalized TTL Security Mechanism (RFC 5082) for a directly connected
peer: the socket sends with TTL or Hop Limit 255 (section 3) and the kernel discards what arrives
with less (section 2.2). It is off by default (section 3), and it is refused anywhere but Linux.
The TTL of ICMP errors (section 3) is left to the kernel. TCP-AO (RFC 5925) is not implemented.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import sys
from collections.abc import Callable

from pathattr import message as wire
from pathattr.errors import ErrorCode

from .session import (
    CEASE_CONNECTION_REJECTED,
    Close,
    Down,
    Output,
    Received,
    Send,
    Session,
    SessionConfig,
    State,
    StateChanged,
)

__all__ = ["DEFAULT_PORT", "Listener", "serve_connection"]

# BGP's own port, 179 (RFC 4271 section 8.2.1), needs privileges on most systems.
DEFAULT_PORT = 1790
WRITE_TIMEOUT = 30.0

# RFC 5082 sections 2.2 and 3: send 255, and from a directly connected peer accept nothing less.
GTSM_TTL = 255
# <linux/in.h> and <linux/in6.h>; Python's socket module exports neither. The numbers mean other
# options elsewhere (21 is IP_RECVTTL on Windows), so they are only ever set on Linux.
_IP_MINTTL = 21
_IPV6_MINHOPCOUNT = 73

Handler = Callable[[Received | StateChanged | Down], None]


async def serve_connection(
    session: Session,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    on_event: Handler,
) -> None:
    """Drive ``session`` over one accepted connection until it ends.

    ``session`` must be in Active. Cancelling the task sends a Cease before closing.
    """
    loop = asyncio.get_running_loop()

    async def perform(outputs: list[Output]) -> None:
        # Everything is handed over before waiting on the peer, so a failed write loses no event.
        wrote = False
        for output in outputs:
            if isinstance(output, Send):
                writer.write(output.data)
                wrote = True
            elif not isinstance(output, Close):
                on_event(output)
        if wrote:
            # A peer that stops reading must not park the session for ever.
            await asyncio.wait_for(writer.drain(), WRITE_TIMEOUT)

    try:
        await perform(
            session.connected(
                loop.time(),
                local_address=_address(writer, "sockname"),
                peer_address=_address(writer, "peername"),
            )
        )
        while session.state not in (State.IDLE, State.ACTIVE):
            deadline = session.next_deadline()
            wait = None if deadline is None else max(0.0, deadline - loop.time())
            try:
                data: bytes | None = await asyncio.wait_for(reader.read(65536), wait)
            except TimeoutError:
                data = None
            # Timers run first, so a chatty peer cannot starve them.
            await perform(session.tick(loop.time()))
            if data:
                await perform(session.received(data, loop.time()))
            elif data is not None:
                await perform(session.connection_lost())
    except (ConnectionError, TimeoutError):
        for output in session.connection_lost():
            if isinstance(output, Down | StateChanged):
                on_event(output)
    except asyncio.CancelledError:
        for output in session.stop():
            if isinstance(output, Send):
                writer.write(output.data)
            elif not isinstance(output, Close):
                on_event(output)
        raise
    finally:
        writer.close()
        with contextlib.suppress(ConnectionError, TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), 5.0)


def _address(
    writer: asyncio.StreamWriter, name: str
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """One end's address of a TCP connection, None where the transport does not say."""
    found = writer.get_extra_info(name)
    return ipaddress.ip_address(found[0]) if isinstance(found, tuple) else None


class Listener:
    """Listen for one peer. Use as ``async with Listener(config, on_event) as listener:``."""

    def __init__(
        self,
        config: SessionConfig,
        on_event: Handler,
        *,
        host: str = "127.0.0.1",
        port: int = DEFAULT_PORT,
        allow_peer: str | None = None,
        gtsm: bool = False,
    ) -> None:
        if allow_peer is None and not _is_loopback(host):
            raise ValueError("a non-loopback bind needs allow_peer")
        if gtsm:
            if sys.platform != "linux":
                raise ValueError(f"bgpspy can enforce GTSM only on Linux, not on {sys.platform}")
            ipaddress.ip_address(host)  # one socket of a known family, so a name is refused
        self.gtsm = gtsm
        self.config = config
        self.on_event = on_event
        self.host = host
        self.port = port
        self.allow_peer = None if allow_peer is None else ipaddress.ip_address(allow_peer)
        self._server: asyncio.Server | None = None
        self._task: asyncio.Task[None] | None = None

    async def __aenter__(self) -> Listener:
        if self.gtsm:
            sock = _gtsm_socket(self.host, self.port)
            self._server = await asyncio.start_server(self._accept, sock=sock)
        else:
            self._server = await asyncio.start_server(self._accept, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._server is None:
            return
        self._server.close()
        if self._task is not None and not self._task.done():
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        await self._server.wait_closed()

    async def serve_forever(self) -> None:
        if self._server is None:
            raise RuntimeError("the listener is not open")
        await self._server.serve_forever()

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        source = ipaddress.ip_address(writer.get_extra_info("peername")[0])
        busy = self._task is not None and not self._task.done()
        if busy or (self.allow_peer is not None and source != self.allow_peer):
            # RFC 4486 section 4: say why before closing.
            rejected = wire.Notification(ErrorCode.CEASE, CEASE_CONNECTION_REJECTED)
            writer.write(wire.encode(rejected))
            writer.close()
            return
        self._task = asyncio.current_task()
        session = Session(self.config)
        for output in session.start():
            if isinstance(output, StateChanged):
                self.on_event(output)
        with contextlib.suppress(asyncio.CancelledError):
            await serve_connection(session, reader, writer, self.on_event)


def _gtsm_socket(host: str, port: int) -> socket.socket:
    """A bound socket with GTSM on, set before listen() so that the handshake is covered too.

    Accepted connections inherit both options. An option the kernel refuses raises ``OSError``.
    """
    if ipaddress.ip_address(host).version == 4:
        family, level = socket.AF_INET, socket.IPPROTO_IP
        send, least = socket.IP_TTL, _IP_MINTTL
    else:
        family, level = socket.AF_INET6, socket.IPPROTO_IPV6
        send, least = socket.IPV6_UNICAST_HOPS, _IPV6_MINHOPCOUNT
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(level, socket.IPV6_V6ONLY, 1)
        sock.setsockopt(level, send, GTSM_TTL)
        sock.setsockopt(level, least, GTSM_TTL)
        sock.bind((host, port))
    except OSError:
        sock.close()
        raise
    return sock


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False  # a name is not proof of loopback
