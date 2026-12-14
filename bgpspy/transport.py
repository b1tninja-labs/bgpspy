"""asyncio TCP for a passive :class:`~bgpspy.session.Session`. It listens and never dials.

One :class:`Listener` serves one peer: a fresh :class:`~bgpspy.session.Session` per connection,
and a second connection while one is up is closed. It binds the loopback address unless told
otherwise, and a non-loopback bind requires ``allow_peer``, the one address accepted.

``gtsm=True`` is the Generalized TTL Security Mechanism (RFC 5082) for a directly connected
peer: the socket sends with TTL or Hop Limit 255 (section 3) and the kernel discards what arrives
with less (section 2.2). It is off by default (section 3), and it is refused anywhere but Linux.
The TTL of ICMP errors (section 3) is left to the kernel. TCP-AO (RFC 5925) is not implemented.

For the Send Hold Timer (RFC 9687) the session is told that octets have gone when asyncio holds
none of them and, on Linux and Windows, the peer's TCP has acknowledged them. Linux says how many
it has not (``SIOCOUTQ``). Windows says how many TCP has sent, retransmitted and in flight
(``SIO_TCP_INFO``, Windows 10 version 1703 on, no elevation), which the listener takes from what it
wrote. Elsewhere it is enough that the kernel took them, so a peer that stops reading is noticed
only once the kernel's send buffer is full, which KEEPALIVEs alone take a long time to do. On
expiry the connection is reset.

A peer that rejects the Capabilities parameter (RFC 5492 section 3) gets an OPEN without it on
the next connection from the same address.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import struct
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

if sys.platform == "linux":
    import fcntl
    import termios
elif sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

__all__ = ["DEFAULT_PORT", "Listener", "serve_connection"]

# BGP's own port, 179 (RFC 4271 section 8.2.1), needs privileges on most systems.
DEFAULT_PORT = 1790
# How long to wait for a write before reading again. The timers judge a peer that stays blocked.
DRAIN_WAIT = 1.0

# RFC 5082 sections 2.2 and 3: send 255, and from a directly connected peer accept nothing less.
GTSM_TTL = 255
# <linux/in.h> and <linux/in6.h>; Python's socket module exports neither. The numbers mean other
# options elsewhere (21 is IP_RECVTTL on Windows), so they are only ever set on Linux.
_IP_MINTTL = 21
_IPV6_MINHOPCOUNT = 73

if sys.platform == "win32":
    # _WSAIORW(IOC_VENDOR, 39) of <mstcpip.h>; Python's socket module does not export it.
    _SIO_TCP_INFO = 0xD8000027

    class _TcpInfo(ctypes.Structure):
        """TCP_INFO_v0 of <mstcpip.h>."""

        _fields_ = (
            ("State", ctypes.c_int),
            ("Mss", wintypes.ULONG),
            ("ConnectionTimeMs", ctypes.c_uint64),
            ("TimestampsEnabled", ctypes.c_ubyte),
            ("RttUs", wintypes.ULONG),
            ("MinRttUs", wintypes.ULONG),
            ("BytesInFlight", wintypes.ULONG),
            ("Cwnd", wintypes.ULONG),
            ("SndWnd", wintypes.ULONG),
            ("RcvWnd", wintypes.ULONG),
            ("RcvBuf", wintypes.ULONG),
            ("BytesOut", ctypes.c_uint64),
            ("BytesIn", ctypes.c_uint64),
            ("BytesReordered", wintypes.ULONG),
            ("BytesRetrans", wintypes.ULONG),
            ("FastRetrans", wintypes.ULONG),
            ("DupAcksIn", wintypes.ULONG),
            ("TimeoutEpisodes", wintypes.ULONG),
            ("SynRetrans", ctypes.c_ubyte),
        )

    _wsa_ioctl = ctypes.WinDLL("ws2_32").WSAIoctl
    _wsa_ioctl.restype = ctypes.c_int
    _wsa_ioctl.argtypes = (
        ctypes.c_size_t,  # SOCKET
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
        ctypes.c_void_p,
    )

    def _tcp_info(fileno: int) -> _TcpInfo | None:
        """What Windows says of the connection, None where it does not (before version 1703)."""
        version, info, returned = wintypes.DWORD(0), _TcpInfo(), wintypes.DWORD()
        failed = _wsa_ioctl(
            fileno,
            _SIO_TCP_INFO,
            ctypes.byref(version),
            ctypes.sizeof(version),
            ctypes.byref(info),
            ctypes.sizeof(info),
            ctypes.byref(returned),
            None,
            None,
        )
        return None if failed else info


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
    unreported = False  # written, and the session not yet told that it has gone
    written = 0  # every octet written to this connection, which nothing else writes to
    stuck = False  # the Send Hold Timer expired

    def report() -> None:
        nonlocal unreported
        if unreported and not _unsent(writer, written):
            unreported = False
            session.transmitted(loop.time())

    async def perform(outputs: list[Output]) -> None:
        # Everything is handed over before waiting on the peer, so a failed write loses no event.
        nonlocal unreported, written, stuck
        wrote = False
        for output in outputs:
            if isinstance(output, Send):
                writer.write(output.data)
                written += len(output.data)
                wrote = unreported = True
            elif not isinstance(output, Close):
                if isinstance(output, Down) and output.notification is not None:
                    stuck |= (
                        output.sent
                        and output.notification.code == ErrorCode.SEND_HOLD_TIMER_EXPIRED
                    )
                on_event(output)
        if wrote:
            # A peer that stops reading must not stop the reading and the timers.
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(writer.drain(), DRAIN_WAIT)
            report()

    try:
        writer.transport.set_write_buffer_limits(0)  # drain() waits until nothing is left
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
            report()
            # Timers run first, so a chatty peer cannot starve them.
            await perform(session.tick(loop.time()))
            if data:
                await perform(session.received(data, loop.time()))
            elif data is not None:
                await perform(session.connection_lost())
    except OSError:  # any socket error is TcpConnectionFails, TimeoutError among them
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
        if stuck:
            _reset_connection(writer)  # closing would wait for a peer that is not reading
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 5.0)
        except TimeoutError:
            writer.transport.abort()
        except OSError:
            pass


def _unsent(writer: asyncio.StreamWriter, written: int) -> int:
    """Octets written that have not gone, as far as this platform can tell.

    ``written`` is all that has been written to the connection.
    """
    count = writer.transport.get_write_buffer_size()
    if sys.platform == "linux":
        sock = writer.get_extra_info("socket")
        if sock is not None and sock.fileno() >= 0:
            # SIOCOUTQ, the same number as TIOCOUTQ: what TCP has not had acknowledged.
            queued = fcntl.ioctl(sock.fileno(), termios.TIOCOUTQ, bytes(4))
            count += int.from_bytes(queued, sys.byteorder)
    elif sys.platform == "win32":
        sock = writer.get_extra_info("socket")
        if sock is not None and sock.fileno() >= 0:
            info = _tcp_info(sock.fileno())
            if info is not None:
                # What asyncio still holds is part of ``written``, so it is not added again.
                return _unacknowledged(
                    written,
                    bytes_out=info.BytesOut,
                    retransmitted=info.BytesRetrans,
                    in_flight=info.BytesInFlight,
                    send_window=info.SndWnd,
                )
    return count


def _unacknowledged(
    written: int, *, bytes_out: int, retransmitted: int, in_flight: int, send_window: int
) -> int:
    """Octets of ``written`` the peer's TCP has not acknowledged, from the counts of TCP_INFO_v0.

    Octets in flight alone will not do: a peer that stops reading leaves nothing in flight and, the
    window being closed or too small for what is next, everything else waiting. ``bytes_out``
    counts retransmissions, window probes among them, so they are taken off.
    """
    waiting = written - (bytes_out - retransmitted)  # not sent even once
    if not in_flight and waiting <= send_window:
        # TCP does not sit on what fits an open window, so it has gone: should the two counts
        # ever disagree, this keeps the difference from ending a healthy session.
        return 0
    return max(waiting, 0) + in_flight


def _reset_connection(writer: asyncio.StreamWriter) -> None:
    """Drop the connection and whatever is queued on it (RFC 9687 section 4.3)."""
    sock = writer.get_extra_info("socket")
    if sock is not None:
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    writer.transport.abort()
    if sys.platform == "win32":
        # The proactor transport shuts the socket down before it closes it, which queues a FIN
        # behind what the peer is not reading. Closing first, now that abort() has cancelled what
        # was pending, is what resets. asyncio has no public way to do that.
        raw = getattr(writer.transport, "_sock", None)
        if raw is not None:
            raw.close()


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
        # Addresses whose next connection gets no Capabilities parameter (RFC 5492 section 3).
        self._without_capabilities: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()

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
        session = Session(self.config, omit_capabilities=source in self._without_capabilities)
        self._without_capabilities.discard(source)
        for output in session.start():
            if isinstance(output, StateChanged):
                self.on_event(output)
        with contextlib.suppress(asyncio.CancelledError):
            await serve_connection(session, reader, writer, self.on_event)
        if session.omit_capabilities:
            self._without_capabilities.add(source)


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
