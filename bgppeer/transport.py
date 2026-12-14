"""asyncio TCP for a passive :class:`~bgppeer.session.Session`. It listens and never dials.

One :class:`Listener` serves one peer: a fresh :class:`~bgppeer.session.Session` per connection,
and a second connection while one is up is closed. It binds the loopback address unless told
otherwise, and a non-loopback bind requires ``allow_peer``, the one address accepted.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
from collections.abc import Callable

from .session import (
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
        for output in outputs:
            if isinstance(output, Send):
                writer.write(output.data)
                # A peer that stops reading must not park the session for ever.
                await asyncio.wait_for(writer.drain(), WRITE_TIMEOUT)
            elif not isinstance(output, Close):
                on_event(output)

    try:
        await perform(session.connected(loop.time()))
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
    ) -> None:
        if allow_peer is None and not _is_loopback(host):
            raise ValueError("a non-loopback bind needs allow_peer")
        self.config = config
        self.on_event = on_event
        self.host = host
        self.port = port
        self.allow_peer = None if allow_peer is None else ipaddress.ip_address(allow_peer)
        self._server: asyncio.Server | None = None
        self._task: asyncio.Task[None] | None = None

    async def __aenter__(self) -> Listener:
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
            writer.close()
            return
        self._task = asyncio.current_task()
        session = Session(self.config)
        for output in session.start():
            if isinstance(output, StateChanged):
                self.on_event(output)
        with contextlib.suppress(asyncio.CancelledError):
            await serve_connection(session, reader, writer, self.on_event)


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False  # a name is not proof of loopback
