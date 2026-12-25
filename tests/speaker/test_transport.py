"""The listener on loopback, against a scripted peer. Nothing leaves the machine."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import ipaddress
import socket
import struct
import sys
import types
import typing

import pytest
from peer import config, keepalive_octets, open_octets, update_octets, update_via

from bgpspy.codec import message as wire
from bgpspy.speaker import Down, Listener, Received, StateChanged, transport
from bgpspy.speaker.session import Session, State

REJECTED = wire.encode(wire.Notification(6, 5))  # Cease, Connection Rejected


async def read_message(reader: asyncio.StreamReader) -> wire.Message:
    head = await asyncio.wait_for(reader.readexactly(19), 5)
    rest = await asyncio.wait_for(reader.readexactly(wire.decode_header(head).length - 19), 5)
    return wire.decode(head + rest)


async def establish(
    listener: Listener,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", listener.port)
    assert isinstance(await read_message(reader), wire.Open)
    writer.write(open_octets() + keepalive_octets())
    assert isinstance(await read_message(reader), wire.Keepalive)
    return reader, writer


async def test_a_peer_establishes_and_its_update_is_delivered() -> None:
    events: asyncio.Queue[object] = asyncio.Queue()
    async with Listener(config(), events.put_nowait, port=0) as listener:
        _, writer = await establish(listener)
        writer.write(update_octets())
        while not isinstance(event := await asyncio.wait_for(events.get(), 5), Received):
            pass
        assert len(event.update.nlri) == 1
        writer.close()
        while not isinstance(event := await asyncio.wait_for(events.get(), 5), Down):
            pass
        assert not event.sent


async def test_the_listener_tells_the_session_the_connection_addresses() -> None:
    events: asyncio.Queue[object] = asyncio.Queue()
    ours = (ipaddress.IPv4Interface("192.0.2.1/24"),)
    async with Listener(config(interfaces=ours), events.put_nowait, port=0) as listener:
        _, writer = await establish(listener)
        faults = []
        # Our end of this connection, then neither the peer's address nor on the subnet.
        for next_hop in ("127.0.0.1", "198.51.100.9"):
            writer.write(update_via(next_hop))
            while not isinstance(event := await asyncio.wait_for(events.get(), 5), Received):
                pass
            faults.append(event.next_hop_fault or "")
        assert "receiving speaker" in faults[0]
        assert "shared subnet" in faults[1]
        writer.close()


async def test_closing_the_listener_sends_cease() -> None:
    events: list[object] = []
    async with Listener(config(), events.append, port=0) as listener:
        reader, writer = await establish(listener)
        async with asyncio.timeout(5):
            while not any(isinstance(e, StateChanged) and e.new == "established" for e in events):
                await asyncio.sleep(0.01)
    assert await read_message(reader) == wire.Notification(6, 2)
    writer.close()


async def test_the_hold_timer_runs_on_a_silent_peer() -> None:
    async with Listener(config(), lambda _event: None, port=0) as listener:
        reader, writer = await asyncio.open_connection("127.0.0.1", listener.port)
        await read_message(reader)
        writer.write(open_octets(hold_time=3) + keepalive_octets())
        found = []
        async with asyncio.timeout(10):
            while not isinstance(message := await read_message(reader), wire.Notification):
                found.append(message)
        assert message.code == 4
        assert len(found) >= 2  # the first KEEPALIVE and at least one from the timer
        writer.close()


async def test_only_one_connection_at_a_time() -> None:
    async with Listener(config(), lambda _event: None, port=0) as listener:
        _, writer = await establish(listener)
        second, other = await asyncio.open_connection("127.0.0.1", listener.port)
        assert await asyncio.wait_for(second.read(), 5) == REJECTED
        other.close()
        writer.close()


async def test_a_source_that_is_not_allowed_is_closed() -> None:
    async with Listener(config(), lambda _e: None, port=0, allow_peer="192.0.2.9") as listener:
        reader, writer = await asyncio.open_connection("127.0.0.1", listener.port)
        assert await asyncio.wait_for(reader.read(), 5) == REJECTED
        writer.close()


@pytest.mark.parametrize("host", ["0.0.0.0", "localhost"])  # noqa: S104
def test_a_non_loopback_bind_needs_an_allowed_peer(host: str) -> None:
    with pytest.raises(ValueError, match="allow_peer"):
        Listener(config(), lambda _event: None, host=host)


async def connect_with_ttl(
    host: str, port: int, ttl: int | None
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """A peer sending with ``ttl``. With 255 it also refuses less, so it checks what we send."""
    if host == "::1":
        family, level = socket.AF_INET6, socket.IPPROTO_IPV6
        send, least = socket.IPV6_UNICAST_HOPS, 73  # IPV6_MINHOPCOUNT
    else:
        family, level = socket.AF_INET, socket.IPPROTO_IP
        send, least = socket.IP_TTL, 21  # IP_MINTTL
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        if ttl is not None:
            sock.setsockopt(level, send, ttl)
        if ttl == 255:
            sock.setsockopt(level, least, 255)
        await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock, (host, port)), 1)
    except BaseException:
        sock.close()
        raise
    return await asyncio.open_connection(sock=sock)


@pytest.mark.skipif(sys.platform != "linux", reason="GTSM is enforced on Linux only")
@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
async def test_gtsm(host: str) -> None:
    events: asyncio.Queue[object] = asyncio.Queue()
    async with Listener(config(), events.put_nowait, host=host, port=0, gtsm=True) as listener:
        for ttl in (None, 254):  # the system default, and one hop too many
            with pytest.raises(TimeoutError):
                await connect_with_ttl(host, listener.port, ttl)
        assert events.empty()

        reader, writer = await connect_with_ttl(host, listener.port, 255)
        assert isinstance(await read_message(reader), wire.Open)
        writer.write(open_octets() + keepalive_octets())
        assert isinstance(await read_message(reader), wire.Keepalive)
        while not events.empty():
            events.get_nowait()

        # The established connection checks too: nothing sent at 254 is delivered.
        sock = writer.get_extra_info("socket")
        level, send = (
            (socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS)
            if host == "::1"
            else (socket.IPPROTO_IP, socket.IP_TTL)
        )
        sock.setsockopt(level, send, 254)
        writer.write(update_octets())
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(events.get(), 0.5)
        sock.setsockopt(level, send, 255)  # TCP retransmits it
        assert isinstance(await asyncio.wait_for(events.get(), 10), Received)
        writer.close()


@pytest.mark.parametrize("platform", ["win32", "darwin"])
def test_gtsm_is_refused_where_it_is_not_enforced(
    monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    monkeypatch.setattr(sys, "platform", platform)
    with pytest.raises(ValueError, match="only on Linux"):
        Listener(config(), lambda _event: None, gtsm=True)


def test_gtsm_needs_an_address_to_bind(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(ValueError, match="localhost"):
        Listener(config(), lambda _e: None, host="localhost", allow_peer="127.0.0.1", gtsm=True)


@pytest.mark.parametrize(("host", "least"), [("127.0.0.1", 21), ("::1", 73)])
async def test_a_gtsm_option_the_kernel_refuses_is_an_error(
    monkeypatch: pytest.MonkeyPatch, host: str, least: int
) -> None:
    made: list[Refusing] = []

    class Refusing:
        def __init__(self, *_args: object) -> None:
            self.options: list[tuple[int, int]] = []
            self.closed = False
            made.append(self)

        def setsockopt(self, _level: int, option: int, value: int) -> None:
            self.options.append((option, value))
            if option == least:
                raise OSError("no such option")

        def close(self) -> None:
            self.closed = True

    # Only the module's view of ``socket``, so the event loop keeps the real one.
    fake = types.SimpleNamespace(**{**vars(socket), "socket": Refusing})
    monkeypatch.setattr(transport, "socket", fake)
    monkeypatch.setattr(sys, "platform", "linux")
    listener = Listener(config(), lambda _event: None, host=host, port=0, gtsm=True)
    with pytest.raises(OSError, match="no such option"):
        await listener.__aenter__()
    assert made[0].options[-1] == (least, 255)
    assert made[0].closed


async def test_a_failed_write_loses_no_event() -> None:
    class Broken:
        """Takes the OPEN, then fails as soon as anything more is written."""

        drains = 0

        def write(self, _data: bytes) -> None:
            pass

        def get_extra_info(self, _name: str) -> None:
            return None

        async def drain(self) -> None:
            self.drains += 1
            if self.drains > 1:
                raise ConnectionResetError

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

        @property
        def transport(self) -> types.SimpleNamespace:
            return types.SimpleNamespace(
                set_write_buffer_limits=lambda _high: None, get_write_buffer_size=lambda: 0
            )

    events: list[object] = []
    reader = asyncio.StreamReader()
    reader.feed_data(open_octets(version=5))
    session = Session(config())
    session.start()
    writer = typing.cast("asyncio.StreamWriter", Broken())
    await transport.serve_connection(session, reader, writer, events.append)
    (down,) = [e for e in events if isinstance(e, Down)]
    assert down.sent


async def test_a_rejected_capabilities_parameter_is_left_out_next_time() -> None:
    rejection = wire.encode(wire.Notification(2, 4))  # Unsupported Optional Parameter
    async with Listener(config(), lambda _event: None, port=0) as listener:
        parameters = []
        for answer in (rejection, open_octets(four_octet=False) + keepalive_octets(), rejection):
            reader, writer = await asyncio.open_connection("127.0.0.1", listener.port)
            opened = await read_message(reader)
            assert isinstance(opened, wire.Open)
            parameters.append(len(opened.parameters))
            writer.write(answer)
            writer.write_eof()
            await asyncio.wait_for(reader.read(), 5)
            writer.close()
            assert listener._task is not None
            await asyncio.wait_for(listener._task, 5)
        # Once without, and with it again on the connection after that.
        assert parameters == [1, 0, 1]


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux says what is unacknowledged")
async def test_unsent_counts_what_the_peer_has_not_taken() -> None:
    accepted: asyncio.Queue[asyncio.StreamWriter] = asyncio.Queue()
    server = await asyncio.start_server(lambda _r, w: accepted.put_nowait(w), "127.0.0.1", 0)
    with socket.socket() as peer:  # it never reads
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1)
        peer.connect(server.sockets[0].getsockname())
        writer = await asyncio.wait_for(accepted.get(), 5)
        writer.write(bytes(8192))
        await asyncio.sleep(0.2)
        assert writer.transport.get_write_buffer_size() == 0  # the kernel took it all
        assert transport._unsent(writer, 8192) > 0
        writer.transport.abort()
    server.close()


def windows_tcp_info(fileno: int) -> typing.Any:
    if sys.platform != "win32":  # also what tells mypy the rest is Windows only
        pytest.skip("Windows TCP statistics")
    found = transport._tcp_info(fileno)
    assert found is not None
    return found


@pytest.mark.skipif(sys.platform != "win32", reason="Windows TCP statistics")
@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
async def test_windows_counts_what_waits_with_nothing_in_flight(host: str) -> None:
    accepted: asyncio.Queue[asyncio.StreamWriter] = asyncio.Queue()
    server = await asyncio.start_server(lambda _r, w: accepted.put_nowait(w), host, 0)
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    with socket.socket(family) as peer:  # it never reads
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1000)
        peer.connect(server.sockets[0].getsockname()[:2])
        writer = await asyncio.wait_for(accepted.get(), 5)
        written = 0
        writer.write(bytes(19))
        written += 19
        await asyncio.sleep(0.5)
        assert transport._unsent(writer, written) == 0  # the peer's TCP took it
        for _ in range(100):  # more than the peer's window, a KEEPALIVE at a time
            writer.write(bytes(19))
            written += 19
            await asyncio.sleep(0.01)
        await asyncio.sleep(1)
        assert writer.transport.get_write_buffer_size() == 0  # the kernel took it all
        # The peer's own count of what its TCP took is the other side of ours.
        taken = windows_tcp_info(peer.fileno()).BytesIn
        unsent = transport._unsent(writer, written)
        ours = windows_tcp_info(writer.get_extra_info("socket").fileno())
        # Never less than what the peer has not taken. It can be more once the persist timer has
        # probed the window: see _unacknowledged.
        assert 0 < written - taken <= unsent <= written - taken + ours.BytesRetrans + 1
        assert ours.BytesInFlight < written - taken  # so that alone would not do
        writer.transport.abort()
    server.close()


@pytest.mark.parametrize(
    ("counts", "unacknowledged"),
    [
        ((100, 100, 0, 0, 5), 0),  # all sent and acknowledged
        ((100, 100, 0, 19, 500), 19),  # sent, not acknowledged
        ((100, 40, 0, 0, 12), 60),  # held back by a window too small for it
        ((100, 41, 2, 1, 0), 62),  # window probes: one retransmitted octet twice, one in flight
        ((100, 100, 19, 0, 65535), 0),  # counts that disagree do not outlast an open window
    ],
)
def test_the_octets_windows_has_not_had_acknowledged(
    counts: tuple[int, int, int, int, int], unacknowledged: int
) -> None:
    written, bytes_out, retransmitted, in_flight, send_window = counts
    found = transport._unacknowledged(
        written,
        bytes_out=bytes_out,
        retransmitted=retransmitted,
        in_flight=in_flight,
        send_window=send_window,
    )
    assert found == unacknowledged


async def keep_alive(writer: asyncio.StreamWriter, seconds: int) -> None:
    for _ in range(seconds):
        await asyncio.sleep(1)
        writer.write(keepalive_octets())


async def test_the_send_hold_timer_is_restarted_by_what_goes_out() -> None:
    events: list[object] = []
    settings = config(hold_time=3, send_hold_time=4)
    async with Listener(settings, events.append, port=0) as listener:
        reader, writer = await establish(listener)
        reading = asyncio.create_task(reader.read())
        await keep_alive(writer, 7)
        assert not [e for e in events if isinstance(e, Down)]
        reading.cancel()
        writer.close()


async def test_the_send_hold_timer_closes_a_connection_that_takes_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(transport, "_unsent", lambda _writer, _written: 1)
    events: asyncio.Queue[object] = asyncio.Queue()
    settings = config(hold_time=3, send_hold_time=4)
    async with Listener(settings, events.put_nowait, port=0) as listener:
        _, writer = await establish(listener)
        feeding = asyncio.create_task(keep_alive(writer, 8))
        async with asyncio.timeout(8):
            while not isinstance(event := await events.get(), Down):
                pass
        assert event.notification == wire.Notification(8, 0)
        assert event.sent
        feeding.cancel()
        writer.close()


async def receive(peer: socket.socket) -> wire.Message:
    """One message off a bare socket, reading nothing beyond it."""
    loop = asyncio.get_running_loop()
    octets, length = b"", 19
    while len(octets) < length:
        chunk = await asyncio.wait_for(loop.sock_recv(peer, length - len(octets)), 5)
        assert chunk
        octets += chunk
        if len(octets) == 19:
            length = wire.decode_header(octets).length
    return wire.decode(octets)


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Linux will not make a receive buffer small enough to fill in the time of a test",
)
async def test_a_peer_that_stops_reading_is_found_by_the_send_hold_timer() -> None:
    events: asyncio.Queue[object] = asyncio.Queue()
    settings = config(hold_time=3, send_hold_time=4)
    loop = asyncio.get_running_loop()
    async with Listener(settings, events.put_nowait, port=0) as listener:
        with socket.socket() as peer:
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64)
            peer.setblocking(False)
            await loop.sock_connect(peer, ("127.0.0.1", listener.port))
            assert isinstance(await receive(peer), wire.Open)
            await loop.sock_sendall(peer, open_octets() + keepalive_octets())
            assert isinstance(await receive(peer), wire.Keepalive)

            async def feed() -> None:  # and from here on reads nothing
                while True:
                    await asyncio.sleep(1)
                    await loop.sock_sendall(peer, keepalive_octets())

            feeding = asyncio.create_task(feed())
            try:
                async with asyncio.timeout(20):
                    while not isinstance(event := await events.get(), Down):
                        pass
            finally:
                feeding.cancel()
                with contextlib.suppress(asyncio.CancelledError, ConnectionError):
                    await feeding
            assert event.notification == wire.Notification(8, 0)
            assert event.sent

            async def drain() -> None:
                while await loop.sock_recv(peer, 4096):
                    pass

            with pytest.raises(ConnectionResetError):  # dropped, not left to drain
                await asyncio.wait_for(drain(), 5)


# ETIMEDOUT arrives as TimeoutError, which is also how the timers' wait ends.
@pytest.mark.parametrize("code", [errno.EHOSTUNREACH, errno.ETIMEDOUT])
async def test_any_socket_error_takes_the_session_down(code: int) -> None:
    class Unreachable(asyncio.StreamReader):
        reads = 0

        async def read(self, n: int = -1) -> bytes:
            self.reads += 1
            assert self.reads < 3, "a failed connection is being read again and again"
            raise OSError(code, "gone")

    async with Listener(config(), lambda _event: None, port=0) as listener:
        _, writer = await asyncio.open_connection("127.0.0.1", listener.port)
        events: list[object] = []
        session = Session(config())
        session.start()
        await transport.serve_connection(session, Unreachable(), writer, events.append)
    (down,) = [e for e in events if isinstance(e, Down)]
    assert down.reason == "connection closed"
    assert session.state is State.ACTIVE  # from OpenSent (RFC 4271 section 8.2.2)


def reset(port: int) -> None:
    """A connection that is reset at once, made without letting the event loop run."""
    with socket.create_connection(("127.0.0.1", port), 5) as peer:
        linger = struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)


async def test_a_connection_reset_before_it_is_accepted_does_not_stop_the_listener() -> None:
    errors: list[object] = []
    asyncio.get_running_loop().set_exception_handler(
        lambda _loop, context: errors.append(context.get("exception"))
    )
    async with Listener(config(), lambda _event: None, port=0) as listener:
        for _ in range(5):
            reset(listener.port)
        await asyncio.sleep(0.3)
        _, writer = await establish(listener)
        writer.close()
    # On Windows asyncio itself logs the OSError of each; nothing of ours may fail.
    assert all(isinstance(error, OSError) for error in errors)


async def test_a_connection_with_no_peer_address_is_dropped() -> None:
    class Gone:
        closed = False

        def get_extra_info(self, _name: str) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    events: list[object] = []
    gone = Gone()
    writer = typing.cast("asyncio.StreamWriter", gone)
    await Listener(config(), events.append)._connection(asyncio.StreamReader(), writer)
    assert gone.closed
    assert not events


@pytest.mark.parametrize("turns", range(5))
async def test_closing_as_a_connection_arrives_does_not_hang(turns: int) -> None:
    listener = Listener(config(), lambda _event: None, port=0)
    await listener.__aenter__()
    with socket.create_connection(("127.0.0.1", listener.port), 5):
        for _ in range(turns):  # to close at each stage of accepting it
            await asyncio.sleep(0)
        async with asyncio.timeout(5):
            await listener.__aexit__()


async def test_cancelling_serve_forever_ends_the_session_that_is_up() -> None:
    listener = Listener(config(), lambda _event: None, port=0)

    async def serve() -> None:
        async with listener:
            await listener.serve_forever()

    serving = asyncio.create_task(serve())
    async with asyncio.timeout(5):
        while not listener.port:
            await asyncio.sleep(0.01)
    reader, writer = await establish(listener)
    serving.cancel()
    done, _ = await asyncio.wait({serving}, timeout=5)
    writer_saw = await read_message(reader) if done else None
    writer.close()
    assert done, "the listener waited for the peer to leave"
    assert writer_saw == wire.Notification(6, 2)


async def test_serve_forever_ends_when_the_listener_is_closed() -> None:
    async with Listener(config(), lambda _event: None, port=0) as listener:
        serving = asyncio.create_task(listener.serve_forever())
        await asyncio.sleep(0)
    await asyncio.wait_for(serving, 5)


async def test_capability_fallback_is_only_for_the_address_that_rejected_them() -> None:
    rejection = wire.encode(wire.Notification(2, 4))  # Unsupported Optional Parameter
    async with Listener(config(), lambda _event: None, port=0) as listener:
        parameters = []
        for source in ("127.0.0.1", "127.0.0.2", "127.0.0.1"):
            try:
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", listener.port, local_addr=(source, 0)
                )
            except OSError:
                pytest.skip(f"no loopback address {source} here")
            opened = await read_message(reader)
            assert isinstance(opened, wire.Open)
            parameters.append(len(opened.parameters))
            if not parameters[1:]:
                writer.write(rejection)
            writer.write_eof()
            await asyncio.wait_for(reader.read(), 5)
            writer.close()
            assert listener._task is not None
            await asyncio.wait_for(listener._task, 5)
        # The other address gets them; the one that refused them still does not.
        assert parameters == [1, 1, 0]
