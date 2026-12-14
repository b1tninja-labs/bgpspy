"""The listener on loopback, against a scripted peer. Nothing leaves the machine."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import sys
import types
import typing

import pytest
from pathattr import message as wire
from peer import config, keepalive_octets, open_octets, update_octets, update_via

from bgpspy import Down, Listener, Received, StateChanged, transport
from bgpspy.session import Session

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
        assert transport._unsent(writer) > 0
        writer.transport.abort()
    server.close()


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
    monkeypatch.setattr(transport, "_unsent", lambda _writer: 1)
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
