"""The listener on loopback, against a scripted peer. Nothing leaves the machine."""

from __future__ import annotations

import asyncio

import pytest
from pathattr import message as wire
from peer import config, keepalive_octets, open_octets, update_octets

from bgppeer import Down, Listener, Received, StateChanged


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
        assert await asyncio.wait_for(second.read(), 5) == b""
        other.close()
        writer.close()


async def test_a_source_that_is_not_allowed_is_closed() -> None:
    async with Listener(config(), lambda _e: None, port=0, allow_peer="192.0.2.9") as listener:
        reader, writer = await asyncio.open_connection("127.0.0.1", listener.port)
        assert await asyncio.wait_for(reader.read(), 5) == b""
        writer.close()


@pytest.mark.parametrize("host", ["0.0.0.0", "localhost"])  # noqa: S104
def test_a_non_loopback_bind_needs_an_allowed_peer(host: str) -> None:
    with pytest.raises(ValueError, match="allow_peer"):
        Listener(config(), lambda _event: None, host=host)
