"""Rows of ROADMAP.md whose pin is a behaviour of the whole library rather than of one decoder.

``replay.from_capture()`` re-reads a capture written in the format of ``bgpspy.bmp.store`` (a design of
this library). ``server.serve()`` is the listener of RFC 7854 section 3.2: the monitoring station is
the passive party, "No BMP message is ever sent from the monitoring station to the monitored
router", and section 3.3 says the router "MUST begin by sending an Initiation message". The
messages are hand-assembled from the common header of RFC 7854 section 4.1.
"""

from __future__ import annotations

import asyncio
import struct

import pytest

from bgpspy.bmp.header import MsgType
from bgpspy.bmp.replay import from_capture
from bgpspy.bmp.server import Admission, LimitError, Limits, serve
from bgpspy.bmp.store import CaptureError, CaptureRecord, write_capture


def msg(kind: int, body: bytes = b"") -> bytes:
    return struct.pack(">BIB", 3, 6 + len(body), kind) + body


# Initiation body: one TLV, type 1 (sysDescr), length 3, "abc" (RFC 7854 section 4.4)
INIT = msg(MsgType.INITIATION, struct.pack(">HH", 1, 3) + b"abc")
TERM = msg(MsgType.TERMINATION, struct.pack(">HHH", 1, 2, 0))  # reason TLV, code 0


def test_from_capture(tmp_path):
    path = tmp_path / "session.bmpcap"
    records = [
        CaptureRecord(10, INIT),
        CaptureRecord(11, msg(99, b"xyz")),  # an unknown type is returned, section 4.1
        CaptureRecord(12, TERM),
    ]
    with path.open("wb") as out:
        write_capture(out, records)
    first = [(r.time, r.header.msg_type, r.body) for r in from_capture(path)]
    assert first == [(10, 4, INIT[6:]), (11, 99, b"xyz"), (12, 5, TERM[6:])]
    assert first == [
        (r.time, r.header.msg_type, r.body) for r in from_capture(path)
    ]  # deterministic

    # the session lifecycle of section 3.3 holds in replay: Initiation first
    with path.open("wb") as out:
        write_capture(out, [CaptureRecord(1, msg(MsgType.ROUTE_MONITORING))])
    with pytest.raises(LimitError) as info:
        list(from_capture(path))
    assert info.value.limit == "initiation-first"

    # nothing follows a Termination, and a damaged file is an error rather than a short replay
    with path.open("wb") as out:
        write_capture(out, [CaptureRecord(1, INIT), CaptureRecord(2, TERM), CaptureRecord(3, INIT)])
    with pytest.raises(LimitError) as closed:
        list(from_capture(path))
    assert closed.value.limit == "closed"
    path.write_bytes(path.read_bytes()[:-1])
    with pytest.raises(CaptureError, match="truncated"):
        list(from_capture(path))


async def listening(sink, **options):
    """Start serve() on an ephemeral loopback port and return (task, port)."""
    ports: asyncio.Queue[int] = asyncio.Queue()
    task = asyncio.create_task(
        serve("127.0.0.1", 0, sink, on_listening=ports.put_nowait, **options)
    )
    port = await asyncio.wait_for(ports.get(), 5)
    return task, port


async def ended(reader):
    """True when the station closed the connection: an end of stream, or a reset (a station that
    closes with unread octets in its buffer resets the connection on some systems)."""
    try:
        return await asyncio.wait_for(reader.read(), 5) == b""
    except ConnectionResetError:
        return True


async def stop(task):
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_serve():
    seen: list[tuple[str, int, bytes]] = []
    done = asyncio.Event()

    async def sink(address, header, body):
        seen.append((address, header.msg_type, body))
        if header.msg_type == MsgType.TERMINATION:
            done.set()

    task, port = await listening(sink)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    wire = INIT + msg(99, b"q") + TERM
    for i in range(0, len(wire), 5):  # split arbitrarily: TCP is a byte stream
        writer.write(wire[i : i + 5])
        await writer.drain()
    await asyncio.wait_for(done.wait(), 5)
    assert seen == [
        ("127.0.0.1", 4, INIT[6:]),
        ("127.0.0.1", 99, b"q"),
        ("127.0.0.1", 5, TERM[6:]),
    ]
    # the station never sends, and drops the connection after Termination (section 3.2)
    assert await asyncio.wait_for(reader.read(), 5) == b""
    writer.close()
    await stop(task)


async def test_serve_drops_a_session_that_breaks_the_rules_and_a_refused_address():
    seen: list[int] = []
    task, port = await listening(
        lambda _a, header, _b: seen.append(header.msg_type), limits=Limits(max_message_length=64)
    )
    # section 3.3: Initiation first, so a Route Monitoring first message ends the connection
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(msg(MsgType.ROUTE_MONITORING))
    await writer.drain()
    assert await ended(reader)
    writer.close()
    # a length over the limit is refused from the header alone
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(INIT)
    await writer.drain()
    for _ in range(500):  # wait for the Initiation to reach the sink
        if seen:
            break
        await asyncio.sleep(0.01)
    writer.write(struct.pack(">BIB", 3, 65, 0))
    await writer.drain()
    assert await ended(reader)
    writer.close()
    assert seen == [4]  # the Initiation was delivered, the oversized message and all after it not
    await stop(task)

    # an address outside the allow-list is closed before any message is read
    seen.clear()
    task, port = await listening(
        lambda _a, header, _b: seen.append(header.msg_type),
        admission=Admission(allow=["192.0.2.0/24"]),
    )
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(INIT)
    await writer.drain()
    assert await ended(reader)
    writer.close()
    assert seen == []
    await stop(task)


async def test_serve_releases_the_address_when_a_connection_ends():
    admission = Admission(limits=Limits(max_per_address=1, max_connections=100))
    done = asyncio.Event()
    task, port = await listening(
        lambda _a, h, _b: done.set() if h.msg_type == 5 else None, admission=admission
    )
    for _ in range(3):  # one at a time: each must be admitted again once the last has ended
        done.clear()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(INIT + TERM)
        await writer.drain()
        await asyncio.wait_for(done.wait(), 5)
        assert await asyncio.wait_for(reader.read(), 5) == b""
        writer.close()
        for _ in range(100):  # release runs in the handler's finally, just after the close
            if not admission._open:
                break
            await asyncio.sleep(0.01)
        assert not admission._open
    await stop(task)
