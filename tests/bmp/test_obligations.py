"""Rows of ROADMAP.md whose pin is a behaviour of the whole library rather than of one decoder.

``replay.from_capture()`` re-reads a capture written in the format of ``bgpspy.bmp.store`` (a design of
this library). ``server.serve()`` is the listener of RFC 7854 section 3.2: the monitoring station is
the passive party, "No BMP message is ever sent from the monitoring station to the monitored
router", and section 3.3 says the router "MUST begin by sending an Initiation message". The
messages are hand-assembled from the common header of RFC 7854 section 4.1.
"""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import struct

import pytest

from bgpspy.bmp.header import BmpError, MsgType, PerPeerHeader
from bgpspy.bmp.messages import PeerSessions, PeerUp, session_is_internal
from bgpspy.bmp.replay import from_capture
from bgpspy.bmp.server import Admission, LimitError, Limits, serve
from bgpspy.bmp.store import CaptureError, CaptureRecord, write_capture
from bgpspy.codec import Action, Open, encode
from bgpspy.codec.aspath import AS_TRANS
from bgpspy.codec.message import OptionalParameter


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


async def test_serve_closes_an_idle_connection_and_releases_it_when_asked_to():
    admission = Admission(limits=Limits(max_per_address=1, max_connections=100))
    seen: list[int] = []
    dropped: asyncio.Queue[str] = asyncio.Queue()

    async def on_timeout(address):
        assert not admission._open  # released before the caller is told
        dropped.put_nowait(address)

    task, port = await listening(
        lambda _a, header, _b: seen.append(header.msg_type),
        admission=admission,
        idle_timeout=0.5,
        on_timeout=on_timeout,
    )
    # silent from the start, then silent after a message: the slot is free for the second one
    for sent in (b"", INIT):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(sent)
        await writer.drain()
        assert await ended(reader)
        assert await asyncio.wait_for(dropped.get(), 5) == "127.0.0.1"
        writer.close()
    assert seen == [MsgType.INITIATION]
    await stop(task)


async def test_serve_idle_timeout_is_restarted_by_octets_and_does_not_count_the_sink():
    seen: list[int] = []
    dropped: list[str] = []
    entered, done = asyncio.Event(), asyncio.Event()

    async def sink(_address, header, _body):
        seen.append(header.msg_type)
        if header.msg_type == MsgType.INITIATION:
            entered.set()
            await asyncio.sleep(1.5)  # longer than the timeout
        elif header.msg_type == MsgType.TERMINATION:
            done.set()

    task, port = await listening(sink, idle_timeout=1.0, on_timeout=dropped.append)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(INIT)
    await asyncio.wait_for(entered.wait(), 5)
    writer.write(msg(99))  # waits in the buffer until the sink returns
    await writer.drain()
    await asyncio.sleep(1.75)
    # one octet at a time: no message completes for longer than the timeout, yet it is not idle
    for octet in msg(98):
        writer.write(bytes([octet]))
        await writer.drain()
        await asyncio.sleep(0.25)
    writer.write(TERM)
    await asyncio.wait_for(done.wait(), 5)
    assert seen == [4, 99, 98, 5]
    assert dropped == []
    assert await ended(reader)
    writer.close()
    await stop(task)


async def test_serve_has_no_idle_timeout_unless_asked_and_refuses_a_bad_one():
    assert inspect.signature(serve).parameters["idle_timeout"].default is None
    for bad in (0, -1.0, float("nan")):
        with pytest.raises(ValueError, match="idle_timeout"):
            await serve("127.0.0.1", 0, lambda *_: None, idle_timeout=bad)


# ---- IBGP or EBGP from the Peer Up OPENs (RFC 7854 section 4.10, RFC 6793 section 4.1) -----


def _open(my_as: int, wide: int | None = None) -> bytes:
    params: tuple[OptionalParameter, ...] = ()
    if (
        wide is not None
    ):  # capabilities parameter (type 2) holding capability 65 (RFC 6793 section 3)
        params = (OptionalParameter(2, bytes([65, 4]) + wide.to_bytes(4, "big")),)
    return encode(Open(4, my_as, 90, ipaddress.IPv4Address("192.0.2.1"), params))


def _up(sent: bytes, received: bytes) -> PeerUp:
    return PeerUp(None, 179, 40000, sent, received, (), (), (), (), ())


def _peer(address: str = "192.0.2.9") -> PerPeerHeader:
    return PerPeerHeader(
        0,
        0,
        bytes(8),
        ipaddress.ip_address(address),
        65001,
        ipaddress.IPv4Address("192.0.2.9"),
        (0, 0),
    )


def _update_with_local_pref() -> bytes:
    def attr(flags: int, code: int, value: bytes) -> bytes:
        return bytes([flags, code, len(value)]) + value

    attrs = (
        attr(0x40, 1, b"\x00")
        + attr(0x40, 2, bytes([2, 1]) + struct.pack(">I", 65001))
        + attr(0x40, 3, bytes([192, 0, 2, 1]))
        + attr(0x40, 5, struct.pack(">I", 200))
    )
    body = struct.pack(">H", 0) + struct.pack(">H", len(attrs)) + attrs + bytes([24, 198, 51, 100])
    return b"\xff" * 16 + struct.pack(">HB", 19 + len(body), 2) + body


def test_internal_from_peer_up():
    pdu = _update_with_local_pref()
    ibgp = _up(_open(65001), _open(65001))
    ebgp = _up(_open(65001), _open(65002))
    assert session_is_internal(ibgp) is True
    assert session_is_internal(ebgp) is False

    sessions = PeerSessions()
    peer = _peer()
    # no Peer Up seen: the documented fallback keeps LOCAL_PREF
    assert sessions.internal(peer) is True
    assert sessions.decode_route_monitoring(pdu, peer).attributes.local_pref == 200

    # an EBGP session: RFC 7606 section 7.5 discards LOCAL_PREF from an external neighbor
    assert sessions.peer_up(peer, ebgp) is False
    got = sessions.decode_route_monitoring(pdu, peer)
    assert got.attributes.local_pref is None
    assert got.update.action is Action.ATTRIBUTE_DISCARD

    # an IBGP session keeps it; another peer is not touched by the first one's state
    other = _peer("192.0.2.10")
    sessions.peer_up(other, ibgp)
    assert sessions.decode_route_monitoring(pdu, other).attributes.local_pref == 200
    assert sessions.decode_route_monitoring(pdu, peer).attributes.local_pref is None


def test_internal_from_peer_up_four_octet_as():
    # the capability wins over My Autonomous System (RFC 6793 section 4.1)
    assert session_is_internal(_up(_open(AS_TRANS, 196618), _open(AS_TRANS, 196618))) is True
    # both speak AS_TRANS in the OPEN, but their real ASNs differ
    assert session_is_internal(_up(_open(AS_TRANS, 196618), _open(AS_TRANS, 196619))) is False
    # a NEW speaker facing an OLD one: capability on one side, a two-octet AS on the other
    assert session_is_internal(_up(_open(AS_TRANS, 196618), _open(64512))) is False
    assert session_is_internal(_up(_open(64512, 64512), _open(64512))) is True
    # the capability value, not My Autonomous System, decides when they disagree
    assert session_is_internal(_up(_open(64512, 196618), _open(64512))) is False
    # AS_TRANS without the capability names no AS: the answer is "unknown", not a guess
    assert session_is_internal(_up(_open(AS_TRANS), _open(AS_TRANS))) is None
    assert session_is_internal(_up(_open(65001), _open(AS_TRANS))) is None


def test_internal_from_peer_up_unknown_and_malformed():
    sessions = PeerSessions()
    peer = _peer()
    sessions.peer_up(peer, _up(_open(65001), _open(65002)))
    assert sessions.internal(peer) is False
    # a later Peer Up that cannot say drops the old answer rather than keeping a stale one
    assert sessions.peer_up(peer, _up(_open(AS_TRANS), _open(AS_TRANS))) is None
    assert sessions.internal(peer) is True
    with pytest.raises(BmpError):
        session_is_internal(_up(b"\x00" * 29, _open(65001)))
    # a non-OPEN where an OPEN belongs
    keepalive = b"\xff" * 16 + struct.pack(">HB", 19, 4)
    with pytest.raises(BmpError):
        session_is_internal(_up(keepalive, _open(65001)))


def test_internal_from_peer_up_peer_down_then_up():
    pdu = _update_with_local_pref()
    sessions = PeerSessions()
    peer = _peer()
    sessions.peer_up(peer, _up(_open(65001), _open(65002)))
    assert sessions.decode_route_monitoring(pdu, peer).attributes.local_pref is None
    sessions.peer_down(peer)  # state is forgotten: back to the fallback
    assert sessions.decode_route_monitoring(pdu, peer).attributes.local_pref == 200
    sessions.peer_down(peer)  # a second Peer Down is harmless
    # the session comes back as IBGP (reconfigured): the new OPENs apply
    sessions.peer_up(peer, _up(_open(65001), _open(65001)))
    assert sessions.decode_route_monitoring(pdu, peer).attributes.local_pref == 200
    # and back as EBGP again
    sessions.peer_down(peer)
    sessions.peer_up(peer, _up(_open(65001), _open(65003)))
    assert sessions.decode_route_monitoring(pdu, peer).attributes.local_pref is None
