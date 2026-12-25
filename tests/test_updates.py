"""MRT and BMP map an UPDATE through one function, ``bgpspy.updates.update_events``.

The UPDATE is built from the layouts of RFC 4271 section 4.3 and RFC 4760 sections 3 and 4.
"""

from __future__ import annotations

import io
import ipaddress
import struct

import pytest

from bgpspy.bmp.events import route_monitoring_events
from bgpspy.bmp.header import decode_per_peer
from bgpspy.bmp.messages import decode_route_monitoring
from bgpspy.codec import message as wire
from bgpspy.codec.attribute import RawAttribute
from bgpspy.codec.nlri import MpReach, MpUnreach, Nlri
from bgpspy.feeds import mrt
from bgpspy.model import EventKind, Peer
from bgpspy.updates import update_events


def _attr(flags: int, code: int, value: bytes) -> bytes:
    return bytes([flags, code, len(value)]) + value


# MP_REACH_NLRI before MP_UNREACH_NLRI on the wire, so that the two orders can be told apart.
_REACH = struct.pack(">HBB", 2, 1, 16) + bytes([0x20, 1]) + bytes(14) + b"\x00"
_REACH += bytes([32, 0x20, 0x01, 0x0D, 0xB8])
_ATTRS = (
    _attr(0x40, 1, b"\x00")
    + _attr(0x40, 2, bytes([2, 1]) + struct.pack(">I", 64496))
    + _attr(0x80, 14, _REACH)
    + _attr(0x80, 15, struct.pack(">HB", 2, 1) + bytes([32, 0x20, 0x01, 0x0D, 0xB9]))
)
_BODY = struct.pack(">HH", 0, len(_ATTRS)) + _ATTRS
_UPDATE = b"\xff" * 16 + struct.pack(">HB", 19 + len(_BODY), 2) + _BODY


def test_mrt_and_bmp_share_one_update_mapping(monkeypatch) -> None:
    called: list[bool] = []

    def spy(update, **keywords):
        called.append(keywords["mp_in_wire_order"])
        return update_events(update, **keywords)

    monkeypatch.setattr("bgpspy.feeds.mrt.update_events", spy)
    monkeypatch.setattr("bgpspy.bmp.events.update_events", spy)

    body = struct.pack(">IIHH", 64496, 64497, 0, 1) + bytes([192, 0, 2, 85, 198, 51, 100, 4])
    body += _UPDATE
    record = struct.pack(">IHHI", 1_700_000_000, 16, 4, len(body)) + body
    from_mrt = list(mrt.events_from_stream(io.BytesIO(record), source="s"))

    header = decode_per_peer(
        struct.pack(
            ">BB8s16sI4sII",
            0,
            0,
            bytes(8),
            bytes(12) + bytes([192, 0, 2, 85]),
            64496,
            bytes([192, 0, 2, 9]),
            1_700_000_000,
            0,
        )
    )
    message = decode_route_monitoring(_UPDATE, header)
    from_bmp = list(route_monitoring_events(message, header, source="s"))

    assert called == [True, False]
    # The one difference in order: MRT keeps the wire order, BMP puts MP_UNREACH_NLRI first.
    assert [str(e.prefix) for e in from_mrt] == ["2001:db8::/32", "2001:db9::/32"]
    assert [str(e.prefix) for e in from_bmp] == ["2001:db9::/32", "2001:db8::/32"]
    assert [(e.kind, e.as_path) for e in from_mrt] == [
        (e.kind, e.as_path) for e in reversed(from_bmp)
    ]


# One UPDATE naming a route in two fields (RFC 4271 section 4.3, RFC 4760 section 3).
_V4 = ipaddress.IPv4Network("192.0.2.0/24")
_V6 = ipaddress.IPv6Network("2001:db8::/32")


def _events(update, *, mp_reach=None, mp_unreach=None, wire_order=True):
    peer = Peer(ipaddress.IPv4Address("192.0.2.85"), 64496)
    return list(
        update_events(
            update,
            time=None,
            source="s",
            peer=peer,
            four_octet_as=True,
            mp_reach=mp_reach,
            mp_unreach=mp_unreach,
            mp_in_wire_order=wire_order,
        )
    )


def _held(events, before=()):
    """The (prefix, path_id) routes held after applying ``events`` in order."""
    held = set(before)
    for event in events:
        route = (event.prefix, event.path_id)
        if event.kind is EventKind.ANNOUNCE:
            held.add(route)
        else:
            held.discard(route)
    return held


@pytest.mark.parametrize("wire_order", [True, False])
def test_a_prefix_in_withdrawn_routes_and_nlri_ends_announced(wire_order) -> None:
    events = _events(wire.Update(withdrawn=(_V4,), nlri=(_V4,)), wire_order=wire_order)
    assert [str(e.kind) for e in events] == ["withdraw", "announce"]
    assert _held(events) == _held(events, [(_V4, None)]) == {(_V4, None)}


def test_path_identifiers_are_different_routes() -> None:
    update = wire.Update(
        withdrawn=(_V4, _V4), withdrawn_path_ids=(1, 2), nlri=(_V4, _V4), nlri_path_ids=(2, 3)
    )
    events = _events(update)
    assert [(str(e.kind), e.path_id) for e in events] == [
        ("withdraw", 1),
        ("withdraw", 2),
        ("announce", 2),
        ("announce", 3),
    ]
    assert _held(events, [(_V4, 1), (_V4, 2)]) == {(_V4, 2), (_V4, 3)}


_REACH4 = MpReach(1, 1, bytes([192, 0, 2, 85]), (Nlri(_V4),), b"")
_UNREACH4 = MpUnreach(1, 1, (Nlri(_V4),), b"")
_REACH6 = MpReach(2, 1, ipaddress.IPv6Address("2001:db8::1").packed, (Nlri(_V6),), b"")
_UNREACH6 = MpUnreach(2, 1, (Nlri(_V6),), b"")
# Only the order of the type codes is read from these.
_CODE14 = RawAttribute(0x80, 14, b"")
_CODE15 = RawAttribute(0x80, 15, b"")


@pytest.mark.parametrize(
    ("update", "mp", "wire_order", "announced"),
    [
        (wire.Update(withdrawn=(_V4,), attributes=(_CODE14,)), {"mp_reach": _REACH4}, True, True),
        (wire.Update(withdrawn=(_V4,)), {"mp_reach": _REACH4}, False, True),
        (wire.Update(nlri=(_V4,), attributes=(_CODE15,)), {"mp_unreach": _UNREACH4}, True, False),
        (wire.Update(nlri=(_V4,)), {"mp_unreach": _UNREACH4}, False, False),
        (
            wire.Update(attributes=(_CODE14, _CODE15)),
            {"mp_reach": _REACH6, "mp_unreach": _UNREACH6},
            True,
            False,
        ),
        (
            wire.Update(attributes=(_CODE15, _CODE14)),
            {"mp_reach": _REACH6, "mp_unreach": _UNREACH6},
            True,
            True,
        ),
        (
            wire.Update(attributes=(_CODE14, _CODE15)),
            {"mp_reach": _REACH6, "mp_unreach": _UNREACH6},
            False,
            True,
        ),
    ],
)
def test_the_later_event_wins_where_rfc_4760_leaves_it_undefined(
    update, mp, wire_order, announced
) -> None:
    events = _events(update, wire_order=wire_order, **mp)
    assert sorted(str(e.kind) for e in events) == ["announce", "withdraw"]
    assert bool(_held(events)) is announced


def test_an_event_does_not_say_which_safi_a_route_is_of() -> None:
    multicast = MpUnreach(1, 2, (Nlri(_V4),), b"")
    unicast = wire.Update(nlri=(_V4,), attributes=(_CODE15,))
    events = _events(unicast, mp_unreach=multicast)
    assert events == _events(unicast, mp_unreach=_UNREACH4)
