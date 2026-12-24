"""MRT and BMP map an UPDATE through one function, ``bgpspy.updates.update_events``.

The UPDATE is built from the layouts of RFC 4271 section 4.3 and RFC 4760 sections 3 and 4.
"""

from __future__ import annotations

import io
import struct

from bgpspy.bmp.events import route_monitoring_events
from bgpspy.bmp.header import decode_per_peer
from bgpspy.bmp.messages import decode_route_monitoring
from bgpspy.feeds import mrt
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
