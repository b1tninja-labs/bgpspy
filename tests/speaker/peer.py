"""The other side of a session, as octets. Addresses and AS numbers are documentation values."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from bgpspy.codec import message as wire
from bgpspy.codec.attribute import RawAttribute
from bgpspy.codec.limits import EXTENDED_MESSAGE_LENGTH
from bgpspy.codec.nlri import encode_prefix_list

from bgpspy.speaker import Down, Send, SessionConfig, StateChanged

LOCAL_AS = 64496
PEER_AS = 64497
LOCAL_ID = ipaddress.IPv4Address("192.0.2.1")
PEER_ID = ipaddress.IPv4Address("192.0.2.2")
PREFIX = ipaddress.IPv4Network("198.51.100.0/24")


def config(**overrides: object) -> SessionConfig:
    values: dict[str, object] = {"local_as": LOCAL_AS, "bgp_id": LOCAL_ID, "peer_as": PEER_AS}
    values.update(overrides)
    return SessionConfig(**values)  # type: ignore[arg-type]


def open_octets(
    my_as: int = PEER_AS,
    hold_time: int = 90,
    version: int = 4,
    four_octet: bool = True,
    bgp_id: ipaddress.IPv4Address = PEER_ID,
    roles: Sequence[bytes] = (),
) -> bytes:
    """An OPEN; ``roles`` is the value of each BGP Role capability (code 9) to include."""
    capabilities = bytes([65, 4]) + my_as.to_bytes(4, "big") if four_octet else b""
    capabilities += b"".join(bytes([9, len(value)]) + value for value in roles)
    parameters = (wire.OptionalParameter(2, capabilities),) if capabilities else ()
    short = my_as if my_as <= 0xFFFF else 23456
    return wire.encode(wire.Open(version, short, hold_time, bgp_id, parameters))


def keepalive_octets() -> bytes:
    return wire.encode(wire.Keepalive())


def update_octets(origin: int = 0) -> bytes:
    """One announced prefix. ``origin`` above 2 is a malformed ORIGIN (treat-as-withdraw)."""
    return announce(PREFIX, origin=origin)


def announce(*prefixes: ipaddress.IPv4Network, origin: int = 0) -> bytes:
    attributes = (*_path_attributes(origin), RawAttribute(0x40, 3, PEER_ID.packed))
    return wire.encode(wire.Update(attributes=attributes, nlri=prefixes))


def update_via(next_hop: str) -> bytes:
    """PREFIX with this NEXT_HOP."""
    hop = RawAttribute(0x40, 3, ipaddress.IPv4Address(next_hop).packed)
    return wire.encode(wire.Update(attributes=(*_path_attributes(0), hop), nlri=(PREFIX,)))


def mp_v6(type_code: int, third_group: int) -> bytes:
    """MP_REACH (14) or MP_UNREACH (15) of one IPv6 /48 inside the documentation prefix."""
    prefix = bytes([48]) + bytes.fromhex("20010db8") + third_group.to_bytes(2, "big")
    family = (2).to_bytes(2, "big") + bytes([1])
    if type_code == 15:
        return wire.encode(wire.Update(attributes=(RawAttribute(0x80, 15, family + prefix),)))
    next_hop = bytes.fromhex("20010db8") + bytes(11) + b"\x02"
    reach = family + bytes([len(next_hop)]) + next_hop + b"\x00" + prefix
    attributes = (*_path_attributes(0), RawAttribute(0x80, 14, reach))
    return wire.encode(wire.Update(attributes=attributes))


def _path_attributes(origin: int) -> tuple[RawAttribute, ...]:
    as_path = bytes([2, 1]) + PEER_AS.to_bytes(4, "big")
    return (RawAttribute(0x40, 1, bytes([origin])), RawAttribute(0x40, 2, as_path))


def sent(outputs: Sequence[object]) -> list[wire.Message]:
    return [wire.decode(o.data) for o in outputs if isinstance(o, Send)]


def downs(outputs: Sequence[object]) -> list[Down]:
    return [o for o in outputs if isinstance(o, Down)]


def states(outputs: Sequence[object]) -> list[str]:
    return [str(o.new) for o in outputs if isinstance(o, StateChanged)]


def capability(code: int, value: bytes) -> bytes:
    return bytes([code, len(value)]) + value


def families_open(*families: tuple[int, int], extra: bytes = b"", asn: int = PEER_AS) -> bytes:
    """An OPEN with the four-octet AS capability and a Multiprotocol capability per family."""
    value = capability(65, asn.to_bytes(4, "big")) + extra
    for afi, safi in families:
        value += capability(1, afi.to_bytes(2, "big") + bytes([0, safi]))
    return wire.encode(wire.Open(4, asn, 90, PEER_ID, (wire.OptionalParameter(2, value),)))


def mp_reach(
    prefix: str = "2001:db8:1::/48",
    next_hop: str = "2001:db8::2",
    afi: int = 2,
    nlri: bytes | None = None,
) -> RawAttribute:
    hop = ipaddress.ip_address(next_hop).packed
    if nlri is None:
        nlri = encode_prefix_list([ipaddress.ip_network(prefix)])
    value = afi.to_bytes(2, "big") + bytes([1, len(hop)]) + hop + b"\x00" + nlri
    return RawAttribute.build(14, value, optional=True, transitive=False)


def mp_unreach(prefix: str = "2001:db8:2::/48", afi: int = 2) -> RawAttribute:
    value = afi.to_bytes(2, "big") + b"\x01" + encode_prefix_list([ipaddress.ip_network(prefix)])
    return RawAttribute.build(15, value, optional=True, transitive=False)


def mp_update(
    *attributes: RawAttribute, nlri: tuple[ipaddress.IPv4Network, ...] = (), origin: int = 0
) -> bytes:
    """An UPDATE with ``attributes`` first, then ORIGIN, AS_PATH and NEXT_HOP."""
    base = (
        RawAttribute(0x40, 1, bytes([origin])),
        RawAttribute(0x40, 2, bytes([2, 1]) + PEER_AS.to_bytes(4, "big")),
        RawAttribute(0x40, 3, PEER_ID.packed),
    )
    update = wire.Update(attributes=attributes + base, nlri=nlri)
    return wire.encode(update, max_length=EXTENDED_MESSAGE_LENGTH)


# AS4_PATH naming the AS number behind AS_TRANS.
AS4_PATH = RawAttribute(0xC0, 17, bytes([2, 1]) + (65536).to_bytes(4, "big"))


def two_octet_as_path(*asns: int) -> bytes:
    """An AS_PATH of one AS_SEQUENCE with two-octet AS numbers."""
    return bytes([2, len(asns)]) + b"".join(asn.to_bytes(2, "big") for asn in asns)


def two_octet_update(*extra: RawAttribute) -> wire.Update:
    """PREFIX from a peer without four-octet AS numbers, AS_PATH 64497 AS_TRANS."""
    attributes = (
        RawAttribute(0x40, 1, b"\x00"),
        RawAttribute(0x40, 2, two_octet_as_path(PEER_AS, 23456)),
        RawAttribute(0x40, 3, PEER_ID.packed),
        *extra,
    )
    return wire.Update(attributes=attributes, nlri=(PREFIX,))
