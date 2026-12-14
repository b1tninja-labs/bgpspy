"""The other side of a session, as octets. Addresses and AS numbers are documentation values."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from pathattr import message as wire
from pathattr.attribute import RawAttribute

from bgpspy import Down, Send, SessionConfig, StateChanged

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


def mp_update(type_code: int, third_group: int) -> bytes:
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
