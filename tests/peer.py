"""The other side of a session, as octets. Addresses and AS numbers are documentation values."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from pathattr import message as wire
from pathattr.attribute import RawAttribute

from bgppeer import Down, Send, SessionConfig, StateChanged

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
    my_as: int = PEER_AS, hold_time: int = 90, version: int = 4, four_octet: bool = True
) -> bytes:
    parameters: tuple[wire.OptionalParameter, ...] = ()
    if four_octet:
        parameters = (wire.OptionalParameter(2, bytes([65, 4]) + my_as.to_bytes(4, "big")),)
    short = my_as if my_as <= 0xFFFF else 23456
    return wire.encode(wire.Open(version, short, hold_time, PEER_ID, parameters))


def keepalive_octets() -> bytes:
    return wire.encode(wire.Keepalive())


def update_octets(origin: int = 0) -> bytes:
    """One announced prefix. ``origin`` above 2 is a malformed ORIGIN (treat-as-withdraw)."""
    as_path = bytes([2, 1]) + PEER_AS.to_bytes(4, "big")
    attributes = (
        RawAttribute(0x40, 1, bytes([origin])),
        RawAttribute(0x40, 2, as_path),
        RawAttribute(0x40, 3, PEER_ID.packed),
    )
    return wire.encode(wire.Update(attributes=attributes, nlri=(PREFIX,)))


def sent(outputs: Sequence[object]) -> list[wire.Message]:
    return [wire.decode(o.data) for o in outputs if isinstance(o, Send)]


def downs(outputs: Sequence[object]) -> list[Down]:
    return [o for o in outputs if isinstance(o, Down)]


def states(outputs: Sequence[object]) -> list[str]:
    return [str(o.new) for o in outputs if isinstance(o, StateChanged)]
