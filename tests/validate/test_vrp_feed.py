"""The VRP feed: plain VRP records and the prefix records an RTR router holds feed `rov_state`.

Provenance: RFC 6811 section 2 gives the Valid, Invalid and NotFound definitions the expectations
come from (no errata, rfclib 2026-11-13). The RTR records are rtrkit's PayloadDb after IPv4 and
IPv6 Prefix PDUs are applied (RFC 8210 sections 5.6 and 5.7). rpkit's ``Vrp`` has the same three
fields as this package's; it cannot be imported on its own (rpkit needs its CMS dependency), so
the stand-in below is a class with exactly the attribute names rpkit's dataclass declares.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import pytest

from bgpspy.validate.origin import RovState, Vrp, rov_state, vrp_feed

rtrkit = pytest.importorskip(
    "rtrkit", reason="rtrkit is a sibling checkout: ../rtrkit (see pyproject pythonpath)"
)
payload = pytest.importorskip("rtrkit.payload")


@dataclass(frozen=True, slots=True)
class RpkitVrp:
    """The shape of rpkit.roa.Vrp: prefix, max_length, asn."""

    prefix: ipaddress.IPv4Network | ipaddress.IPv6Network
    max_length: int
    asn: int


def net(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(text)


def test_vrp_feed() -> None:
    # An rpkit-shaped record converts by field into this package's Vrp.
    converted = vrp_feed([RpkitVrp(net("192.0.2.0/24"), 26, 64496)])
    assert converted == (Vrp(net("192.0.2.0/24"), 26, 64496),)
    assert rov_state(net("192.0.2.0/25"), 64496, converted).state is RovState.VALID
    assert rov_state(net("192.0.2.0/27"), 64496, converted).state is RovState.INVALID  # too long
    assert rov_state(net("192.0.2.0/25"), 64497, converted).state is RovState.INVALID  # wrong AS
    assert rov_state(net("198.51.100.0/24"), 64496, converted).state is RovState.NOT_FOUND

    # The same record held twice is one VRP, in a deterministic order, across both families.
    own = Vrp(net("2001:db8::/32"), 48, 64500)
    mixed = vrp_feed([own, RpkitVrp(net("192.0.2.0/24"), 24, 64496), own])
    assert mixed == (Vrp(net("192.0.2.0/24"), 24, 64496), own)

    # An RTR router's payload: the IPv4 and IPv6 Prefix records it was told to believe.
    db = payload.PayloadDb()
    payload.apply_payload(
        db,
        [
            rtrkit.Ipv4Prefix(2, True, 24, 26, ipaddress.IPv4Address("192.0.2.0"), 64496),
            rtrkit.Ipv6Prefix(2, True, 32, 48, ipaddress.IPv6Address("2001:db8::"), 64500),
        ],
    )
    fed = vrp_feed(db)
    assert fed == (Vrp(net("192.0.2.0/24"), 26, 64496), own)
    assert rov_state(net("2001:db8:1::/48"), 64500, fed).state is RovState.VALID
    # A withdrawal leaves the router, and so the feed, without the record.
    payload.apply_payload(
        db, [rtrkit.Ipv4Prefix(2, False, 24, 26, ipaddress.IPv4Address("192.0.2.0"), 64496)]
    )
    assert vrp_feed(db) == (own,)
    assert rov_state(net("192.0.2.0/25"), 64496, vrp_feed(db)).state is RovState.NOT_FOUND


def test_vrp_feed_refuses_what_is_not_a_vrp() -> None:
    with pytest.raises(TypeError):
        vrp_feed([("192.0.2.0/24", 24, 64496)])
    with pytest.raises(ValueError, match="max length"):
        vrp_feed([RpkitVrp(net("192.0.2.0/24"), 16, 64496)])
