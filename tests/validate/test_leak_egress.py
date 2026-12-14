"""RFC 9234 section 5 egress procedure for the OTC attribute.

Provenance: the two numbered egress steps of RFC 9234 section 5 and its closing rule that once set
the attribute "MUST be preserved unchanged", read through rfclib on 2026-12-03 (no errata); role
values are Table 1. ``remote_role`` is what the neighbour the route goes to is to us.
"""

from __future__ import annotations

import pytest

from bgpspy.validate.leak import OtcEgress, otc_check_egress

PROVIDER, RS, RS_CLIENT, CUSTOMER, PEER = range(5)
LOCAL = 64496


def test_otc_check_egress() -> None:
    # Step 1: to a Customer, Peer or RS-Client with no OTC, the local AS is added.
    for role in (CUSTOMER, PEER, RS_CLIENT):
        assert otc_check_egress(role, LOCAL, None) == OtcEgress(True, LOCAL)
    # To a Provider or RS nothing is added: the route came from a Customer or is our own.
    for role in (PROVIDER, RS):
        assert otc_check_egress(role, LOCAL, None) == OtcEgress(True, None)
    # Step 2: a route that already has OTC must not go to a Provider, Peer or RS.
    for role in (PROVIDER, PEER, RS):
        refused = otc_check_egress(role, LOCAL, 64501)
        assert not refused.advertise
        assert refused.reason
    # To a Customer or RS-Client it goes with the value unchanged, never replaced by ours.
    for role in (CUSTOMER, RS_CLIENT):
        assert otc_check_egress(role, LOCAL, 64501) == OtcEgress(True, 64501)


def test_egress_refuses_unassigned_roles_and_bad_asns() -> None:
    with pytest.raises(ValueError, match="unassigned"):
        otc_check_egress(5, LOCAL, None)
    with pytest.raises(ValueError, match="local_asn"):
        otc_check_egress(CUSTOMER, -1, None)
    with pytest.raises(ValueError, match="otc"):
        otc_check_egress(CUSTOMER, LOCAL, 2**32)


@pytest.mark.parametrize("role", range(5))
@pytest.mark.parametrize("otc", [None, LOCAL, 64501])
def test_egress_agrees_with_pathattr(role: int, otc: int | None) -> None:
    roles = pytest.importorskip("bgpspy.codec.roles", reason="bgpspy.codec is a sibling checkout")
    theirs = roles.otc_egress(roles.Role(role), LOCAL, otc)
    ours = otc_check_egress(role, LOCAL, otc)
    assert (ours.advertise, ours.otc) == (theirs.advertise, theirs.otc)
