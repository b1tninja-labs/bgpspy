"""RFC 9234 section 5 ingress procedure for the OTC attribute.

Provenance: the three numbered ingress steps of RFC 9234 section 5, read through rfclib on
2026-12-03 (no errata); role values are Table 1. ``remote_role`` is what the neighbour is to us, as
in `bgpspy.validate.aspa.direction_from_role`. The differential test compares with bgpspy.codec's own
implementation, which is a second reading of the same section.
"""

from __future__ import annotations

import pytest

from bgpspy.validate.leak import OtcIngress, otc_check_ingress

PROVIDER, RS, RS_CLIENT, CUSTOMER, PEER = range(5)
REMOTE = 64500


def test_otc_check_ingress() -> None:
    # Step 1: OTC from a Customer or an RS-Client is a leak; without it the route is fine.
    for role in (CUSTOMER, RS_CLIENT):
        leak = otc_check_ingress(role, REMOTE, 64501)
        assert leak.ineligible
        assert leak.add_otc is None
        assert leak.reason
        assert otc_check_ingress(role, REMOTE, None) == OtcIngress(False)
    # Step 2: OTC from a Peer that is not the Peer's own AS is a leak; its own AS is fine.
    assert otc_check_ingress(PEER, REMOTE, 64501).ineligible
    assert otc_check_ingress(PEER, REMOTE, REMOTE) == OtcIngress(False)
    # Step 3: no OTC from a Provider, Peer or RS gets the remote AS added.
    for role in (PROVIDER, PEER, RS):
        assert otc_check_ingress(role, REMOTE, None) == OtcIngress(False, REMOTE)
    # An OTC already present from a Provider or RS is kept as it is (preserved unchanged).
    for role in (PROVIDER, RS):
        assert otc_check_ingress(role, REMOTE, 64501) == OtcIngress(False)


def test_ingress_refuses_unassigned_roles_and_bad_asns() -> None:
    with pytest.raises(ValueError, match="unassigned"):
        otc_check_ingress(5, REMOTE, None)
    with pytest.raises(ValueError, match="unassigned"):
        otc_check_ingress(-1, REMOTE, None)
    with pytest.raises(ValueError, match="remote_asn"):
        otc_check_ingress(PEER, 2**32, None)
    with pytest.raises(ValueError, match="otc"):
        otc_check_ingress(PEER, REMOTE, 2**32)


@pytest.mark.parametrize("role", range(5))
@pytest.mark.parametrize("otc", [None, REMOTE, 64501])
def test_ingress_agrees_with_pathattr(role: int, otc: int | None) -> None:
    roles = pytest.importorskip("bgpspy.codec.roles", reason="bgpspy.codec is a sibling checkout")
    theirs = roles.otc_ingress(roles.Role(role), REMOTE, otc)
    ours = otc_check_ingress(role, REMOTE, otc)
    assert (ours.ineligible, ours.add_otc) == (theirs.ineligible, theirs.add_otc)
