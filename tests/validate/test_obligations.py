"""`leak.check_path` against RFC 9234 sections 3.1, 4.2 and 5 (no errata on 2026-12-23).

``relationships[(a, b)]`` is what ``b`` is to ``a`` (Table 1 values). Paths are in wire order:
neighbour first, origin last. The AS numbers are documentation ones.
"""

from __future__ import annotations

import itertools

import pytest

from bgpspy.validate.leak import LeakState, check_path

PROVIDER, RS, RS_CLIENT, CUSTOMER, PEER = range(5)
ROLES = (PROVIDER, RS, RS_CLIENT, CUSTOMER, PEER)
ORIGIN, MID, NEAR, LOCAL, ELSEWHERE = 64496, 64497, 64498, 64499, 64510
LEAK, CLEAN, UNSURE = LeakState.LEAK, LeakState.NO_LEAK_EVIDENT, LeakState.CANNOT_TELL


def test_check_path() -> None:
    # MID learns from its Provider ORIGIN and sends to its other Provider NEAR.
    rel = {(MID, ORIGIN): PROVIDER, (MID, NEAR): PROVIDER}
    found = check_path([NEAR, MID, ORIGIN], rel)
    assert (found.state, found.suspects, found.path) == (LEAK, (MID,), (NEAR, MID, ORIGIN))
    # Up, across, down is what the rules allow, with prepending collapsed.
    good = {(ORIGIN, MID): PROVIDER, (MID, NEAR): PEER, (NEAR, LOCAL): CUSTOMER}
    fine = check_path([NEAR, NEAR, MID, ORIGIN, ORIGIN], good, local_asn=LOCAL)
    assert (fine.state, fine.path, fine.unknown_hops) == (CLEAN, (NEAR, MID, ORIGIN), ())
    # Nothing declared about a transit AS is not a clean bill.
    blind = check_path([NEAR, MID, ORIGIN], {})
    assert blind.state is UNSURE
    assert blind.unknown_hops == ((ORIGIN, MID), (MID, NEAR))


@pytest.mark.parametrize("sends_to", ROLES)
@pytest.mark.parametrize("learned_from", ROLES)
def test_each_pair_of_roles_at_a_transit_as(learned_from: int, sends_to: int) -> None:
    # Section 3.1: only Customer routes may go to a Provider, Peer or RS.
    rel = {(MID, ORIGIN): learned_from, (MID, NEAR): sends_to}
    leaks = learned_from != CUSTOMER and sends_to in (PROVIDER, PEER, RS)
    got = check_path([NEAR, MID, ORIGIN], rel)
    assert got.state is (LEAK if leaks else CLEAN)
    assert got.suspects == ((MID,) if leaks else ())


def test_either_direction_of_a_pair_will_do_and_they_must_correspond() -> None:
    reverse = {(ORIGIN, MID): CUSTOMER, (NEAR, MID): CUSTOMER}
    assert check_path([NEAR, MID, ORIGIN], reverse).state is LEAK
    both = {(ORIGIN, MID): RS, (MID, ORIGIN): RS_CLIENT}
    assert check_path([MID, ORIGIN], both).state is CLEAN
    with pytest.raises(ValueError, match="do not correspond"):
        check_path([MID, ORIGIN], {(ORIGIN, MID): PEER, (MID, ORIGIN): CUSTOMER})


def test_a_leak_across_unknown_hops_names_the_suspects() -> None:
    # ORIGIN sends down to MID, later NEAR sends up to LOCAL; the hop between is undeclared.
    rel = {(ORIGIN, MID): CUSTOMER, (NEAR, LOCAL): PROVIDER}
    got = check_path([NEAR, MID, ORIGIN], rel, local_asn=LOCAL)
    assert (got.state, got.suspects) == (LEAK, (MID, NEAR))
    assert got.unknown_hops == ((MID, NEAR),)


def test_no_role_on_the_unknown_hop_could_leak() -> None:
    # Up, unknown, down: every Role for the middle hop keeps the path valid.
    rel = {(ORIGIN, MID): PROVIDER, (NEAR, LOCAL): CUSTOMER}
    assert check_path([NEAR, MID, ORIGIN], rel, local_asn=LOCAL).state is CLEAN


@pytest.mark.parametrize("marked", [None, 0, 1, 2])
def test_verdicts_match_every_completion_of_the_unknown_hops(marked: int | None) -> None:
    # An oracle from sections 3.1 and 5: LEAK when every completion leaks, clean when none does.
    # ``marked`` is the hop sent by the AS that OTC names.
    chain = (64500, 64501, 64502, 64503)
    otc = None if marked is None else chain[marked]
    upward = (PROVIDER, PEER, RS)

    def leaks(hops: tuple[int, ...]) -> bool:
        pair = {PROVIDER: CUSTOMER, CUSTOMER: PROVIDER, RS: RS_CLIENT, RS_CLIENT: RS, PEER: PEER}
        by_roles = any(
            pair[before] != CUSTOMER and after in upward
            for before, after in itertools.pairwise(hops)
        )
        if marked is None:
            return by_roles
        later = any(role in upward for role in hops[marked + 1 :])
        return by_roles or later or hops[marked] in (PROVIDER, RS)

    for hops in itertools.product((None, *ROLES), repeat=len(chain) - 1):
        rel = {(chain[i], chain[i + 1]): role for i, role in enumerate(hops) if role is not None}
        choices: list[tuple[int, ...]] = [ROLES if role is None else (role,) for role in hops]
        if marked is not None and hops[marked] is None:
            choices[marked] = (RS_CLIENT, CUSTOMER, PEER)  # OTC is evidence: not up
        outcomes = {leaks(done) for done in itertools.product(*choices)}
        expected = UNSURE if len(outcomes) == 2 else (LEAK if True in outcomes else CLEAN)
        assert check_path(chain[::-1], rel, otc=otc).state is expected, hops


@pytest.mark.parametrize("neighbor_is", [CUSTOMER, RS_CLIENT])
def test_otc_ingress_step_1(neighbor_is: int) -> None:
    rel = {(LOCAL, NEAR): neighbor_is}
    for otc in (NEAR, ORIGIN, ELSEWHERE):
        assert check_path([NEAR, ORIGIN], rel, local_asn=LOCAL, otc=otc).state is LEAK
    assert check_path([NEAR], rel, local_asn=LOCAL).state is CLEAN


def test_otc_ingress_step_2() -> None:
    rel = {(LOCAL, NEAR): PEER}
    assert check_path([NEAR], rel, local_asn=LOCAL, otc=NEAR).state is CLEAN
    for otc in (ORIGIN, ELSEWHERE):
        assert check_path([NEAR, ORIGIN], rel, local_asn=LOCAL, otc=otc).state is LEAK


@pytest.mark.parametrize("neighbor_is", [PROVIDER, RS])
def test_otc_from_a_provider_or_rs_is_no_leak_at_this_hop(neighbor_is: int) -> None:
    rel = {(LOCAL, NEAR): neighbor_is, (NEAR, ORIGIN): CUSTOMER}
    got = check_path([NEAR, ORIGIN], rel, local_asn=LOCAL, otc=NEAR)
    assert got.state is CLEAN


@pytest.mark.parametrize("sends_to", [PROVIDER, PEER, RS])
def test_otc_egress_step_2_seen_hops_later(sends_to: int) -> None:
    # ORIGIN set OTC; MID, whose source Role is undeclared, then sent it up or across.
    rel = {(MID, NEAR): sends_to}
    got = check_path([NEAR, MID, ORIGIN], rel, otc=ORIGIN)
    assert (got.state, got.suspects) == (LEAK, (MID,))
    assert check_path([NEAR, MID, ORIGIN], rel).state is UNSURE


@pytest.mark.parametrize(("sends_to", "state"), [(PROVIDER, LEAK), (RS, LEAK), (PEER, CLEAN)])
def test_the_hop_of_the_otc_as_itself(sends_to: int, state: LeakState) -> None:
    # Egress step 1 adds OTC toward a Customer, Peer or RS-Client, never a Provider or RS.
    assert check_path([NEAR, MID], {(MID, NEAR): sends_to}, otc=MID).state is state


def test_otc_does_not_clear_undeclared_hops() -> None:
    assert check_path([NEAR, MID, ORIGIN], {}, otc=ORIGIN).state is UNSURE
    # Set by the neighbour: nothing says how the earlier hops went.
    assert check_path([NEAR, MID, ORIGIN], {}, otc=NEAR).state is UNSURE


def test_otc_from_an_as_outside_the_path() -> None:
    up = {(ORIGIN, NEAR): PROVIDER}
    assert check_path([NEAR, ORIGIN], up, otc=ELSEWHERE).state is UNSURE
    down = {(ORIGIN, NEAR): CUSTOMER}
    assert check_path([NEAR, ORIGIN], down, otc=ELSEWHERE).state is CLEAN


def test_otc_is_ignored_outside_unicast() -> None:
    rel = {(LOCAL, NEAR): CUSTOMER}
    for afi, safi in ((1, 2), (25, 70)):
        got = check_path([NEAR], rel, local_asn=LOCAL, otc=ORIGIN, afi=afi, safi=safi)
        assert got.state is CLEAN
    assert check_path([NEAR], rel, local_asn=LOCAL, otc=ORIGIN, afi=2).state is LEAK


def test_edges_and_refusals() -> None:
    assert check_path([], {}).state is UNSURE
    assert check_path([ORIGIN], {}).state is CLEAN
    with pytest.raises(ValueError, match="unassigned"):
        check_path([NEAR, ORIGIN], {(ORIGIN, NEAR): 5})
    with pytest.raises(ValueError, match="AS_PATH member"):
        check_path([2**32], {})
    with pytest.raises(ValueError, match="otc"):
        check_path([NEAR], {}, otc=-1)
    with pytest.raises(ValueError, match="local_asn"):
        check_path([NEAR], {}, local_asn=NEAR)
