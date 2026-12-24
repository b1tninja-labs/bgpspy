"""Acceptance of the observe.record, visibility.announcers and leak.check_path rows.

For leak.check_path (RFC 9234 sections 3.1, 4.2 and 5, no errata on 2026-12-23):
``relationships[(a, b)]`` is what ``b`` is to ``a`` (Table 1 values). Paths are in wire order:
neighbour first, origin last. The AS numbers are documentation ones.
"""

from __future__ import annotations

import datetime
import ipaddress
import itertools
import json
import random

import pytest

from bgpspy.validate import event
from bgpspy.validate.leak import LeakState, check_path
from bgpspy.validate.observe import Observation, Source, Vantage, record
from bgpspy.validate.origin import IrrRoute, RovState, Vrp, check_origin
from bgpspy.validate.replay import Ending, Rules, fixture_loader, reevaluate
from bgpspy.validate.score import BANDS, confidence
from bgpspy.validate.visibility import Consultation, CoverageState, announcers

from .observed import NLRI, PREFIX, announce, at, message, source, vantage, withdraw

WINDOW = datetime.timedelta(minutes=10)


def test_record():
    # An unknown optional non-transitive attribute and a bad ORIGIN value: neither would survive a
    # decode and re-encode unchanged, and both must come back as received.
    wire = announce(64497, 64500, origin=9)
    src = Source(
        Vantage("route-views2", ipaddress.ip_address("2001:db8::1"), 4200000000),
        four_octet_as=False,
        add_path=frozenset({(2, 1), (1, 1)}),
    )
    seen = record(bytearray(wire), src, at(0.5))
    stored = seen.to_bytes()
    loaded = Observation.from_bytes(stored)
    assert loaded == seen
    assert loaded.update == wire
    assert loaded.source == src
    assert loaded.at == at(0.5)
    assert loaded.to_bytes() == stored
    assert stored.endswith(b"\n")
    assert stored.count(b"\n") == 1


def test_record_refuses_what_is_not_one_update():
    wire = announce(64500)
    keepalive = b"\xff" * 16 + b"\x00\x13\x04"
    for bad in (b"", wire[:-1], wire + b"\x00", keepalive, b"\x00" + wire[1:]):
        with pytest.raises(ValueError, match=r"BGP message|UPDATE"):
            record(bad, source(), at(0))
    with pytest.raises(ValueError, match="UTC"):
        record(wire, source(), datetime.datetime(2026, 1, 1))
    with pytest.raises(TypeError):
        record("ff", source(), at(0))


def test_stored_form_is_accepted_only_as_written():
    stored = record(announce(64500), source(), at(0)).to_bytes()
    document = json.loads(stored)
    variants = [
        stored[:-1],
        stored + b"\n",
        stored.replace(b'"peer_asn":', b'"peer_asn": '),
        json.dumps(dict(document, extra=1), sort_keys=True, separators=(",", ":")).encode() + b"\n",
        stored.replace(b"observation/1", b"observation/2"),
        stored.replace(b"ffff", b"FFFF", 1),
        stored.replace(b"+00:00", b"Z"),
        b"[" * 100000,
        b"not json\n",
        b"\xff\n",
    ]
    for variant in variants:
        with pytest.raises(ValueError, match="stored observation"):
            Observation.from_bytes(variant)


def test_announcers():
    one, two, three = vantage(1), vantage(2), vantage(3, "route-views2")
    complete = [Consultation(v, at(-60), at(10)) for v in (one, two)]
    observations = [
        record(announce(64497, 64500), source(1), at(1)),
        record(announce(64498, 64511, nlri=bytes([24, 203, 0, 113])), source(2), at(2)),
        record(announce(64499, 64501), source(3, "route-views2"), at(3)),
    ]

    answer = announcers(PREFIX, WINDOW, observations=observations, consulted=complete, until=at(10))
    # who was asked travels with the answer
    assert answer.consulted == {one, two}
    assert answer.collectors == {"rrc00"}
    assert answer.peers == {(one.peer_address, one.peer_asn), (two.peer_address, two.peer_asn)}
    # "not seen" (asked) differs from "not asked", even though the latter did announce it
    assert answer.asked(two)
    assert answer.state_of(two) is CoverageState.NOT_SEEN
    assert not answer.asked(three)
    assert answer.state_of(three) is CoverageState.UNKNOWN
    assert answer.state_of(one) is CoverageState.SEEN
    assert answer.origins == {64500}

    everyone = [*complete, Consultation(three, at(-60), at(10))]
    answer = announcers(PREFIX, WINDOW, observations=observations, consulted=everyone, until=at(10))
    assert answer.collectors == {"rrc00", "route-views2"}
    assert answer.origins == {64500, 64501}


def test_a_route_announced_before_the_window_is_still_there():
    observations = [record(announce(64500), source(), at(-30))]

    def ask(consultation, extra=()):
        return announcers(
            PREFIX,
            WINDOW,
            observations=[*observations, *extra],
            consulted=[consultation],
            until=at(10),
        ).coverage_state

    assert ask(Consultation(vantage(), at(-60), at(10))) is CoverageState.SEEN
    # withdrawn before the window
    gone = [record(withdraw(), source(), at(-20))]
    assert ask(Consultation(vantage(), at(-60), at(10)), gone) is CoverageState.NOT_SEEN
    # withdrawn inside the window: it was there when the window opened
    late = [record(withdraw(), source(), at(5))]
    assert ask(Consultation(vantage(), at(-60), at(10)), late) is CoverageState.SEEN
    # a gap between the announcement and the window: it cannot be carried over
    assert ask(Consultation(vantage(), at(-60), at(-10))) is CoverageState.UNKNOWN
    assert ask(Consultation(vantage(), at(5), at(10))) is CoverageState.UNKNOWN
    assert ask(Consultation(vantage())) is CoverageState.UNKNOWN


def test_what_counts_as_an_announcement():
    consulted = [Consultation(vantage(), at(-60), at(10))]

    def ask(prefix, *updates, src=None):
        return announcers(
            prefix,
            WINDOW,
            observations=[record(u, src or source(), at(i)) for i, u in enumerate(updates, 1)],
            consulted=consulted,
            until=at(10),
        )

    # the exact prefix only
    assert ask("192.0.2.0/25", announce(64500)).coverage_state is CoverageState.NOT_SEEN
    # an ORIGIN value outside 0..2 is treat-as-withdraw (RFC 7606 section 7.1)
    assert ask(PREFIX, announce(64500, origin=9)).coverage_state is CoverageState.NOT_SEEN
    # an UPDATE that cannot be read at all rules out "not seen"
    broken = message(nlri=bytes([33, 0, 0, 0, 0, 0]))
    answer = ask(PREFIX, broken)
    assert answer.coverage_state is CoverageState.UNKNOWN
    assert answer.vantages[0].unreadable == 1
    # IPv6 in MP_REACH_NLRI (RFC 4760 section 3)
    value = (
        b"\x00\x02\x01\x10"
        + ipaddress.ip_address("2001:db8::1").packed
        + b"\x00\x20\x20\x01\x0d\xb8"
    )
    path = b"\x40\x01\x01\x00\x40\x02\x06\x02\x01\x00\x00\xfb\xf4"
    reach = message(attributes=bytes([0x80, 14, len(value)]) + value + path)
    answer = ask("2001:db8::/32", reach)
    assert (answer.coverage_state, answer.origins) == (CoverageState.SEEN, {64500})
    # ADD-PATH: withdrawing one path leaves the other (RFC 7911 section 3)
    add_path = Source(vantage(), add_path=frozenset({(1, 1)}))
    first, second = b"\x00\x00\x00\x01" + NLRI, b"\x00\x00\x00\x02" + NLRI
    answer = announcers(
        PREFIX,
        WINDOW,
        observations=[
            record(announce(64500, nlri=first), add_path, at(-30)),
            record(announce(64501, nlri=second), add_path, at(-29)),
            record(withdraw(first), add_path, at(-28)),
        ],
        consulted=consulted,
        until=at(10),
    )
    assert answer.origins == {64501}


def test_announcers_refuses_an_ambiguous_question():
    consulted = [Consultation(vantage()), Consultation(vantage())]
    with pytest.raises(ValueError, match="twice"):
        announcers(PREFIX, WINDOW, observations=[], consulted=consulted, until=at(0))
    with pytest.raises(ValueError, match="host bits"):
        announcers("192.0.2.1/24", WINDOW, observations=[], consulted=[], until=at(0))
    with pytest.raises(ValueError, match="negative"):
        announcers(PREFIX, -WINDOW, observations=[], consulted=[], until=at(0))
    with pytest.raises(ValueError, match="together"):
        Consultation(vantage(), at(0))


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


ROUTE = ipaddress.ip_network(PREFIX)
VRPS = {
    RovState.VALID: [Vrp(ROUTE, 24, 64500)],
    RovState.NOT_FOUND: [],
    RovState.INVALID: [Vrp(ROUTE, 24, 64501)],
}


def test_confidence() -> None:
    rng = random.Random(6811)

    def irr_routes():
        sources = [f"DB{i}" for i in range(rng.randrange(5))]
        routes = [
            IrrRoute(s, ROUTE, rng.choice((64500, 64501))) for s in sources if rng.random() < 0.7
        ]
        return routes, sources

    pool = [
        Vantage(c, ipaddress.ip_address(f"198.51.100.{n}"), 64496 + n % 6)
        for c in ("rrc00", "rrc01")
        for n in range(1, 13)
    ]
    for _ in range(500):
        state = rng.choice(list(RovState))
        routes, sources = irr_routes()
        verdict = check_origin(ROUTE, 64500, VRPS[state], routes, sources)
        observers: list[Vantage] = []
        last = confidence(verdict, observers)
        assert (last.value, last.observers) == (0.0, 0)
        # monotone: each added observer, independent or not, never lowers it
        for added in rng.sample(pool, len(pool)):
            independent = added.peer_asn not in {o.peer_asn for o in observers}
            observers.append(added)
            now = confidence(verdict, observers)
            assert now.value >= last.value
            assert (now.value > last.value) is (independent and now.strength > 0)
            last = now
        # IRR data moves the strength inside the state's range and never the state
        assert last.rov is state is verdict.rov.state
        low, high = BANDS[state]
        assert low <= last.strength <= high

    observers = pool[:3]

    def value(state, *origins):
        routes = [IrrRoute(f"DB{i}", ROUTE, o) for i, o in enumerate(origins)]
        return confidence(check_origin(ROUTE, 64500, VRPS[state], routes), observers).value

    # every registry agreeing or disagreeing still leaves the three states in order
    worst_valid = value(RovState.VALID, 64501, 64501, 64501)
    assert worst_valid < value(RovState.NOT_FOUND, 64500, 64500, 64500)
    assert value(RovState.NOT_FOUND, 64501, 64501) < value(RovState.INVALID, 64500, 64500)
    assert value(RovState.NOT_FOUND, 64500) < value(RovState.NOT_FOUND)
    assert value(RovState.NOT_FOUND) < value(RovState.NOT_FOUND, 64501)
    # one vantage cannot reach a high score, however bad the route looks
    bad = check_origin(ROUTE, 64500, VRPS[RovState.INVALID], [IrrRoute("DB", ROUTE, 64501)])
    assert confidence(bad, pool[:1]).value == 0.5
    assert confidence(bad, [pool[0]] * 9).observers == 1
    assert confidence(bad, iter(pool * 100)).value <= 1.0
    with pytest.raises(TypeError):
        confidence(bad, [64500])  # type: ignore[list-item]


def test_emit() -> None:
    stored = record(announce(64500), source(), at(0)).to_bytes()
    inputs = {"observations": stored, "vrps": b"[]"}
    details: dict[str, event.Scalar] = {
        "prefix": PREFIX,
        "origin": 64500,
        "confidence": 0.5,
        "as_set": None,
    }
    made = event.emit("origin-invalid", event.Evidence(inputs, at(0), details), "warning")
    assert made.severity is event.Severity.WARNING
    document = json.loads(made.to_bytes())
    assert event.check_schema_version(document) == (1, 0)
    assert document["kind"] == "origin-invalid"
    assert document["severity"] == "warning"
    assert document["at"] == "2026-01-01T12:00:00.000000+00:00"
    assert document["details"] == details
    # the evidence replays: the bundle verifies against the same bytes and no others
    event.verify_bundle(document["evidence"], inputs)
    with pytest.raises(event.BundleError):
        event.verify_bundle(document["evidence"], dict(inputs, vrps=b"[1]"))
    # deterministic, whatever order the mappings were built in, and not tied to the caller's dicts
    again = event.Evidence(dict(reversed(inputs.items())), at(0), dict(reversed(details.items())))
    assert event.emit("origin-invalid", again, "warning").to_bytes() == made.to_bytes()
    before = made.to_bytes()
    details["origin"] = 0
    made.bundle["inputs"].clear()
    assert made.to_bytes() == before

    good = event.Evidence(inputs, at(0))
    naive = datetime.datetime(2026, 1, 1)
    for kind, evidence, severity in (
        ("Bad Kind", good, "info"),
        ("leak", good, "urgent"),
        ("leak", event.Evidence({}, at(0)), "info"),
        ("leak", event.Evidence(inputs, naive), "info"),
        ("leak", event.Evidence(inputs, at(0), {"x": float("nan")}), "info"),
    ):
        with pytest.raises(ValueError, match=r"kind|Severity|evidence|UTC|finite"):
            event.emit(kind, evidence, severity)
    not_evidence: tuple[object, ...] = (
        {},
        event.Evidence({"a": "text"}, at(0)),  # type: ignore[dict-item]
        event.Evidence(inputs, at(0), {"x": [1]}),  # type: ignore[dict-item]
    )
    for wrong in not_evidence:
        with pytest.raises(TypeError):
            event.emit("leak", wrong, "info")  # type: ignore[arg-type]


def test_reevaluate() -> None:
    other = bytes([24, 203, 0, 113])
    observations = [
        record(announce(64497, 64500), source(1), at(1)),
        record(announce(64497, 64509, nlri=other), source(1), at(2)),
        record(withdraw(other), source(1), at(3)),
        record(announce(64498, 64501), source(2), at(4)),
        record(announce(64498, 64502), source(2), at(20)),
    ]
    store = fixture_loader(b"".join(o.to_bytes() for o in observations))
    old = Rules([Vrp(ROUTE, 24, 64511)])

    first = reevaluate(store, old, at(0))
    assert [(r.origin, r.verdict.rov.state) for r in first] == [
        (64500, RovState.INVALID),
        (64509, RovState.NOT_FOUND),
        (64501, RovState.INVALID),
        (64502, RovState.INVALID),
    ]
    assert [r.ended_by for r in first] == [None, Ending.WITHDRAWN, Ending.REPLACED, None]
    assert [r.ended_at for r in first] == [None, at(3), at(20), None]
    # RFC 9324 section 4: the routes that were Invalid are still there to be judged by new data,
    # from the same store and with nothing asked of a peer
    new = Rules([Vrp(ROUTE, 24, 64500)], [IrrRoute("DB", ROUTE, 64500)], ["DB", "EMPTY"])
    second = reevaluate(store, new, at(0))
    assert [r.observation for r in second] == [r.observation for r in first]
    assert second[0].verdict.rov.state is RovState.VALID
    assert second[0].verdict.irr.status_of("DB") is not None
    assert second[0].verdict.irr.status_of("EMPTY") is not None
    assert reevaluate(store, old, at(0)) == first
    assert reevaluate(reversed(store), old, at(0)) == first

    # since: what was still held then stays, what had ended does not
    assert [r.origin for r in reevaluate(store, old, at(10))] == [64500, 64501, 64502]
    assert [r.origin for r in reevaluate(store, old, at(20))] == [64500, 64502]
    # a route announced and withdrawn at the same instant inside the window happened
    blink = [
        record(announce(64500), source(), at(5)),
        record(withdraw(), source(), at(5)),
    ]
    assert len(reevaluate(blink, old, at(5))) == 1
    assert reevaluate(blink, old, at(6)) == []

    # treat-as-withdraw (RFC 7606) ends a route; an unreadable UPDATE ends all of that peer's
    faulty = record(announce(64500, origin=9), source(1), at(30))
    assert reevaluate([*store, faulty], old, at(0))[0].ended_by is Ending.WITHDRAWN
    broken = record(message(nlri=bytes([33, 0, 0, 0, 0, 0])), source(1), at(30))
    after = reevaluate([*store, broken], old, at(0))
    assert after[0].ended_by is Ending.UNREADABLE
    assert after[-1].ended_at is None

    # an AS_SET keeps the RFC 6811 state, with the RFC 9774 finding beside it
    path = b"\x40\x01\x01\x00\x40\x02\x0c\x01\x01\x00\x00\xfb\xf0\x02\x01\x00\x00\xfb\xf4"
    hop = b"\x40\x03\x04\xc6\x33\x64\x01"
    with_set = record(message(attributes=path + hop, nlri=NLRI), source(), at(1))
    (judged,) = reevaluate([with_set], new, at(0))
    assert judged.verdict.rov.state is RovState.VALID
    assert judged.verdict.as_set is not None
    assert not judged.verdict.as_set.rov_may_be_valid

    with pytest.raises(ValueError, match="UTC"):
        reevaluate(store, old, datetime.datetime(2026, 1, 1))
