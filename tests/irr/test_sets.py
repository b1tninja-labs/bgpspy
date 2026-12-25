"""Set expansion against the figures of RFC 2622 section 5 (read through rfclib 2026-11-13).

Vectors, each quoted from the RFC: Figure 10 (as-set objects), Figure 11 (as-set with
mbrs-by-ref), Figure 13 (route-set objects), the ``rs-bar`` of section 5.2 paragraphs 8 and 9
(``rs-foo^+`` and the two ranges), Figure 14 (route-set with mbrs-by-ref), Figure 15 (AS numbers
and as-sets in a route-set) over the route objects of Figure 8, and the RFC 4012 section 4.2
``mp-members`` example. Section 5.5 gives Figures 19 and 20 (rtr-set) and RFC 4012 section 4.6
``mp-members`` for IPv6 router addresses. Cycles, depth, missing sets and ambiguity have no published vector; those
tests state the policy in ``bgpspy.irr.sets``.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import random
import time
from collections.abc import AsyncIterator, Mapping
from datetime import timedelta

import pytest

from bgpspy.feeds.budget import Gate, policy
from bgpspy.irr import sets
from bgpspy.irr.client import SourcePolicy, WhoisError
from bgpspy.irr.names import parse_set_name
from bgpspy.irr.parser import parse
from bgpspy.irr.ranges import PrefixRange, apply_operator, parse_prefix_range
from bgpspy.irr.sets import (
    InverseQueries,
    ObjectStore,
    StoreError,
    WhoisStore,
    expand,
    report,
)


def store(text: str, source: str = "TEST") -> ObjectStore:
    return ObjectStore(parse(text, source))


def ranges(*texts: str) -> frozenset[PrefixRange]:
    return frozenset(parse_prefix_range(t) for t in texts)


def kinds(result) -> set[str]:
    return {issue.kind for issue in result.issues}


FIGURE_10 = """\
as-set: as-foo
members: AS1, AS2

as-set: as-bar
members: AS3, as-foo

as-set: as-empty
"""

FIGURE_11 = """\
as-set: as-foo
members: AS1, AS2
mbrs-by-ref: MNTR-ME

aut-num: AS3
member-of: as-foo
mnt-by: MNTR-ME

aut-num: AS4
member-of: as-foo
mnt-by: MNTR-OTHER
"""

FIGURE_13 = """\
route-set: rs-foo
members: 128.9.0.0/16, 128.9.0.0/24

route-set: rs-bar
members: 128.7.0.0/16, rs-foo
"""

FIGURE_14 = """\
route-set: rs-foo
mbrs-by-ref: MNTR-ME, MNTR-YOU

route-set: rs-bar
members: 128.7.0.0/16
mbrs-by-ref: MNTR-YOU

route: 128.9.0.0/16
origin: AS1
member-of: rs-foo
mnt-by: MNTR-ME

route: 128.8.0.0/16
origin: AS2
member-of: rs-foo, rs-bar
mnt-by: MNTR-YOU
"""


def test_figure_10_as_set_nesting():
    objects = store(FIGURE_10)
    assert expand("as-foo", objects).asns == {1, 2}
    bar = expand("as-bar", objects)
    assert bar.asns == {1, 2, 3}
    assert bar.complete
    assert bar.sets == ("AS-BAR", "AS-FOO")
    empty = expand("as-empty", objects)
    assert empty.asns == frozenset()
    assert empty.complete


def test_figure_11_mbrs_by_ref_admits_only_the_listed_maintainer():
    result = expand("as-foo", store(FIGURE_11))
    assert result.asns == {1, 2, 3}  # AS4 is not a member: MNTR-OTHER is not listed
    assert result.complete


def test_mbrs_by_ref_any_admits_every_referring_aut_num():
    text = FIGURE_11.replace("MNTR-ME\n\naut-num: AS3", "ANY\n\naut-num: AS3", 1)
    assert expand("as-foo", store(text)).asns == {1, 2, 3, 4}


def test_missing_mbrs_by_ref_means_members_only():
    text = FIGURE_11.replace("mbrs-by-ref: MNTR-ME\n", "")
    assert expand("as-foo", store(text)).asns == {1, 2}


def test_figure_13_route_set_nesting():
    objects = store(FIGURE_13)
    assert expand("rs-foo", objects).ranges == ranges("128.9.0.0/16", "128.9.0.0/24")
    assert expand("rs-bar", objects).ranges == ranges(
        "128.9.0.0/16", "128.9.0.0/24", "128.7.0.0/16"
    )


def test_section_5_2_range_operators_distribute_over_a_named_set():
    text = FIGURE_13 + "\nroute-set: rs-ops\nmembers: 5.0.0.0/8^+, 30.0.0.0/8^24-32, rs-foo^+\n"
    result = expand("rs-ops", store(text))
    assert result.ranges == ranges(
        "5.0.0.0/8^+", "30.0.0.0/8^24-32", "128.9.0.0/16^+", "128.9.0.0/24^+"
    )
    assert result.complete


def test_operator_on_a_set_member_with_its_own_operator_follows_section_2():
    text = (
        "route-set: rs-inner\nmembers: 128.9.0.0/16^20-24\n\n"
        "route-set: rs-outer\nmembers: rs-inner^22-28, rs-inner^18-19\n"
    )
    # {128.9.0.0/16^20-24}^22-28 == ^22-28 and ^18-19 deletes the member (RFC 2622 section 2).
    assert expand("rs-outer", store(text)).ranges == ranges("128.9.0.0/16^22-28")


def test_figure_14_mbrs_by_ref_on_route_sets():
    objects = store(FIGURE_14)
    assert expand("rs-foo", objects).ranges == ranges("128.8.0.0/16", "128.9.0.0/16")
    assert expand("rs-bar", objects).ranges == ranges("128.7.0.0/16", "128.8.0.0/16")


FIGURE_8 = """\
route: 128.9.0.0/16
origin: AS226

route: 128.99.0.0/16
origin: AS226

route: 128.8.0.0/16
origin: AS1

route: 128.8.0.0/16
origin: AS2
"""


def test_figure_15_as_numbers_and_as_sets_in_a_route_set():
    text = (
        FIGURE_8
        + "\nas-set: AS-FOO\nmembers: AS226\n\n"
        + "route-set: rs-special\nmembers: 128.9.0.0/16, AS1, AS2, AS-FOO\n"
    )
    result = expand("rs-special", store(text))
    # 128.9.0.0/16 listed; AS1 and AS2 originate 128.8.0.0/16; AS-FOO is AS226: 128.9/16 and 128.99/16.
    assert result.ranges == ranges("128.9.0.0/16", "128.8.0.0/16", "128.99.0.0/16")
    assert result.complete


def test_origin_member_with_operator_applies_it_to_the_routes():
    text = FIGURE_8 + "\nroute-set: rs-x\nmembers: AS1^-\n"
    assert expand("rs-x", store(text)).ranges == ranges("128.8.0.0/16^-")


def test_route6_objects_are_routes_of_their_origin():
    text = "route6: 2001:db8::/32\norigin: AS7\n\nroute-set: rs-v6\nmembers: AS7\n"
    assert expand("rs-v6", store(text)).ranges == ranges("2001:db8::/32")


def test_rfc_4012_mp_members_example_expands_both_families():
    text = (
        "route-set: rs-bar\nmembers: 10.0.0.0/8\n\n"
        "route-set:  rs-foo\nmp-members: rs-bar\nmp-members: 2001:0DB8::/32  # v6 member\n"
        "mp-members: 192.0.2.0/24   # v4 member\n"
    )
    assert expand("rs-foo", store(text)).ranges == ranges(
        "10.0.0.0/8", "2001:db8::/32", "192.0.2.0/24"
    )


def test_hierarchical_names_are_set_names_like_any_other():
    text = "as-set: AS1:AS-CUSTOMERS\nmembers: AS10\n\nas-set: as-top\nmembers: as1:as-customers\n"
    assert expand("AS-TOP", store(text)).asns == {10}


def test_names_are_case_insensitive():
    assert expand("AS-BAR", store(FIGURE_10)).asns == {1, 2, 3}


def test_as_set_cycle_terminates_and_is_reported_but_complete():
    text = "as-set: as-a\nmembers: AS1, as-b\n\nas-set: as-b\nmembers: AS2, as-a\n"
    result = expand("as-a", store(text))
    assert result.asns == {1, 2}
    assert "cycle" in kinds(result)
    assert result.complete  # a cycle does not lose members


def test_self_reference_is_a_cycle():
    result = expand("as-a", store("as-set: as-a\nmembers: AS1, as-a\n"))
    assert result.asns == {1}
    assert "cycle" in kinds(result)


def test_route_set_cycle_reaches_a_fixed_point_of_the_membership_equations():
    text = (
        "route-set: rs-a\nmembers: 10.0.0.0/8, rs-b^+\n\n"
        "route-set: rs-b\nmembers: 192.0.2.0/24, rs-a^-\n"
    )
    objects = store(text)
    rs_a = expand("rs-a", objects)
    rs_b = expand("rs-b", objects)
    assert "cycle" in kinds(rs_a)
    assert rs_a.complete
    # The result satisfies both equations exactly: it is the least solution, not a truncation.
    assert rs_a.ranges == ranges("10.0.0.0/8") | frozenset(apply_operator(rs_b.ranges, "^+"))
    assert rs_b.ranges == ranges("192.0.2.0/24") | frozenset(apply_operator(rs_a.ranges, "^-"))
    # The set is finite: every range is a more specific range of one of the two prefixes.
    assert {item.network.with_prefixlen for item in rs_a.ranges} == {"10.0.0.0/8", "192.0.2.0/24"}


def test_depth_bounds_the_nesting_and_marks_the_result_incomplete():
    text = "".join(f"as-set: as-{i}\nmembers: AS{i}, as-{i + 1}\n\n" for i in range(6))
    shallow = expand("as-0", store(text), depth=2)
    assert shallow.asns == {0, 1, 2}
    assert "depth" in kinds(shallow)
    assert not shallow.complete
    deep = expand("as-0", store(text + "as-set: as-6\nmembers: AS6\n"), depth=10)
    assert deep.asns == set(range(7))
    assert deep.complete


def test_depth_zero_opens_only_the_named_set():
    result = expand("as-bar", store(FIGURE_10), depth=0)
    assert result.asns == {3}
    assert not result.complete


def test_missing_set_is_reported_not_skipped():
    result = expand("as-x", store("as-set: as-x\nmembers: AS1, as-gone\n"))
    assert result.asns == {1}
    assert not result.complete
    assert [(i.kind, i.subject) for i in result.issues] == [("missing", "AS-GONE")]


def test_unknown_root_is_reported_missing():
    result = expand("as-nowhere", store(FIGURE_10))
    assert result.asns == frozenset()
    assert not result.complete


def test_unreadable_member_makes_the_result_incomplete():
    result = expand("as-x", store("as-set: as-x\nmembers: AS1, banana\n"))
    assert result.asns == {1}
    assert "unreadable" in kinds(result)
    assert not result.complete


def test_predefined_sets_are_never_expanded_and_are_reported():
    result = expand("as-x", store("as-set: as-x\nmembers: AS1, as-any\n"))
    assert result.asns == {1}
    assert "universe" in kinds(result)
    assert not result.complete
    routes = expand("rs-x", store("route-set: rs-x\nmembers: 10.0.0.0/8, rs-any, as-any\n"))
    assert routes.ranges == ranges("10.0.0.0/8")
    assert "universe" in kinds(routes)
    for name in ("as-any", "rs-any"):
        with pytest.raises(ValueError, match="predefined"):
            expand(name, store(""))


def test_two_definitions_are_unioned_and_reported_as_ambiguous():
    objects = ObjectStore(
        [
            *parse("as-set: as-x\nmembers: AS1\n", "RIPE"),
            *parse("as-set: as-x\nmembers: AS2\n", "RADB"),
        ]
    )
    result = expand("as-x", objects)
    assert result.asns == {1, 2}
    assert result.sources == ("RADB", "RIPE")
    (issue,) = [i for i in result.issues if i.kind == "ambiguous"]
    assert "RADB, RIPE" in issue.detail
    # review-F finding 4: the library does not choose, so the answer is not "the" answer.
    assert not result.complete


def test_peeras_names_need_a_peer():
    result = expand("as-x", store("as-set: as-x\nmembers: PeerAS:AS-Y\n"))
    assert "peeras" in kinds(result)
    assert not result.complete


def test_wrong_class_names_are_refused():
    with pytest.raises(ValueError, match=r"\w"):
        expand("fltr-x", store(""))
    with pytest.raises(ValueError, match=r"\w"):
        expand("prng-x", store(""))
    with pytest.raises(ValueError, match=r"\w"):
        expand("as-x", store(""), depth=-1)


def test_store_records_objects_it_could_not_read():
    objects = store("route: not-a-prefix\norigin: AS1\n\nas-set: as-ok\nmembers: AS1\n")
    assert len(objects.rejected) == 1
    assert objects.rejected[0][0] == "TEST"
    assert expand("as-ok", objects).asns == {1}


def test_as_set_inside_route_set_inherits_the_depth_budget():
    text = (
        FIGURE_8
        + "\nas-set: as-a\nmembers: as-b\n\nas-set: as-b\nmembers: AS226\n\n"
        + "route-set: rs-x\nmembers: as-a\n"
    )
    full = expand("rs-x", store(text), depth=2)
    assert full.ranges == ranges("128.9.0.0/16", "128.99.0.0/16")
    cut = expand("rs-x", store(text), depth=1)
    assert cut.ranges == frozenset()
    assert "depth" in kinds(cut)


def test_report_lists_every_issue_in_order():
    result = expand("as-x", store("as-set: as-x\nmembers: AS1, as-gone, as-any\n"))
    text = report(result)
    assert text.startswith("AS-X (as-set): INCOMPLETE\n")
    assert "AS numbers: 1\nAS1\n" in text
    lines = [
        line.split(":")[0] for line in text.splitlines() if line.startswith(("missing", "universe"))
    ]
    assert lines == [issue.kind for issue in result.issues]
    complete = report(expand("as-foo", store(FIGURE_10)))
    assert complete.startswith("AS-FOO (as-set): complete\n")


def test_expansion_is_independent_of_object_order():
    objects = parse(FIGURE_14, "TEST")
    forward = expand("rs-foo", ObjectStore(objects))
    backward = expand("rs-foo", ObjectStore(reversed(objects)))
    assert forward.ranges == backward.ranges


def test_name_parsing_round_trip_matches_store_keys():
    name = parse_set_name("rs-foo")
    assert ObjectStore(parse(FIGURE_13, "T")).set_views(name)
    assert ipaddress.ip_network("128.9.0.0/16")


def test_conflicting_definitions_make_the_expansion_incomplete():
    objects = ObjectStore(
        [
            *parse("as-set: as-x\nmembers: AS1\n", "RIPE"),
            *parse("as-set: as-x\nmembers: AS1, AS666\n", "LAX"),
            *parse("route-set: rs-y\nmembers: 10.0.0.0/8\n", "RIPE"),
            *parse("route-set: rs-y\nmembers: 11.0.0.0/8\n", "LAX"),
        ]
    )
    as_result = expand("as-x", objects)
    assert "ambiguous" in kinds(as_result)
    assert not as_result.complete
    route_result = expand("rs-y", objects)
    assert "ambiguous" in kinds(route_result)
    assert not route_result.complete


def test_unreadable_member_of_and_mnt_by_reach_the_expansion():
    text = (
        "as-set: as-x\nmbrs-by-ref: ANY\n\n"
        "aut-num: AS7\nmember-of: as-x, not a name!\nmnt-by: MNT-A\n\n"
        "route-set: rs-x\nmbrs-by-ref: ANY\n\n"
        "route: 10.0.0.0/8\norigin: AS7\nmember-of: rs-x, not a name!\n"
    )
    as_result = expand("as-x", store(text))
    assert 7 in as_result.asns
    assert "unreadable" in kinds(as_result)
    assert not as_result.complete
    route_result = expand("rs-x", store(text))
    assert "unreadable" in kinds(route_result)
    assert not route_result.complete


def test_unreadable_members_cost_linear_time():
    # review-F finding 3: 20 000 unreadable members of one as-set took 19.8 s.
    members = ",\n+ ".join(f"bad member {i}" for i in range(20000))
    objects = store(f"as-set: as-x\nmembers: {members}\n")
    started = time.perf_counter()
    result = expand("as-x", objects)
    elapsed = time.perf_counter() - started
    assert len([i for i in result.issues if i.kind == "unreadable"]) == 20000
    assert elapsed < 3.0


class _CountingStore:
    def __init__(self, inner: ObjectStore) -> None:
        self.inner = inner
        self.opens = 0
        self.route_lookups = 0

    def set_views(self, name):
        self.opens += 1
        return self.inner.set_views(name)

    def aut_nums_referring(self, name):
        return self.inner.aut_nums_referring(name)

    def routes_referring(self, name):
        return self.inner.routes_referring(name)

    def routes_originated_by(self, asn):
        self.route_lookups += 1
        return self.inner.routes_originated_by(asn)


def test_route_set_members_sharing_an_as_set_chain_open_it_once():
    # review-F finding 3: K as-sets reaching one chain of L as-sets cost K*L opens.
    k = length = 150
    parts = ["route-set: rs-root\nmembers: " + ", ".join(f"as-s{i}" for i in range(k))]
    parts += [f"as-set: as-s{i}\nmembers: as-c0" for i in range(k)]
    for j in range(length):
        tail = f", as-c{j + 1}" if j + 1 < length else ""
        parts.append(f"as-set: as-c{j}\nmembers: AS{j + 1}{tail}")
    parts.append("route: 10.0.0.0/8\norigin: AS5\n")
    counting = _CountingStore(store("\n\n".join(parts) + "\n"))
    result = expand("rs-root", counting, depth=10**6)
    assert result.ranges == ranges("10.0.0.0/8")
    assert result.complete
    assert counting.opens < 4 * (k + length)


def test_shared_walk_keeps_each_members_operator_and_depth():
    text = (
        "route: 10.0.0.0/8\norigin: AS1\n\n"
        "route: 20.0.0.0/8\norigin: AS2\n\n"
        "as-set: as-a\nmembers: AS1\n\n"
        "as-set: as-b\nmembers: AS2, as-deep\n\n"
        "as-set: as-deep\nmembers: AS3\n\n"
        "route: 30.0.0.0/8\norigin: AS3\n\n"
        "route-set: rs-x\nmembers: as-a^+, as-b^-\n"
    )
    full = expand("rs-x", store(text), depth=5)
    expected = set(apply_operator(ranges("10.0.0.0/8"), "^+")) | set(
        apply_operator(ranges("20.0.0.0/8", "30.0.0.0/8"), "^-")
    )
    assert full.ranges == frozenset(expected)
    cut = expand("rs-x", store(text), depth=1)
    assert ranges("30.0.0.0/8") & cut.ranges == frozenset()
    assert "depth" in kinds(cut)


def _chain(length: int) -> list[str]:
    parts = []
    for j in range(length):
        tail = f", as-c{j + 1}" if j + 1 < length else ""
        parts.append(f"as-set: as-c{j}\nmembers: AS{j + 1}{tail}")
    return parts


@pytest.mark.parametrize("own_entry", [False, True], ids=["same-member", "own-as-set"])
def test_route_sets_sharing_an_as_set_chain_open_it_once(own_entry):
    k = length = 150
    parts = ["route-set: rs-root\nmembers: " + ", ".join(f"rs-{i}" for i in range(k))]
    for i in range(k):
        parts.append(f"route-set: rs-{i}\nmembers: {f'as-s{i}' if own_entry else 'as-c0'}")
        parts.append(f"as-set: as-s{i}\nmembers: as-c0")
    parts += _chain(length)
    parts.append("route: 10.0.0.0/8\norigin: AS5\n")
    counting = _CountingStore(store("\n\n".join(parts) + "\n"))
    result = expand("rs-root", counting, depth=10**6)
    assert result.ranges == ranges("10.0.0.0/8")
    assert result.complete
    assert counting.opens <= 1 + k + (k if own_entry else 0) + length
    assert counting.route_lookups == length


def test_route_sets_naming_the_same_as_set_traverse_it_once(monkeypatch):
    k = length = 100
    parts = ["route-set: rs-root\nmembers: " + ", ".join(f"rs-{i}" for i in range(k))]
    parts += [f"route-set: rs-{i}\nmembers: as-c0^+" for i in range(k)]
    parts += _chain(length)
    walks = []
    real = sets._expand_as
    monkeypatch.setattr(sets, "_expand_as", lambda *args: walks.append(args) or real(*args))
    expand("rs-root", store("\n\n".join(parts) + "\n"), depth=10**6)
    assert len(walks) == 1


def _unshared_routes(root, under, depth):
    """Route-set expansion with one as-set walk per route-set and group, and nothing kept."""
    walk = sets._Walk(under, "route-set", depth)
    walk.run([root])
    children, result = {}, {}
    for key, views in walk.views.items():
        here, below, pending = set(), [], {}
        for view in views:
            for member in view.members:
                if member.kind == "prefix" and member.range is not None:
                    here.add(member.range)
                elif member.kind == "asn" and member.asn is not None:
                    here |= sets._operate(sets._routes_of(under, [member.asn]), member.operator)
                elif member.kind == "as-set" and member.name is not None:
                    if member.name.any:
                        walk.issue(
                            "universe", member.name.canonical, "predefined set (section 5.3)"
                        )
                        continue
                    group = (depth - walk.level[key] - 1, member.operator)
                    pending.setdefault(group, []).append(member.name)
                elif (
                    member.kind == "route-set"
                    and member.name is not None
                    and member.name.canonical in walk.level
                ):
                    below.append((member.name.canonical, member.operator))
            for route in under.routes_referring(walk.names[key]):
                for entry in route.issues:
                    walk.issue("unreadable", str(route.prefix), f"{entry.text!r}: {entry.reason}")
                if view.ref_any or set(route.mnt_by) & set(view.mbrs_by_ref):
                    length = route.prefix.prefixlen
                    here.add(PrefixRange(route.prefix, length, length))
        for (remaining, operator), roots in pending.items():
            asns, inner = sets._expand_as(roots, under, remaining)
            for item in inner.issues:
                walk.issue(item.kind, item.subject, item.detail)
            here |= sets._operate(sets._routes_of(under, asns), operator)
        result[key], children[key] = here, below
    changed = True
    while changed:
        changed = False
        for key, below in children.items():
            for child, operator in below:
                if child not in result:
                    continue
                gained = sets._operate(result[child], operator) - result[key]
                if gained:
                    result[key] |= gained
                    changed = True
    walk.report_cycles()
    return result.get(root.canonical, set()), walk


def _random_graph(rng: random.Random) -> str:
    """Route-sets over a few as-sets: cycles, missing and predefined sets, operators, two copies."""
    operators = ["", "", "", "^+", "^-", "^24", "^16-24"]
    route_sets = [f"rs-{i}" for i in range(rng.randint(2, 7))]
    as_sets = [f"as-{i}" for i in range(rng.randint(1, 7))]
    nested = [*as_sets, "as-gone", "as-any", "AS1:as-x:PeerAS"]

    def pick(pool, low, high):
        return [rng.choice(pool) for _ in range(rng.randint(low, high))]

    parts = []
    for name in route_sets:
        for _ in range(1 + (rng.random() < 0.1)):
            members = pick([*route_sets, "rs-gone"], 0, 3) + pick(as_sets, 0, 3)
            members += pick([*nested, "AS1", "AS2", "10.0.0.0/8"], 0, 1)
            members = [m if m.endswith("PeerAS") else m + rng.choice(operators) for m in members]
            rng.shuffle(members)
            ref = "\nmbrs-by-ref: ANY" if rng.random() < 0.2 else ""
            parts.append(f"route-set: {name}\nmembers: {', '.join(members)}{ref}")
    for name in as_sets:
        for _ in range(1 + (rng.random() < 0.1)):
            members = pick(nested if rng.random() < 0.2 else as_sets, 0, 3)
            members += pick([f"AS{n}" for n in range(1, 9)], 0, 2)
            if rng.random() < 0.05:
                members.append("!bad")
            ref = "\nmbrs-by-ref: ANY" if rng.random() < 0.2 else ""
            parts.append(f"as-set: {name}\nmembers: {', '.join(members)}{ref}")
    for n in range(1, 10):
        parts.append(f"route: {10 + n}.0.0.0/{rng.choice([8, 16, 24])}\norigin: AS{n}")
    parts.append(f"route: 40.0.0.0/8\norigin: AS1\nmember-of: {rng.choice(route_sets)}")
    parts.append(f"aut-num: AS9\nmember-of: {rng.choice(as_sets)}\nmnt-by: MNTR-ME")
    return "\n\n".join(parts) + "\n"


def test_shared_walk_matches_the_unshared_walk_on_random_graphs():
    rng = random.Random(2622)
    seen: set[str] = set()
    for case in range(1500):
        under = store(_random_graph(rng))
        depth = rng.choice([0, 1, 2, 3, 4, 32])
        expected, walk = _unshared_routes(parse_set_name("rs-0"), under, depth)
        result = expand("rs-0", under, depth)
        assert result.ranges == frozenset(expected), case
        assert result.issues == tuple(walk.issues), case
        assert result.sets == tuple(walk.order), case
        seen |= kinds(result)
    assert seen >= {"cycle", "depth", "missing", "universe", "peeras", "unreadable", "ambiguous"}


FIGURE_19 = """\
rtr-set: rtrs-foo
members: rtr1.isp.net, rtr2.isp.net

rtr-set: rtrs-bar
members: rtr3.isp.net, rtrs-foo
"""

FIGURE_20 = """\
rtr-set: rtrs-foo
members: rtr1.isp.net, rtr2.isp.net
mbrs-by-ref: MNTR-ME

inet-rtr: rtr3.isp.net
local-as: as1
ifaddr: 1.1.1.1 masklen 30
member-of: rtrs-foo
mnt-by: MNTR-ME
"""


def test_expand_rtr_set():
    """RFC 2622 section 5.5 Figure 19: rtrs-bar holds rtrs-foo's routers and rtr3.isp.net."""
    result = expand("rtrs-bar", store(FIGURE_19))
    assert result.kind == "rtr-set"
    assert result.routers == {"rtr1.isp.net", "rtr2.isp.net", "rtr3.isp.net"}
    assert result.asns == frozenset()
    assert result.ranges == frozenset()
    assert result.sets == ("RTRS-BAR", "RTRS-FOO")
    assert result.complete
    assert expand("rtrs-foo", store(FIGURE_19)).routers == {"rtr1.isp.net", "rtr2.isp.net"}


def test_expand_rtr_set_mbrs_by_ref_figure_20():
    result = expand("rtrs-foo", store(FIGURE_20))
    assert result.routers == {"rtr1.isp.net", "rtr2.isp.net", "rtr3.isp.net"}
    assert result.complete


def test_expand_rtr_set_mbrs_by_ref_needs_the_listed_maintainer():
    other = FIGURE_20.replace("mnt-by: MNTR-ME", "mnt-by: MNTR-OTHER")
    assert expand("rtrs-foo", store(other)).routers == {"rtr1.isp.net", "rtr2.isp.net"}
    # Without mbrs-by-ref only the members attribute counts (section 5.5 paragraph 6).
    bare = FIGURE_20.replace("mbrs-by-ref: MNTR-ME\n", "")
    assert expand("rtrs-foo", store(bare)).routers == {"rtr1.isp.net", "rtr2.isp.net"}


def test_expand_rtr_set_mbrs_by_ref_any():
    text = FIGURE_20.replace("mbrs-by-ref: MNTR-ME", "mbrs-by-ref: ANY").replace(
        "mnt-by: MNTR-ME", "mnt-by: MNTR-OTHER"
    )
    assert "rtr3.isp.net" in expand("rtrs-foo", store(text)).routers


def test_expand_rtr_set_addresses_and_ipv6_mp_members():
    text = (
        "rtr-set: rtrs-a\nmembers: 192.0.2.1, rtr1.isp.net\n"
        "mp-members: 2001:DB8:0:0::1, rtrs-b\n\n"
        "rtr-set: rtrs-b\nmp-members: 2001:db8::2\n"
    )
    result = expand("rtrs-a", store(text))
    assert result.routers == {"192.0.2.1", "rtr1.isp.net", "2001:db8::1", "2001:db8::2"}
    assert result.complete


def test_expand_rtr_set_cycle_missing_and_depth():
    cyclic = "rtr-set: rtrs-a\nmembers: rtrs-b, r1.x\n\nrtr-set: rtrs-b\nmembers: rtrs-a, r2.x\n"
    result = expand("rtrs-a", store(cyclic))
    assert result.routers == {"r1.x", "r2.x"}
    assert "cycle" in kinds(result)
    missing = expand("rtrs-a", store("rtr-set: rtrs-a\nmembers: rtrs-gone, r1.x\n"))
    assert "missing" in kinds(missing)
    assert not missing.complete
    shallow = expand("rtrs-a", store(cyclic), depth=0)
    assert shallow.routers == {"r1.x"}
    assert "depth" in kinds(shallow)


def test_expand_rtr_set_reports_unreadable_member_of():
    text = FIGURE_20 + "\ninet-rtr: rtr4.isp.net\nmember-of: rtrs-foo, as-bad\nmnt-by: MNTR-ME\n"
    result = expand("rtrs-foo", store(text))
    assert "rtr4.isp.net" in result.routers
    assert any(i.kind == "unreadable" and i.subject == "rtr4.isp.net" for i in result.issues)
    assert not result.complete


def test_expand_rtr_set_member_dns_name_with_set_prefix_is_a_router():
    """RFC 2622 section 9: the inet-rtr key is a DNS name; a set name cannot hold a dot."""
    text = "rtr-set: rtrs-a\nmembers: rtrs-1.isp.net, rtrs-b\n\nrtr-set: rtrs-b\nmembers: r2.x\n"
    result = expand("rtrs-a", store(text))
    assert result.routers == {"rtrs-1.isp.net", "r2.x"}
    assert result.sets == ("RTRS-A", "RTRS-B")
    assert result.complete


def test_expand_rtr_set_absolute_dns_names_are_the_same_router():
    """RFC 1034 section 3.1: an absolute name ends in a dot."""
    text = (
        "rtr-set: rtrs-a\nmembers: RTR1.isp.net., rtr1.isp.net\nmbrs-by-ref: ANY\n\n"
        "inet-rtr: rtr2.isp.net.\nmember-of: rtrs-a\nmnt-by: MNTR-ME\n"
    )
    result = expand("rtrs-a", store(text))
    assert result.routers == {"rtr1.isp.net", "rtr2.isp.net"}
    assert result.complete


def test_rtr_set_report_lists_routers():
    text = report(expand("rtrs-bar", store(FIGURE_19)))
    assert "rtr-set" in text
    assert "routers: 3" in text
    assert "rtr1.isp.net rtr2.isp.net rtr3.isp.net" in text


# WhoisStore against a fake server on 127.0.0.1. The request text of the inverse lookups below
# ("by-origin AS1" and the like) is made up for the fake: no real server's syntax is implied.

NO_ENTRIES = b"% fake: nothing here\n"
QUERIES = InverseQueries(
    aut_nums_referring=lambda name: f"aut-nums {name}",
    routes_referring=lambda name: f"routes {name}",
    inet_rtrs_referring=lambda name: f"routers {name}",
    routes_originated_by=lambda asn: f"by-origin AS{asn}",
)


@contextlib.asynccontextmanager
async def whois(replies: Mapping[str, bytes]) -> AsyncIterator[tuple[list[str], dict]]:
    """A server answering each request from ``replies``; yields the requests and store options."""
    asked: list[str] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        needle = (await reader.readuntil(b"\r\n"))[:-2].decode("ascii")
        asked.append(needle)
        writer.write(replies.get(needle, NO_ENTRIES))
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    zero = timedelta(0)
    budget = policy(1, zero, min_interval=zero, retry_base=timedelta(1), retry_max=timedelta(1))
    options = {
        "source": f"127.0.0.1:{port}",
        "gate": Gate(budget),
        "policy": SourcePolicy(
            hosts=frozenset({"127.0.0.1"}), ports=frozenset({port}), allow_ip_literals=True
        ),
        "not_found": lambda reply: reply.server_messages == ("fake: nothing here",),
    }
    try:
        yield asked, options
    finally:
        server.close()
        await server.wait_closed()


async def expand_over(name: str, replies: Mapping[str, bytes], **changed):
    async with whois(replies) as (asked, options):

        def run():
            with WhoisStore(**{**options, **changed}) as live:
                return expand(name, live)

        return await asyncio.to_thread(run), asked


async def test_whois_store():
    replies = {
        "AS-FOO": b"% fake banner\n\nas-set: as-foo\nmembers: AS1, as-bar, as-gone\n",
        "AS-BAR": b"as-set: as-bar\nmembers: AS2, as-foo\n",
    }
    result, asked = await expand_over("as-foo", replies)
    assert result.asns == {1, 2}
    assert [(i.kind, i.subject) for i in result.issues] == [
        ("missing", "AS-GONE"),
        ("cycle", "AS-BAR"),
    ]
    assert not result.complete
    # one request per set, its own name, and no inverse query where no set has mbrs-by-ref
    assert asked == ["AS-FOO", "AS-BAR", "AS-GONE"]


async def test_whois_store_runs_configured_inverse_queries():
    replies = {
        "RS-X": b"route-set: rs-x\nmembers: AS1\nmbrs-by-ref: ANY\n",
        "by-origin AS1": b"route: 10.1.0.0/16\norigin: AS1\n\nperson: Someone\n",
        "routes RS-X": b"route: 10.2.0.0/16\norigin: AS9\nmember-of: rs-x\n",
    }
    result, _ = await expand_over("rs-x", replies, queries=QUERIES)
    assert result.ranges == ranges("10.1.0.0/16", "10.2.0.0/16")
    assert result.complete
    result, _ = await expand_over("rs-x", {**replies, "routes RS-X": NO_ENTRIES}, queries=QUERIES)
    assert result.ranges == ranges("10.1.0.0/16")


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        b"% ERROR: access denied\n",
        b"%ERROR:201: limit\n\nas-set: as-foo\nmembers: AS1\n",
        b"F query refused\n",
        b"as-set: as-foo\nmembers: AS1\n\ngarbage\n",
        b"route: 10.0.0.0/8\norigin: AS1\n",
        b"as-set: as-other\nmembers: AS1\n",
        b"as-set: rs-wrong\n",
    ],
)
async def test_whois_store_never_reads_a_bad_reply_as_empty_or_missing(reply):
    with pytest.raises(StoreError):
        await expand_over("as-foo", {"AS-FOO": reply})


async def test_whois_store_without_a_not_found_rule_refuses_a_reply_without_objects():
    with pytest.raises(StoreError, match="nothing here"):
        await expand_over("as-gone", {}, not_found=None)


@pytest.mark.parametrize(
    ("needle", "reply"),
    [
        ("by-origin AS1", b""),
        ("by-origin AS1", b"route: 10.0.0.0/8\norigin: AS2\n"),
        ("by-origin AS1", b"route: 10.0.0.0/8\norigin: ASX\n"),
        ("routes RS-X", b"route: 10.0.0.0/8\norigin: AS1\n"),
        ("routes RS-X", b"% ERROR: no such flag\n"),
    ],
)
async def test_whois_store_refuses_a_bad_inverse_reply(needle, reply):
    replies = {"RS-X": b"route-set: rs-x\nmembers: AS1\nmbrs-by-ref: ANY\n", needle: reply}
    with pytest.raises(StoreError):
        await expand_over("rs-x", replies, queries=QUERIES)


@pytest.mark.parametrize(
    "text",
    [
        b"as-set: as-x\nmembers: AS1\nmbrs-by-ref: ANY\n",
        b"route-set: rs-x\nmembers: AS1\n",
        b"rtr-set: rtrs-x\nmbrs-by-ref: ANY\n",
    ],
)
async def test_whois_store_raises_for_a_lookup_it_has_no_query_for(text):
    name = text.split()[1].decode()
    with pytest.raises(NotImplementedError):
        await expand_over(name, {name.upper(): text})


async def test_whois_store_passes_on_a_transport_failure():
    async def refuse(host: str, port: int):
        raise ConnectionRefusedError("refused")

    with pytest.raises(WhoisError):
        await expand_over("as-foo", {}, open_connection=refuse)


async def test_whois_store_says_so_inside_a_running_loop():
    async with whois({}) as (asked, options):
        with WhoisStore(**options) as live, pytest.raises(RuntimeError, match="to_thread"):
            expand("as-foo", live)
    assert asked == []
