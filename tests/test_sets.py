"""Set expansion against the figures of RFC 2622 section 5 (read through rfclib 2026-11-13).

Vectors, each quoted from the RFC: Figure 10 (as-set objects), Figure 11 (as-set with
mbrs-by-ref), Figure 13 (route-set objects), the ``rs-bar`` of section 5.2 paragraphs 8 and 9
(``rs-foo^+`` and the two ranges), Figure 14 (route-set with mbrs-by-ref), Figure 15 (AS numbers
and as-sets in a route-set) over the route objects of Figure 8, and the RFC 4012 section 4.2
``mp-members`` example. Cycles, depth, missing sets and ambiguity have no published vector; those
tests state the policy in ``rpslkit.sets``.
"""

from __future__ import annotations

import ipaddress

import pytest

from rpslkit.names import parse_set_name
from rpslkit.parser import parse
from rpslkit.ranges import PrefixRange, apply_operator, parse_prefix_range
from rpslkit.sets import ObjectStore, expand, report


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
    assert result.complete


def test_peeras_names_need_a_peer():
    result = expand("as-x", store("as-set: as-x\nmembers: PeerAS:AS-Y\n"))
    assert "peeras" in kinds(result)
    assert not result.complete


def test_wrong_class_names_are_refused():
    with pytest.raises(ValueError, match=r"\w"):
        expand("fltr-x", store(""))
    with pytest.raises(NotImplementedError):
        expand("rtrs-x", store(""))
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
