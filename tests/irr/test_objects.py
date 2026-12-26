"""Object views against RFC 2622 sections 4 and 5 and RFC 4012 sections 3 and 4.

Vectors: Figure 8 (route objects), Figure 10 (as-set objects), Figure 13 (route-set objects), the
``route-set: rs-bar`` of section 5.2 paragraph 8, the RFC 4012 section 3 ``route6`` example and the
RFC 4012 section 4.2 ``mp-members`` example, all read through rfclib on 2026-11-13.
"""

# ruff: noqa: PT018  (isinstance and a field check read as one narrowing assertion)

from __future__ import annotations

import ipaddress

import pytest

from bgpspy.irr.exprs import (
    FilterAny,
    FilterAsPath,
    FilterAttribute,
    FilterBinary,
    FilterNot,
    FilterPrefixSet,
    FilterRef,
    PeerBinary,
    parse_filter,
    parse_peering,
)
from bgpspy.irr.objects import (
    aut_num_view,
    filter_set_view,
    peering_set_view,
    route_view,
    set_view,
)
from bgpspy.irr.parser import parse


def one(text: str):
    (obj,) = parse(text, "TEST")
    return obj


def test_route_view_figure_8():
    view = route_view(
        one("route: 128.9.0.0/16\norigin: AS226\nmember-of: rs-foo\nmnt-by: mntr-me\n")
    )
    assert view.prefix == ipaddress.ip_network("128.9.0.0/16")
    assert view.origin == 226
    assert [n.canonical for n in view.member_of] == ["RS-FOO"]
    assert view.mnt_by == ("MNTR-ME",)
    assert view.source == "TEST"


def test_route6_view_rfc_4012_section_3():
    view = route_view(one("route6:   2001:0DB8::/32\norigin:   AS65001\n"))
    assert view.prefix == ipaddress.ip_network("2001:db8::/32")
    assert view.origin == 65001


@pytest.mark.parametrize(
    "text",
    [
        "route: 2001:db8::/32\norigin: AS1\n",  # IPv6 in route
        "route6: 192.0.2.0/24\norigin: AS1\n",  # IPv4 in route6
        "route: 192.0.2.0/24\n",  # no origin
        "route: 192.0.2.0/24\norigin: AS1\norigin: AS2\n",  # repeated key attribute
        "route: 192.0.2.1/24\norigin: AS1\n",  # host bits
        "route: 192.0.2.0/24\norigin: 1\n",
    ],
)
def test_route_view_refuses(text):
    with pytest.raises(ValueError, match=r"\w"):
        route_view(one(text))


def test_route_view_keeps_unreadable_member_of_as_an_issue():
    view = route_view(one("route: 192.0.2.0/24\norigin: AS1\nmember-of: as-wrong, rs-ok\n"))
    assert [n.canonical for n in view.member_of] == ["RS-OK"]
    assert view.issues[0].text == "as-wrong"


def test_aut_num_view():
    view = aut_num_view(one("aut-num: AS3\nmember-of: as-foo\nmnt-by: MNTR-ME\n"))
    assert (view.asn, view.mnt_by) == (3, ("MNTR-ME",))
    assert [n.canonical for n in view.member_of] == ["AS-FOO"]


def test_as_set_view_figure_10_with_hierarchical_member():
    view = set_view(
        one("as-set: as-bar\nmembers: AS3, as-foo,\n  AS1:AS-CUSTOMERS\nmbrs-by-ref: ANY\n")
    )
    kinds = [(m.kind, m.asn, m.name.canonical if m.name else None) for m in view.members]
    assert kinds == [
        ("asn", 3, None),
        ("as-set", None, "AS-FOO"),
        ("as-set", None, "AS1:AS-CUSTOMERS"),
    ]
    assert view.ref_any
    assert view.mbrs_by_ref == ()


def test_as_set_refuses_prefix_operator_and_route_set_members_as_issues():
    view = set_view(one("as-set: as-x\nmembers: AS1, 10.0.0.0/8, AS2^+, rs-nope\n"))
    assert [m.asn for m in view.members] == [1]
    assert [i.text for i in view.issues] == ["10.0.0.0/8", "AS2^+", "rs-nope"]


def test_route_set_members_section_5_2_paragraph_8():
    view = set_view(one("route-set: rs-bar\nmembers: 5.0.0.0/8^+, 30.0.0.0/8^24-32, rs-foo^+\n"))
    assert [m.kind for m in view.members] == ["prefix", "prefix", "route-set"]
    assert view.members[1].range is not None
    assert (view.members[1].range.low, view.members[1].range.high) == (24, 32)
    assert view.members[2].operator == "^+"
    assert view.members[2].name is not None
    assert view.members[2].name.canonical == "RS-FOO"


def test_route_set_members_section_5_3_as_numbers_and_as_sets():
    view = set_view(one("route-set: rs-special\nmembers: 128.9.0.0/16, AS1, AS2^-, AS-FOO\n"))
    assert [m.kind for m in view.members] == ["prefix", "asn", "asn", "as-set"]
    assert view.members[2].operator == "^-"


def test_route_set_mp_members_rfc_4012_section_4_2():
    view = set_view(
        one(
            "route-set:  rs-foo\nmp-members: rs-bar\nmp-members: 2001:0DB8::/32  # v6 member\n"
            "mp-members: 192.0.2.0/24   # v4 member\n"
        )
    )
    assert [m.kind for m in view.members] == ["route-set", "prefix", "prefix"]
    assert view.members[1].range is not None
    assert view.members[1].range.network.version == 6
    assert not view.warnings
    assert not view.issues


def test_ipv6_in_members_is_kept_with_a_warning():
    view = set_view(one("route-set: rs-x\nmembers: 2001:db8::/32\n"))
    assert len(view.members) == 1
    assert "mp-members" in view.warnings[0]


def test_double_operator_is_an_issue_not_a_member():
    view = set_view(one("route-set: rs-x\nmembers: 30.0.0.0/8^24-28^+, AS1^+^-\n"))
    assert view.members == ()
    assert len(view.issues) == 2


def test_rtr_set_members_figure_19_and_ipv6():
    view = set_view(
        one(
            "rtr-set: rtrs-bar\nmembers: rtr3.isp.net, rtrs-foo, 1.1.1.1\nmp-members: 2001:db8::1\n"
        )
    )
    assert [m.kind for m in view.members] == ["inet-rtr", "rtr-set", "address", "address"]
    refused = set_view(one("rtr-set: rtrs-bar\nmembers: 2001:db8::1\n"))
    assert refused.members == ()
    assert refused.issues


@pytest.mark.parametrize(
    "text",
    [
        "as-set: as-any\n",  # reserved: a predefined set, not an object name
        "as-set: rs-foo\n",  # wrong prefix for the class
        "route-set: rs-a\nroute-set: rs-b\n",
        "mntner: X\n",
    ],
)
def test_set_view_refuses(text):
    with pytest.raises(ValueError, match=r"\w"):
        set_view(one(text))


def test_filter_and_peering_set_views():
    """RFC 2622 Figure 17 (filter-sets), the section 5.6 peering-set example as corrected by
    erratum 7564 (``AS3 at 9.9.9.1``) and the RFC 4012 section 4.4 mp-peering example."""
    foo = filter_set_view(one("filter-set: fltr-foo\nfilter: { 5.0.0.0/8, 6.0.0.0/8 }\n"))
    assert foo.name.canonical == "FLTR-FOO"
    assert not foo.multiprotocol
    assert isinstance(foo.expression, FilterPrefixSet)
    assert [str(r.network) for r in foo.expression.ranges] == ["5.0.0.0/8", "6.0.0.0/8"]

    bar = filter_set_view(one("filter-set: fltr-bar\nfilter: (AS1 or fltr-foo) and <AS2>\n"))
    expression = bar.expression
    assert isinstance(expression, FilterBinary) and expression.op == "and"
    assert isinstance(expression.right, FilterAsPath) and expression.right.pattern == "AS2"
    assert isinstance(expression.left, FilterBinary) and expression.left.op == "or"
    assert expression.left.left == FilterRef("asn", "AS1", asn=1)
    assert isinstance(expression.left.right, FilterRef)
    assert expression.left.right.kind == "filter-set"
    assert expression.left.right.name is not None
    assert expression.left.right.name.canonical == "FLTR-FOO"

    mp = filter_set_view(one("filter-set: fltr-v6\nmp-filter: { 192.0.2.0/24, 2001:0DB8::/32 }\n"))
    assert mp.multiprotocol and not mp.warnings and not mp.issues
    assert isinstance(mp.expression, FilterPrefixSet)
    assert [r.network.version for r in mp.expression.ranges] == [4, 6]

    prng_bar = peering_set_view(one("peering-set: prng-bar\npeering: AS3 at 9.9.9.1\n"))
    (peering,) = prng_bar.peerings
    assert peering.as_expression is not None and peering.as_expression.text == "AS3"
    assert peering.remote is None
    assert peering.local is not None and peering.local.text == "9.9.9.1"

    prng_foo = peering_set_view(
        one("peering-set: prng-foo\npeering: prng-bar\npeering: AS2 at 9.9.9.1\n")
    )
    assert prng_foo.peerings[0].peering_set is not None
    assert prng_foo.peerings[0].peering_set.canonical == "PRNG-BAR"
    assert prng_foo.peerings[1].peering_set is None
    assert prng_foo.mp_peerings == 0 and not prng_foo.issues

    ebgp = peering_set_view(
        one("peering-set:   prng-ebgp-peers\nmp-peering:    AS65002 2001:0DB8::1 at 2001:0DB8::2\n")
    )
    (item,) = ebgp.peerings
    assert ebgp.mp_peerings == 1
    assert item.remote is not None and item.remote.text == "2001:0DB8::1"
    assert item.local is not None and item.local.text == "2001:0DB8::2"


def test_filter_set_with_both_filter_and_mp_filter_is_rejected():
    with pytest.raises(ValueError, match="both filter and mp-filter"):
        filter_set_view(one("filter-set: fltr-x\nfilter: ANY\nmp-filter: ANY\n"))
    with pytest.raises(ValueError, match="needs a filter"):
        filter_set_view(one("filter-set: fltr-x\n"))
    with pytest.raises(ValueError, match="not a filter-set"):
        filter_set_view(one("peering-set: prng-x\npeering: AS1\n"))
    with pytest.raises(ValueError, match="needs exactly one filter"):
        filter_set_view(one("filter-set: fltr-x\nfilter: ANY\nfilter: ANY\n"))
    with pytest.raises(ValueError, match="carries"):
        filter_set_view(one("filter-set: rs-x\nfilter: ANY\n"))


def test_filter_set_keeps_an_unreadable_filter_as_an_issue():
    view = filter_set_view(one("filter-set: fltr-x\nfilter: AS1 and\n"))
    assert view.expression is None
    assert view.text == "AS1 and"
    assert view.issues and view.issues[0].text == "AS1 and"


def test_filter_set_warns_on_ipv6_in_plain_filter():
    view = filter_set_view(one("filter-set: fltr-x\nfilter: { 2001:db8::/32 }\n"))
    assert view.expression is not None
    assert len(view.warnings) == 1 and "mp-filter" in view.warnings[0]


def test_filter_examples_of_section_5_4():
    assert parse_filter("ANY") == FilterAny()
    assert parse_filter("{ }") == FilterPrefixSet(())
    both = parse_filter("{ 5.0.0.0/8^+, 128.9.0.0/16^-, 30.0.0.0/8^16, 30.0.0.0/8^24-32 }")
    assert isinstance(both, FilterPrefixSet) and len(both.ranges) == 4
    suffixed = parse_filter("{ 5.0.0.0/8, 6.0.0.0/8 }^+")
    assert isinstance(suffixed, FilterPrefixSet) and suffixed.operator == "^+"
    assert parse_filter("AS1^-") == FilterRef("asn", "AS1^-", asn=1, operator="^-")
    for text in ("<AS3>", "<^AS1>", "<AS2$>", "<^AS1 AS2 AS3$>", "<^AS1 .* AS2$>"):
        assert isinstance(parse_filter(text), FilterAsPath)
    assert isinstance(parse_filter("NOT {128.9.0.0/16, 128.8.0.0/16}"), FilterNot)


def test_filter_precedence_and_implicit_or():
    # "AS226 AS227 OR AS228" is a union of three (section 5.4, composite filters)
    union = parse_filter("AS226 AS227 OR AS228")
    assert isinstance(union, FilterBinary) and union.op == "or"
    assert isinstance(union.left, FilterBinary) and union.left.op == "or"
    # AND binds tighter than OR, NOT tighter than AND
    mixed = parse_filter("AS1 or AS2 and not AS3")
    assert isinstance(mixed, FilterBinary) and mixed.op == "or"
    assert isinstance(mixed.right, FilterBinary) and mixed.right.op == "and"
    assert isinstance(mixed.right.right, FilterNot)
    scoped = parse_filter("AS226 AND {0.0.0.0/0^0-18}")
    assert isinstance(scoped, FilterBinary) and scoped.op == "and"
    attribute = parse_filter("AS1 AND NOT community(NO_EXPORT)")
    assert isinstance(attribute, FilterBinary)
    assert isinstance(attribute.right, FilterNot)
    assert attribute.right.operand == FilterAttribute("community(NO_EXPORT)")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "AS1 and",
        "(AS1",
        "AS1)",
        "{ 5.0.0.0/8,, 6.0.0.0/8 }",
        "<>",
        "as-any^x",
        "AS-FOO ^",
        "or AS1",
    ],
)
def test_parse_filter_refuses(text):
    with pytest.raises(ValueError, match=r"\w"):
        parse_filter(text)


def test_peering_set_expressions_and_refusals():
    # "(AS1 OR AS2) EXCEPT AS2" (section 5.6) and the router expressions of Appendix B
    peering = parse_peering(
        "(AS1 OR AS2) EXCEPT AS2 7.7.7.2 or rtrs-x at (7.7.7.1 and ra.example.net)"
    )
    assert isinstance(peering.as_expression, PeerBinary) and peering.as_expression.op == "except"
    assert isinstance(peering.remote, PeerBinary) and peering.remote.op == "or"
    assert isinstance(peering.local, PeerBinary) and peering.local.op == "and"
    assert parse_peering("AS-FOO").as_expression is not None
    with pytest.raises(ValueError, match="IPv6"):
        parse_peering("AS1 at 2001:db8::1")
    # Section 5.6 example (6) writes NOT, which the Appendix B grammar does not have
    with pytest.raises(ValueError, match="NOT"):
        parse_peering("AS-FOO and not AS2 at not 7.7.7.1")
    with pytest.raises(ValueError, match=r"\w"):
        parse_peering("rs-foo")
    with pytest.raises(ValueError, match=r"\w"):
        parse_peering("AS1 at")
    view = peering_set_view(one("peering-set: prng-x\npeering: AS1 at\npeering: AS2\n"))
    assert len(view.peerings) == 1 and len(view.issues) == 1
    with pytest.raises(ValueError, match="needs a peering"):
        peering_set_view(one("peering-set: prng-x\n"))


def test_every_public_function_and_class_is_exported():
    import inspect

    from bgpspy.irr import objects

    public = {
        name
        for name, value in vars(objects).items()
        if not name.startswith("_")
        and (inspect.isfunction(value) or inspect.isclass(value))
        and value.__module__ == objects.__name__
    }
    assert public <= set(objects.__all__)
