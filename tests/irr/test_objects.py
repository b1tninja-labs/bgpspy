"""Object views against RFC 2622 sections 4 and 5 and RFC 4012 sections 3 and 4.

Vectors: Figure 8 (route objects), Figure 10 (as-set objects), Figure 13 (route-set objects), the
``route-set: rs-bar`` of section 5.2 paragraph 8, the RFC 4012 section 3 ``route6`` example and the
RFC 4012 section 4.2 ``mp-members`` example, all read through rfclib on 2026-11-13.
"""

from __future__ import annotations

import ipaddress

import pytest

from bgpspy.irr.objects import aut_num_view, route_view, set_view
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
