"""Names and set names against RFC 2622 section 2 and section 5 (read through rfclib 2026-11-13).

Vectors: the hierarchical examples of section 5 paragraph 3 (``AS1:AS-CUSTOMERS``,
``AS1:RS-EXPORT:AS2``, ``RS-EXCEPTIONS:RS-BOGUS``), ``as-foo`` of paragraph 2, the reserved
words of section 2 paragraph 4 and the TKN_*NAME rules of Appendix B.
"""

from __future__ import annotations

import pytest

from bgpspy.irr.names import (
    RESERVED,
    format_asn,
    parse_asn,
    parse_set_name,
    validate_object_name,
)


@pytest.mark.parametrize(
    ("text", "kind", "canonical"),
    [
        ("as-foo", "as-set", "AS-FOO"),
        ("AS1:AS-CUSTOMERS", "as-set", "AS1:AS-CUSTOMERS"),
        ("AS1:RS-EXPORT:AS2", "route-set", "AS1:RS-EXPORT:AS2"),
        ("RS-EXCEPTIONS:RS-BOGUS", "route-set", "RS-EXCEPTIONS:RS-BOGUS"),
        ("rtrs-bar", "rtr-set", "RTRS-BAR"),
        ("fltr-foo", "filter-set", "FLTR-FOO"),
        ("prng-bar", "peering-set", "PRNG-BAR"),
        ("PeerAS:AS-X", "as-set", "PEERAS:AS-X"),
    ],
)
def test_validate(text, kind, canonical):
    parsed = parse_set_name(text)
    assert (parsed.kind, parsed.canonical) == (kind, canonical)


@pytest.mark.parametrize(
    "text",
    [
        "AS1:AS2",  # no component is a set name (section 5 paragraph 3)
        "AS-A:RS-B",  # set-name components of different types
        "as-",  # the prefix alone
        "as-foo-",  # must end in a letter or digit
        "rs_foo",
        "foo",
        "",
        "AS-A::AS-B",
        "AS99999999999:AS-X",  # beyond 32 bits
        "AS-é",
    ],
)
def test_validate_refuses(text):
    with pytest.raises(ValueError, match=r"\w"):
        parse_set_name(text)


def test_predefined_sets_parse_only_when_allowed():
    assert parse_set_name("rs-any", allow_any=True).any
    assert parse_set_name("AS-ANY", allow_any=True).kind == "as-set"
    with pytest.raises(ValueError, match="predefined"):
        parse_set_name("as-any")


def test_every_reserved_word_is_refused_as_an_object_name():
    for word in RESERVED:
        with pytest.raises(ValueError, match=r"\w"):
            validate_object_name(word)
        with pytest.raises(ValueError, match=r"\w"):
            validate_object_name(word.upper())


@pytest.mark.parametrize("text", ["1abc", "a-", "-a", "a b", "a.b", ""])
def test_object_name_shape_is_refused(text):
    with pytest.raises(ValueError, match=r"\w"):
        validate_object_name(text)


def test_object_name_is_upper_cased():
    assert validate_object_name("mntr-me") == "MNTR-ME"


def test_asn_round_trip_and_range():
    assert parse_asn("as226") == 226
    assert format_asn(226) == "AS226"
    assert parse_asn("AS4294967295") == 4294967295
    for bad in ("AS4294967296", "AS", "AS1.5", "226", "AS-1", "AS" + chr(0x661)):
        with pytest.raises(ValueError, match=r"\w"):
            parse_asn(bad)
    with pytest.raises(ValueError, match=r"\w"):
        format_asn(-1)


def test_peeras_component_is_flagged():
    assert parse_set_name("PeerAS:AS-X").has_peeras
    assert not parse_set_name("AS1:AS-X").has_peeras
