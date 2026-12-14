"""The MRT codes of ``bgpspy.archive.mrt`` against the IANA registry: row ``mrt.iana-registry-check``.

The registry is ``https://www.iana.org/assignments/mrt/mrt.xml`` (its own header: updated
2020-01-08), pinned in ``tools/corpus.json`` and fetched by ``tools/fetch_corpus.py`` into a cache
outside the repository; the tests skip loudly without it. IANA's protocol registries are dedicated
to the public domain (CC0 1.0), but the file is still not vendored.

What the registry fixes, and so what is checked: every type and subtype the package names has
the same code and name as IANA's, the set of types that carry a microsecond timestamp is the set of
``_ET`` types, and the flag sets decoded from a BGP4MP name (``AS4``, ``LOCAL``, ``ADDPATH``) are
the ones the package decodes. The reading found one thing the RFC text alone does not say:
TABLE_DUMP_V2 subtype 7 is GEO_PEER_TABLE of RFC 6397, a registered subtype this package does not
decode.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from bgpspy.archive import mrt

from .test_mrt_corpus import corpus

REGISTRY = "iana-mrt-registry-20200108.xml"
NS = {"i": "http://www.iana.org/assignments"}


def _codes(registry: ET.Element) -> dict[int, tuple[str, str | None]]:
    """code -> (name or description, the RFC the record cites) for the single-value records."""
    found: dict[int, tuple[str, str | None]] = {}
    for record in registry.findall("i:record", NS):
        value = record.findtext("i:value", namespaces=NS) or ""
        if not value.isdigit():
            continue  # a range: Unassigned, Reserved, Experimental
        name = record.findtext("i:name", namespaces=NS) or record.findtext(
            "i:description", namespaces=NS
        )
        xref = record.find("i:xref[@type='rfc']", NS)
        assert name is not None
        found[int(value)] = (name, None if xref is None else xref.get("data"))
    return found


@pytest.fixture(scope="module")
def registry() -> ET.Element:
    # pinned by SHA-256 before it is read, and a registry, not input
    return ET.parse(corpus(REGISTRY)).getroot()  # noqa: S314


def _sub(registry: ET.Element, ident: str) -> dict[int, tuple[str, str | None]]:
    found = registry.find(f".//i:registry[@id='{ident}']", NS)
    assert found is not None, ident
    return _codes(found)


def test_the_registry_is_the_one_read(registry: ET.Element):
    assert registry.findtext("i:updated", namespaces=NS) == "2020-01-08"


def test_type_codes_and_the_extended_timestamp_types(registry: ET.Element):
    types = _sub(registry, "type-codes")
    assert types[mrt.TABLE_DUMP_V2][0] == "TABLE_DUMP_V2"
    assert types[mrt.BGP4MP][0] == "BGP4MP"
    assert types[mrt.BGP4MP_ET][0] == "BGP4MP_ET"
    # RFC 6396 section 3: the types whose name ends _ET begin with a microsecond timestamp
    assert {c for c, (n, _) in types.items() if n.endswith("_ET")} == mrt.EXTENDED_TIMESTAMP_TYPES


def test_table_dump_v2_subtypes(registry: ET.Element):
    names = _sub(registry, "table-dump-v2-subtype-codes")
    for const in (
        "PEER_INDEX_TABLE",
        "RIB_IPV4_UNICAST",
        "RIB_IPV4_MULTICAST",
        "RIB_IPV6_UNICAST",
        "RIB_IPV6_MULTICAST",
        "RIB_GENERIC",
        "RIB_IPV4_UNICAST_ADDPATH",
        "RIB_IPV4_MULTICAST_ADDPATH",
        "RIB_IPV6_UNICAST_ADDPATH",
        "RIB_IPV6_MULTICAST_ADDPATH",
        "RIB_GENERIC_ADDPATH",
    ):
        assert names[getattr(mrt, const)][0] == const
    # the subtypes the package decodes as RIB rows with an AFI and SAFI in the subtype
    family = {
        code for code, (name, _) in names.items() if name.startswith(("RIB_IPV4_", "RIB_IPV6_"))
    }
    assert family == mrt.AFI_SAFI_RIB_SUBTYPES
    # RFC 8050 added exactly the ADD-PATH ones
    assert mrt.ADDPATH_SUBTYPES[mrt.TABLE_DUMP_V2] == {
        code for code, (_, rfc) in names.items() if rfc == "rfc8050"
    }
    # a registered subtype the package does not decode: RFC 6397, not an undefined code
    assert names[7] == ("GEO_PEER_TABLE", "rfc6397")
    assert 7 not in mrt.AFI_SAFI_RIB_SUBTYPES


@pytest.mark.parametrize(
    ("ident", "mrt_type"), [("BGP4MP-codes", "BGP4MP"), ("BGP4MP_ET-codes", "BGP4MP_ET")]
)
def test_bgp4mp_subtypes_and_the_flags_their_names_carry(
    registry: ET.Element, ident: str, mrt_type: str
):
    names = _sub(registry, ident)
    wanted_type = getattr(mrt, mrt_type)
    # BGP4MP_MESSAGE[_AS4][_LOCAL][_ADDPATH]: the name says which of the three flags is set
    messages = {
        code: ("AS4" in name.split("_"), "LOCAL" in name.split("_"), "ADDPATH" in name.split("_"))
        for code, (name, _) in names.items()
        if name.startswith("BGP4MP_MESSAGE")
    }
    assert messages == mrt._BGP4MP_MESSAGE
    states = {
        code: name.endswith("_AS4")
        for code, (name, _) in names.items()
        if name.startswith("BGP4MP_STATE_CHANGE")
    }
    assert states == mrt._BGP4MP_STATE_CHANGE
    assert mrt.ADDPATH_SUBTYPES[wanted_type] == {
        code for code, (_, rfc) in names.items() if rfc == "rfc8050"
    }
