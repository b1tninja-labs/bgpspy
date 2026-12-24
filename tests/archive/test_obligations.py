"""The ``archive.rov.annotate()`` row: RFC 6811 section 2 joined onto RIB rows.

Rows come from synthetic TABLE_DUMP_V2 dumps (``mrtbuild.py``) with documentation prefixes and
AS numbers. The classifier is ``bgpspy.validate.origin.rov_state``, the one definition of the
RFC 6811 states, which ``bgpspy.archive`` does not import: the caller passes it in.
"""

from __future__ import annotations

import io
import ipaddress
import random
from dataclasses import replace

import pytest

from bgpspy.archive import annotate, iter_rib_entries
from bgpspy.archive.rib import AS_CONFED_SEQUENCE, AS_SEQUENCE, AS_SET, AsPathError, Origin, RibRow
from bgpspy.validate.origin import RovState, Vrp, rov_state

from .mrtbuild import as_path_attrs, entry, peer_table, rib

PEER_AS = 64500


def vrp(prefix: str, max_length: int, asn: int) -> Vrp:
    return Vrp(ipaddress.ip_network(prefix), max_length, asn)


def row(prefix: str, *segments: tuple[int, list[int]]) -> RibRow:
    data = peer_table([("192.0.2.1", PEER_AS)]) + rib(prefix, [entry(0, as_path_attrs(*segments))])
    (found,) = iter_rib_entries(io.BytesIO(data))
    return found


def state(prefix: str, vrps: list[Vrp], *segments: tuple[int, list[int]]) -> RovState:
    (item,) = annotate([row(prefix, *segments)], vrps, rov_state)
    return item.rov.state


def path(*asns: int) -> tuple[int, list[int]]:
    return (AS_SEQUENCE, list(asns))


def test_annotate() -> None:
    vrps = [vrp("192.0.2.0/24", 24, 64496), vrp("2001:db8::/32", 48, 64497)]
    data = (
        peer_table([("192.0.2.1", PEER_AS)])
        + rib("192.0.2.0/24", [entry(0, as_path_attrs(path(64511, 64496)))])
        + rib("192.0.2.0/24", [entry(0, as_path_attrs(path(64496, 64511)))], sequence=1)
        + rib("198.51.100.0/24", [entry(0, as_path_attrs(path(64496)))], sequence=2)
        + rib("2001:db8:1::/48", [entry(0, as_path_attrs(path(64497)))], sequence=3)
    )

    found = list(annotate(iter_rib_entries(io.BytesIO(data)), iter(vrps), rov_state))

    assert [(str(a.row.prefix), a.origin.asn, a.rov.state) for a in found] == [
        ("192.0.2.0/24", 64496, RovState.VALID),
        ("192.0.2.0/24", 64511, RovState.INVALID),
        ("198.51.100.0/24", 64496, RovState.NOT_FOUND),
        ("2001:db8:1::/48", 64497, RovState.VALID),
    ]
    assert found[0].rov.matched == (vrps[0],)
    assert found[1].rov.covering == (vrps[0],)
    assert not any(a.as_set for a in found)


def test_annotate_is_not_found_without_a_covering_vrp() -> None:
    # A more specific VRP, a sibling prefix and the other address family Cover nothing.
    vrps = [vrp("192.0.2.0/25", 32, 64496), vrp("198.51.100.0/24", 32, 64496), vrp("::/0", 128, 1)]
    assert state("192.0.2.0/24", vrps, path(64496)) is RovState.NOT_FOUND
    assert state("192.0.2.0/24", [], path(64496)) is RovState.NOT_FOUND


@pytest.mark.parametrize(
    ("prefix", "expected"),
    [("192.0.2.0/24", RovState.VALID), ("192.0.2.0/25", RovState.VALID),
     ("192.0.2.0/26", RovState.INVALID)],
)  # fmt: skip
def test_annotate_respects_the_max_length(prefix: str, expected: RovState) -> None:
    assert state(prefix, [vrp("192.0.2.0/24", 25, 64496)], path(64496)) is expected


def test_annotate_a_default_route_vrp_covers_every_route_of_its_family() -> None:
    assert state("192.0.2.0/24", [vrp("0.0.0.0/0", 32, 64496)], path(64496)) is RovState.VALID


def test_annotate_never_matches_as_zero() -> None:
    assert state("192.0.2.0/24", [vrp("192.0.2.0/24", 24, 0)], path(64496)) is RovState.INVALID
    assert state("192.0.2.0/24", [vrp("192.0.2.0/24", 24, 0)], path(0)) is RovState.INVALID
    both = [vrp("192.0.2.0/24", 24, 0), vrp("192.0.2.0/24", 24, 64496)]
    assert state("192.0.2.0/24", both, path(64496)) is RovState.VALID


def test_annotate_a_final_as_set_has_origin_none() -> None:
    vrps = [vrp("192.0.2.0/24", 24, 64496)]
    final = row("192.0.2.0/24", path(64511), (AS_SET, [64496]))
    other = row("198.51.100.0/24", (AS_SET, [64496]))

    covered, uncovered = annotate([final, other], vrps, rov_state)

    assert covered.origin == Origin(None, "as-set", (64496,))
    assert covered.rov.state is RovState.INVALID
    assert covered.as_set
    assert uncovered.rov.state is RovState.NOT_FOUND


def test_annotate_reports_an_earlier_as_set_beside_the_state() -> None:
    mid = row("192.0.2.0/24", (AS_SET, [64510]), path(64496))
    (item,) = annotate([mid], [vrp("192.0.2.0/24", 24, 64496)], rov_state)
    assert item.rov.state is RovState.VALID
    assert item.as_set


@pytest.mark.parametrize("segments", [(), ((AS_CONFED_SEQUENCE, [65010]),)])
def test_annotate_uses_the_peer_as_for_an_empty_or_confederation_path(
    segments: tuple[tuple[int, list[int]], ...],
) -> None:
    good = [vrp("192.0.2.0/24", 24, PEER_AS)]
    bad = [vrp("192.0.2.0/24", 24, 65010)]
    assert state("192.0.2.0/24", good, *segments) is RovState.VALID
    assert state("192.0.2.0/24", bad, *segments) is RovState.INVALID


@pytest.mark.parametrize("as_path", [None, bytes([2, 1, 0])])
def test_annotate_never_classifies_a_row_without_a_readable_as_path(as_path: bytes | None) -> None:
    good = row("192.0.2.0/24", path(64496))
    broken = replace(good, as_path=as_path)
    skipped: list[RibRow] = []

    with pytest.raises(AsPathError):
        list(annotate([broken], [], rov_state))
    found = list(annotate([broken, good], [], rov_state, on_skip=lambda r, _: skipped.append(r)))

    assert [a.row for a in found] == [good]
    assert skipped == [broken]


@pytest.mark.parametrize("version", [4, 6])
def test_annotate_equals_the_classifier_over_every_vrp(version: int) -> None:
    """The index that narrows the VRPs may not change any answer."""
    rng = random.Random(6811 + version)
    bits = 32 if version == 4 else 128
    kind = ipaddress.IPv4Network if version == 4 else ipaddress.IPv6Network

    def network(shortest: int = 0) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        length = max(shortest, rng.choice([0, 1, 2, 3, 4, 8, bits - 1, bits]))
        top = rng.getrandbits(3) << (bits - 3) | rng.getrandbits(1)
        return kind((top >> (bits - length) << (bits - length), length))

    vrps = [
        Vrp(p, rng.randint(p.prefixlen, bits), rng.choice([0, 64496, 64497]))
        for p in (network(shortest=2) for _ in range(60))
    ]
    template = row("192.0.2.0/24", path(64496))
    rows = [replace(template, prefix=network()) for _ in range(300)]

    found = list(annotate(rows, vrps, rov_state))

    assert [a.rov for a in found] == [rov_state(r.prefix, 64496, vrps) for r in rows]
    assert {a.rov.state for a in found} == set(RovState)
