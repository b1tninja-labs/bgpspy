"""Tests named by ROADMAP rows: real MRT dumps through the codec, and the opt-in restrictions.

The two at the end (``codec.roles.open-integration``, ``codec.attr.as-set-policy``) build their own
input. The rest are rows ``codec.corpus`` and ``codec.limits.defaults-on-corpus``.

The bytes are the files pinned (URL, size, SHA-256) in ``tools/archive/corpus.json``; the two updates
files are also pinned in ``tools/feeds/corpus.json``, so either cache serves them. Nothing is
vendored and every test skips when a file is absent. A file under its pinned name with other bytes
fails instead of skipping.

"Unexplained residue" means: MRT octets no record covers, a record or message that is not counted, a
message that does not re-encode to the octets received, an attribute value the codec decodes only in
part, or an issue, an undecodable or an undecoded attribute that is not listed below. The one listed
is type 255, which the IANA BGP Path Attributes registry reserves for development: kept raw.

Each updates file is read once for both tests; together they took about 90 seconds on 2026-12-24,
over the 30-second line, so they run only with ``BGPSPY_SLOW_TESTS=1``.
The counts and maxima are exact, measured on 2026-12-24 (``docs/codec/corpus.md``). This is not a
comparison with another decoder.
"""

from __future__ import annotations

import bz2
import collections
import dataclasses
import functools
import gzip
import importlib.util
import ipaddress
import os
import pathlib
from typing import IO, Any, cast

import pytest

from bgpspy.archive import mrt, rib
from bgpspy.codec import aspath, limits, message, nlri, roles
from bgpspy.codec.attribute import (
    Action,
    Attributes,
    AttrType,
    RawAttribute,
    decode_attributes,
    walk,
)
from bgpspy.codec.errors import BgpError, ErrorCode, OpenSubcode

TOOLS = pathlib.Path(__file__).resolve().parents[2] / "tools"
BVIEW = "routeviews-iraq-ixp.bgw-rib.20261112.0000.bz2"
RV_UPDATES = "routeviews-route-views2-updates.20261112.0000.bz2"
RIS_UPDATES = "ris-rrc00-updates.20261112.0000.gz"
SLOW = pytest.mark.skipif(
    os.environ.get("BGPSPY_SLOW_TESTS") != "1",
    reason="about 90 seconds; set BGPSPY_SLOW_TESTS=1",
)
DIMENSIONS = tuple(f.name for f in dataclasses.fields(limits.Counts))


def _tool(folder: str) -> Any:
    spec = importlib.util.spec_from_file_location(
        f"codec_fetch_{folder}", TOOLS / folder / "fetch_corpus.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def corpus(name: str) -> pathlib.Path:
    """The cached file, its size and SHA-256 checked against the pin."""
    wrong = []
    for tool in (_tool("archive"), _tool("feeds")):
        for entry in tool.load_manifest():
            if entry["name"] != name:
                continue
            path: pathlib.Path | None = tool.cached(entry)
            if path is not None:
                return path
            if (tool.cache_dir() / name).is_file():
                wrong.append(str(tool.cache_dir() / name))
    if wrong:
        pytest.fail(f"cached bytes differ from the pinned SHA-256: {wrong}")
    pytest.skip(f"real-data corpus absent: {name}; run `python tools/archive/fetch_corpus.py`")


def opened(path: pathlib.Path) -> IO[bytes]:
    return cast("IO[bytes]", bz2.open(path) if path.suffix == ".bz2" else gzip.open(path))


@dataclasses.dataclass
class Census:
    records: collections.Counter[tuple[int, int]]
    seen: collections.Counter[str]
    residue: collections.Counter[tuple[Any, ...]]
    maxima: dict[str, int]
    uncovered_octets: int


def _raise_to(maxima: dict[str, int], counts: limits.Counts) -> None:
    for name in DIMENSIONS:
        maxima[name] = max(maxima[name], getattr(counts, name))


def _check_values(
    update: message.Update, values: Attributes, as4: bool, residue: collections.Counter[Any]
) -> None:
    """Every decoded value accounts for all the octets of its attribute."""
    for attr in update.attributes:
        code = attr.type_code
        if code in (AttrType.AS_PATH, AttrType.AS4_PATH):
            wide = as4 or code == AttrType.AS4_PATH
            again = aspath.encode_as_path(aspath.parse_as_path(attr.value, wide), wide)
        elif code == AttrType.MP_REACH_NLRI and update.mp_reach is not None:
            residue["raw NLRI", code] += update.mp_reach.nlri is None
            again = nlri.encode_mp_reach(update.mp_reach)
        elif code == AttrType.MP_UNREACH_NLRI and update.mp_unreach is not None:
            residue["raw NLRI", code] += update.mp_unreach.nlri is None
            again = nlri.encode_mp_unreach(update.mp_unreach)
        else:
            size = {
                int(AttrType.COMMUNITIES): (4, len(values.communities)),
                int(AttrType.EXTENDED_COMMUNITIES): (8, len(values.extended_communities)),
                int(AttrType.LARGE_COMMUNITY): (12, len(values.large_communities)),
            }.get(code)
            if size is not None:
                residue["partly decoded", code] += size[0] * size[1] != len(attr.value)
            continue
        residue["partly decoded", code] += again != attr.value


@functools.cache
def census(path: pathlib.Path) -> Census:
    records: collections.Counter[tuple[int, int]] = collections.Counter()
    seen: collections.Counter[str] = collections.Counter()
    residue: collections.Counter[tuple[Any, ...]] = collections.Counter()
    maxima = dict.fromkeys((*DIMENSIONS, "message_octets"), 0)
    covered = 0
    with opened(path) as stream:
        for record in mrt.iter_records(stream):
            records[record.type, record.subtype] += 1
            # 12-octet Common Header, plus the Microsecond Timestamp when there is one.
            covered += 12 + len(record.body) + (0 if record.microseconds is None else 4)
            item = mrt.parse_bgp4mp(record)
            if not isinstance(item, mrt.Bgp4mpMessage):
                seen["state change"] += 1
                continue
            assert not item.addpath
            assert item.defect is None
            decoded = message.decode(item.message, four_octet_as=item.as4)
            seen[type(decoded).__name__] += 1
            maxima["message_octets"] = max(maxima["message_octets"], len(item.message))
            residue["re-encodes differently", type(decoded).__name__] += (
                message.encode(decoded) != item.message
            )
            if not isinstance(decoded, message.Update):
                continue
            if decoded.action is not Action.NONE or decoded.issues:
                residue["issue", tuple(i.reason for i in decoded.issues)] += 1
            values = decode_attributes(decoded.attributes, four_octet_as=item.as4)
            for bad in values.undecodable:
                residue["undecodable", bad.attribute.type_code, bad.reason] += 1
            for raw in values.unknown:
                residue["undecoded", raw.type_code] += 1
            _check_values(decoded, values, item.as4, residue)
            _raise_to(maxima, message.measure(decoded, values))
        uncovered = stream.tell() - covered
    return Census(records, seen, +residue, maxima, uncovered)


@SLOW
@pytest.mark.parametrize(
    ("name", "records", "seen", "residue"),
    [
        pytest.param(
            RV_UPDATES,
            {(17, 4): 100953},
            {"Update": 100953},
            {("undecoded", 255): 10},
            id="routeviews",
        ),
        pytest.param(
            RIS_UPDATES,
            {(16, 0): 113, (16, 1): 538, (16, 4): 194188, (16, 5): 57},
            {
                "Update": 194162,
                "Keepalive": 547,
                "Open": 11,
                "Notification": 6,
                "state change": 170,
            },
            {("undecoded", 255): 27},
            id="ris",
        ),
    ],
)
def test_corpus(
    name: str,
    records: dict[tuple[int, int], int],
    seen: dict[str, int],
    residue: dict[tuple[Any, ...], int],
) -> None:
    got = census(corpus(name))
    assert got.uncovered_octets == 0
    assert got.records == records
    assert got.seen == seen
    assert sum(got.seen.values()) == sum(got.records.values())
    assert got.residue == residue


def _maxima(*values: int) -> dict[str, int]:
    return dict(zip(DIMENSIONS, values, strict=True))


@SLOW
@pytest.mark.parametrize(
    ("name", "expected", "octets"),
    [
        pytest.param(RV_UPDATES, _maxima(9, 2, 38, 94, 14, 71, 454, 248), 1924, id="routeviews"),
        pytest.param(RIS_UPDATES, _maxima(10, 2, 60, 154, 14, 72, 529, 454), 3786, id="ris"),
    ],
)
def test_budget_on_corpus(name: str, expected: dict[str, int], octets: int) -> None:
    got = dict(census(corpus(name)).maxima)
    assert got.pop("message_octets") == octets
    assert got == expected
    limits.check(limits.Counts(**got))  # the maxima together are within DEFAULT_BUDGET


def test_budget_on_corpus_rib() -> None:
    """The small RIB excerpt, per RIB entry. An entry has no NLRI or Withdrawn Routes field.

    MP_REACH_NLRI is counted as an attribute but not decoded: in a RIB entry it holds only the next
    hop (RFC 6396 section 4.3.4).
    """
    maxima = dict.fromkeys(DIMENSIONS, 0)
    entries = 0
    with opened(corpus(BVIEW)) as stream:
        for row in rib.iter_rib_entries(stream):
            walked = walk(row.attributes, four_octet_as=True, internal=False)
            assert walked.issues == ()
            values = decode_attributes(
                a for a in walked.attributes if a.type_code != AttrType.MP_REACH_NLRI
            )
            assert values.undecodable == ()
            assert values.unknown == ()
            path = values.as_path or ()
            _raise_to(
                maxima,
                limits.Counts(
                    attributes=len(walked.attributes),
                    as_path_segments=len(path),
                    as_path_asns=sum(len(s.asns) for s in path),
                    communities=len(values.communities),
                    extended_communities=len(values.extended_communities),
                    large_communities=len(values.large_communities),
                ),
            )
            entries += 1
    assert entries == 1323
    assert maxima == _maxima(7, 1, 24, 3, 0, 4, 0, 0)
    limits.check(limits.Counts(**maxima))


def _open(*values: bytes, my_as: int = 64500) -> message.Open:
    capabilities = b"".join(bytes([roles.ROLE_CAPABILITY, len(v)]) + v for v in values)
    parameters = (message.OptionalParameter(2, capabilities),) if capabilities else ()
    return message.Open(4, my_as, 90, ipaddress.IPv4Address("192.0.2.1"), parameters)


def _refusal(opened: message.Open, policy: message.OpenPolicy) -> tuple[int, int]:
    with pytest.raises(BgpError) as caught:
        message.validate_open(opened, policy)
    return caught.value.code, caught.value.subcode


def test_validate_open_role() -> None:
    mismatch = (ErrorCode.OPEN_MESSAGE, OpenSubcode.ROLE_MISMATCH)
    provider = bytes([roles.Role.PROVIDER])
    customer = bytes([roles.Role.CUSTOMER])
    peer = bytes([roles.Role.PEER])
    # Off by default: nothing about Roles is judged, however wrong, strict or not.
    hostile = (_open(), _open(provider), _open(provider, peer), _open(b"\x09"), _open(b""))
    for policy in (message.DEFAULT_OPEN_POLICY, message.OpenPolicy(strict_role=True)):
        for opened in hostile:
            assert message.validate_open(opened, policy) == 64500
    assert message.DEFAULT_OPEN_POLICY.local_role is None
    assert not message.DEFAULT_OPEN_POLICY.strict_role
    # A configured Role: Table 2, differing repeats and hostile values are refused.
    local = message.OpenPolicy(local_role=roles.Role.PROVIDER)
    assert message.validate_open(_open(customer), local) == 64500
    assert message.validate_open(_open(customer, customer), local) == 64500
    assert _refusal(_open(provider), local) == mismatch
    assert _refusal(_open(customer, peer), local) == mismatch
    assert _refusal(_open(b"\x09"), local) == mismatch
    assert _refusal(_open(b""), local) == (ErrorCode.OPEN_MESSAGE, OpenSubcode.UNSPECIFIC)
    # An absent capability is refused in strict mode only (section 4.2).
    assert message.validate_open(_open(), local) == 64500
    strict = dataclasses.replace(local, strict_role=True)
    assert _refusal(_open(), strict) == mismatch
    assert message.validate_open(_open(customer), strict) == 64500
    # Roles are for eBGP (section 4): an internal peer is not checked, an external one is.
    assert message.validate_open(_open(), dataclasses.replace(strict, local_as=64500)) == 64500
    assert _refusal(_open(), dataclasses.replace(strict, local_as=64501)) == mismatch
    # The section 6.2 faults still come first.
    wrong_as = dataclasses.replace(strict, expected_peer_as=64501)
    assert _refusal(_open(), wrong_as) == (ErrorCode.OPEN_MESSAGE, OpenSubcode.BAD_PEER_AS)


def _attribute(code: int, value: bytes, *, optional: bool = False) -> bytes:
    return RawAttribute.build(code, value, optional=optional, transitive=True).encode()


def _path(kind: aspath.SegmentType, width: int = 4) -> bytes:
    return aspath.encode_as_path([aspath.Segment(kind, (64500, 64501))], width == 4)


def _update(attributes: bytes, nlri_field: bytes = b"", withdrawn: bytes = b"") -> bytes:
    body = len(withdrawn).to_bytes(2, "big") + withdrawn
    body += len(attributes).to_bytes(2, "big") + attributes + nlri_field
    return b"\xff" * 16 + (19 + len(body)).to_bytes(2, "big") + b"\x02" + body


def test_as_set_policy() -> None:
    sets = (aspath.SegmentType.AS_SET, aspath.SegmentType.AS_CONFED_SET)
    sequences = (aspath.SegmentType.AS_SEQUENCE, aspath.SegmentType.AS_CONFED_SEQUENCE)
    origin = _attribute(AttrType.ORIGIN, b"\x00")
    next_hop = _attribute(AttrType.NEXT_HOP, bytes([192, 0, 2, 1]))
    prefix = bytes([24, 198, 51, 100])

    def verdict(raw: bytes, four_octet_as: bool, on: bool) -> Action:
        walked = walk(raw, four_octet_as=four_octet_as, internal=False, as_set_withdraw=on)
        assert b"".join(a.encode() for a in walked.attributes) == raw
        assert all(issue.policy for issue in walked.issues)
        return walked.action

    for kind in (*sets, *sequences):
        expected = Action.TREAT_AS_WITHDRAW if kind in sets else Action.NONE
        for width in (2, 4):
            raw = _attribute(AttrType.AS_PATH, _path(kind, width))
            assert verdict(raw, width == 4, True) is expected
            assert verdict(raw, width == 4, False) is Action.NONE
        as4 = _attribute(AttrType.AS4_PATH, _path(kind), optional=True)
        assert verdict(as4, False, True) is expected
        assert verdict(as4, False, False) is Action.NONE
        # Between 4-octet speakers AS4_PATH is discarded unread (RFC 6793 section 4.1).
        walked = walk(as4, four_octet_as=True, internal=False, as_set_withdraw=True)
        assert walked.action is Action.ATTRIBUTE_DISCARD

    # Through decode and decode_stream; the default is unchanged.
    attributes = origin + _attribute(AttrType.AS_PATH, _path(aspath.SegmentType.AS_SET)) + next_hop
    raw = _update(attributes, prefix)
    for update in (message.decode(raw), message.decode_stream(raw)[0][0]):
        assert isinstance(update, message.Update)
        assert update.action is Action.NONE
        assert update.issues == ()
    for update in (
        message.decode(raw, as_set_withdraw=True),
        message.decode_stream(raw, as_set_withdraw=True)[0][0],
    ):
        assert isinstance(update, message.Update)
        assert update.action is Action.TREAT_AS_WITHDRAW
        assert [(i.type_code, i.policy) for i in update.issues] == [(AttrType.AS_PATH, True)]
        assert update.nlri == (ipaddress.ip_network("198.51.100.0/24"),)

    # With nothing announced the policy finding alone does not become a session reset ...
    quiet = message.decode(_update(attributes, withdrawn=prefix), as_set_withdraw=True)
    assert isinstance(quiet, message.Update)
    assert quiet.action is Action.TREAT_AS_WITHDRAW
    # ... and a malformed attribute beside it still does (RFC 7606 section 5.2).
    bad = attributes + _attribute(AttrType.COMMUNITIES, b"\x00", optional=True)
    broken = message.decode(_update(bad, withdrawn=prefix), as_set_withdraw=True)
    assert isinstance(broken, message.Update)
    assert broken.action is Action.SESSION_RESET
