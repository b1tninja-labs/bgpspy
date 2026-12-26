"""Date-scoped origin lookups over synthetic RIB dumps (design; origin rule RFC 6811 section 2).

Design decisions under test are stated in ``bgpspy.archive.history``: the dump chosen by UTC date, MOAS as
a sorted list, no fall back to a shorter prefix when the longest one has only AS_SET routes, and
per-peer agreement counts. The dumps are built in ``mrtbuild.py`` from the layouts of RFC 6396.
"""

from __future__ import annotations

import bz2
import datetime
import gzip
import hashlib
import io
import ipaddress
import pathlib
import struct

import pytest

from bgpspy.archive import history, indexfile, mrt, names
from bgpspy.archive.rib import AS_SEQUENCE, AS_SET

from . import mrtbuild
from .mrtbuild import as_path_attrs, entry, peer_table

DAY1 = 1700000000  # 2023-11-14 22:13:20 UTC
DAY2 = DAY1 + 86400
D1 = datetime.date(2023, 11, 14)
D2 = datetime.date(2023, 11, 15)
PEERS = [("192.0.2.1", 65001), ("192.0.2.2", 65002), ("2001:db8::3", 65003)]


def rib(prefix: str, entries: list[bytes], *, when: int = 1700000000) -> bytes:
    """A RIB record stamped like its dump: DAY1 unless a test says otherwise."""
    return mrtbuild.rib(prefix, entries, when=when)


def path(*asns: int) -> bytes:
    return as_path_attrs((AS_SEQUENCE, list(asns)))


def dump(*records: bytes, when: int = DAY1, peers=PEERS) -> bytes:
    return peer_table(peers, when) + b"".join(records)


def archive_of(*dumps: tuple[bytes, str]) -> history.Archive:
    archive = history.Archive()
    for data, collector in dumps:
        archive.add_dump(io.BytesIO(data), collector=collector)
    return archive


BASE = dump(
    rib("203.0.113.0/24", [entry(0, path(65001, 64500)), entry(1, path(65002, 64500))], when=DAY1),
    rib("203.0.0.0/16", [entry(0, path(65001, 64999))], when=DAY1),
    rib("2001:db8:1::/48", [entry(2, path(65003, 64501))], when=DAY1),
)


def test_lookup_asn_returns_the_origin_of_the_longest_covering_prefix():
    archive = archive_of((BASE, "rv"))
    assert history.lookup_asn(archive, "203.0.113.9", D1) == [64500]
    assert history.lookup_asn(archive, "203.0.7.7", D1) == [64999]  # only the /16 covers it
    assert history.lookup_asn(archive, "2001:db8:1::5", D1) == [64501]


def test_an_unrouted_address_is_an_empty_list_not_an_error():
    archive = archive_of((BASE, "rv"))
    assert history.lookup_asn(archive, "198.18.0.1", D1) == []
    assert history.lookup_asn(archive, "2001:db8:2::1", D1) == []


def test_a_date_without_a_dump_is_a_lookup_error_not_a_neighbouring_day():
    archive = archive_of((BASE, "rv"))
    with pytest.raises(LookupError, match="2023-11-15"):
        history.lookup_asn(archive, "203.0.113.9", D2)


def test_moas_prefix_gives_every_origin_sorted_with_agreement_counts():
    data = dump(
        rib(
            "198.51.100.0/24",
            [
                entry(0, path(65001, 64600)),
                entry(1, path(65002, 64500)),
                entry(2, path(65003, 64500)),
            ],
        )
    )
    result = history.lookup(archive_of((data, "rv")), "198.51.100.1", D1)
    assert result.origins == (64500, 64600)
    assert result.agreement == {64500: 2, 64600: 1}
    assert result.peers_seen == 3
    assert result.ambiguous_peers == 0
    assert result.moas
    assert result.prefix == ipaddress.ip_network("198.51.100.0/24")


def test_a_peer_announcing_twice_counts_once():
    data = dump(
        rib("198.51.100.0/24", [entry(0, path(65001, 64500)), entry(0, path(65001, 64500))])
    )
    result = history.lookup(archive_of((data, "rv")), "198.51.100.1", D1)
    assert result.agreement == {64500: 1}
    assert result.peers_seen == 1


def test_an_as_set_route_is_ambiguous_and_the_answer_does_not_fall_back_to_a_shorter_prefix():
    data = dump(
        rib("198.51.0.0/16", [entry(0, path(65001, 64500))]),
        rib("198.51.100.0/24", [entry(1, as_path_attrs((AS_SEQUENCE, [65002]), (AS_SET, [1, 2])))]),
    )
    result = history.lookup(archive_of((data, "rv")), "198.51.100.1", D1)
    assert result.prefix == ipaddress.ip_network("198.51.100.0/24")
    assert result.origins == ()
    assert result.ambiguous_peers == 1
    assert result.peers_seen == 1
    assert history.lookup_asn(archive_of((data, "rv")), "198.51.7.7", D1) == [64500]


def test_ambiguous_and_clear_peers_for_one_prefix_are_both_reported():
    data = dump(
        rib(
            "198.51.100.0/24",
            [
                entry(0, path(65001, 64500)),
                entry(1, as_path_attrs((AS_SEQUENCE, [65002]), (AS_SET, [1, 2]))),
            ],
        )
    )
    result = history.lookup(archive_of((data, "rv")), "198.51.100.1", D1)
    assert result.origins == (64500,)
    assert result.ambiguous_peers == 1
    assert result.peers_seen == 2


def test_the_dump_for_the_date_is_named_in_the_result():
    day2 = dump(rib("203.0.113.0/24", [entry(0, path(65001, 64777))], when=DAY2), when=DAY2)
    archive = archive_of((BASE, "route-views2"), (day2, "rrc00"))
    first = history.lookup(archive, "203.0.113.9", D1)
    second = history.lookup(archive, "203.0.113.9", D2)
    assert (first.origins, second.origins) == ((64500,), (64777,))
    assert first.dump.collector == "route-views2"
    assert second.dump.collector == "rrc00"
    assert second.dump.date == D2
    assert second.dump.timestamp == DAY2
    assert second.dump.routes == 1
    assert first.dump.routes == 4
    assert first.dump.peers == 3


def test_two_dumps_on_one_date_the_earliest_answers():
    early = dump(rib("203.0.113.0/24", [entry(0, path(65001, 64111))], when=DAY1), when=DAY1)
    late = dump(
        rib("203.0.113.0/24", [entry(0, path(65001, 64222))], when=DAY1 + 3600), when=DAY1 + 3600
    )
    archive = archive_of((late, "late"), (early, "early"))  # added out of order
    assert history.lookup_asn(archive, "203.0.113.1", D1) == [64111]
    assert history.lookup(archive, "203.0.113.1", D1).dump.collector == "early"


def test_date_is_the_utc_date_of_the_dump_timestamp():
    just_before_midnight = datetime.datetime(2023, 11, 14, 23, 59, 59, tzinfo=datetime.UTC)
    stamp = int(just_before_midnight.timestamp())
    data = dump(rib("203.0.113.0/24", [entry(0, path(65001, 64500))], when=stamp), when=stamp)
    archive = archive_of((data, "rv"))
    assert history.lookup_asn(archive, "203.0.113.1", D1) == [64500]
    with pytest.raises(LookupError):
        history.lookup_asn(archive, "203.0.113.1", D2)


def test_routes_with_undecodable_as_paths_are_counted_and_contribute_nothing():
    data = dump(
        rib("203.0.113.0/24", [entry(0, path(65001, 64500)), entry(1, b"\x40\x01\x01\x00")])
    )
    archive = archive_of((data, "rv"))
    assert archive.dumps[0].unreadable == 1
    assert history.lookup_asn(archive, "203.0.113.1", D1) == [64500]


def test_an_empty_stream_has_no_date_and_is_refused():
    with pytest.raises(mrt.MrtError, match="no date"):
        history.Archive().add_dump(io.BytesIO(peer_table(PEERS)), collector="rv")
    with pytest.raises(mrt.MrtError):
        history.Archive().add_dump(io.BytesIO(b""), collector="rv")


def test_a_bad_address_is_refused_like_longest_match():
    archive = archive_of((BASE, "rv"))
    with pytest.raises(ValueError, match="bare IP"):
        history.lookup(archive, "203.0.113.0/24", D1)


@pytest.mark.parametrize(("suffix", "opener"), [(".bz2", bz2.open), (".gz", gzip.open), ("", open)])
def test_add_path_reads_plain_gzip_and_bzip2_dumps(tmp_path, suffix, opener):
    target = tmp_path / ("rib.20231114.2213" + suffix)
    with opener(target, "wb") as handle:
        handle.write(BASE)
    archive = history.Archive()
    info = archive.add_path(target, collector="route-views2")
    assert info.name == target.name
    assert info.collector == "route-views2"
    assert history.lookup_asn(archive, "203.0.113.9", D1) == [64500]


def test_the_archive_lists_its_dumps_in_the_order_added():
    archive = archive_of((BASE, "a"), (BASE, "b"))
    assert [d.collector for d in archive.dumps] == ["a", "b"]


# The on-disk index (design; layout in docs/archive/index-format.md).

MIXED = dump(
    rib("0.0.0.0/0", [entry(0, path(65001, 64400))]),
    rib("198.51.0.0/16", [entry(0, path(65001, 64500)), entry(1, path(65002, 64600))]),
    rib("198.51.100.0/24", [entry(1, as_path_attrs((AS_SEQUENCE, [65002]), (AS_SET, [1, 2])))]),
    rib("203.0.113.0/24", [entry(0, path(65001, 64500)), entry(1, b"\x40\x01\x01\x00")]),
    rib("2001:db8:1::/48", [entry(2, path(65003, 4200000000))]),
)
ADDRESSES = [
    "192.0.2.77",
    "198.51.7.7",
    "198.51.100.1",
    "203.0.113.9",
    "2001:db8:1::5",
    "2001:db8:2::1",
]


def saved(tmp_path, data: bytes = MIXED, name: str = "rv.idx"):
    archive = history.Archive()
    info = archive.add_dump(io.BytesIO(data), collector="route-views2", name="rib.20231114.2213")
    target = tmp_path / name
    return archive, target, archive.save_index(info, target)


def rehashed(body: bytes, *, version: int = 1, reserved: int = 0, length: int | None = None):
    """An index file around ``body`` with a correct hash, as someone who forges one would make."""
    preamble = struct.pack(
        ">8sHHQ", b"BGPSIDX\0", version, reserved, len(body) if length is None else length
    )
    return preamble + hashlib.sha256(preamble + body).digest() + body


def refused(tmp_path, data: bytes, match: str | None = None, **options) -> None:
    target = tmp_path / "bad.idx"
    target.write_bytes(data)
    archive = history.Archive()
    with pytest.raises(indexfile.IndexFormatError, match=match):
        archive.add_index(target, **options)
    assert archive.dumps == ()


def test_index_roundtrip_and_hash(tmp_path):
    original, target, digest = saved(tmp_path)
    loaded = history.Archive()
    info = loaded.add_index(target, expected_sha256=digest)
    assert info == original.dumps[0]
    for address in ADDRESSES:
        assert history.lookup(loaded, address, D1) == history.lookup(original, address, D1)
    assert history.lookup(loaded, "198.51.100.1", D1).ambiguous_peers == 1
    assert history.lookup_asn(loaded, "2001:db8:1::5", D1) == [4200000000]

    data = target.read_bytes()
    assert digest == hashlib.sha256(data[:20] + data[52:]).hexdigest()
    assert data[20:52].hex() == digest
    again = tmp_path / "again.idx"
    assert loaded.save_index(info, again) == digest
    assert again.read_bytes() == data
    assert sorted(p.name for p in tmp_path.iterdir()) == ["again.idx", "rv.idx"]


def test_a_saved_index_answers_without_the_dump(tmp_path):
    source = tmp_path / "rib.20231114.2213.gz"
    with gzip.open(source, "wb") as handle:
        handle.write(BASE)
    archive = history.Archive()
    archive.save_index(archive.add_path(source, collector="rv"), tmp_path / "rv.idx")
    source.unlink()
    loaded = history.Archive()
    loaded.add_index(tmp_path / "rv.idx")
    assert history.lookup_asn(loaded, "203.0.113.9", D1) == [64500]


def test_every_flipped_octet_of_an_index_is_refused(tmp_path):
    _, target, _ = saved(tmp_path)
    data = target.read_bytes()
    for at in range(len(data)):
        changed = data[:at] + bytes([data[at] ^ 0x01]) + data[at + 1 :]
        refused(tmp_path, changed)


def test_every_truncation_and_any_extension_of_an_index_is_refused(tmp_path):
    _, target, _ = saved(tmp_path)
    data = target.read_bytes()
    for end in range(len(data)):
        refused(tmp_path, data[:end])
    refused(tmp_path, data + b"\0", "disagrees with the file")
    body = data[52:]
    for end in range(len(body)):  # truncation that a forger re-hashed
        refused(tmp_path, rehashed(body[:end]))
    refused(tmp_path, rehashed(body + b"\0"), "follow the last prefix")


def test_unknown_versions_and_foreign_files_are_refused(tmp_path):
    _, target, _ = saved(tmp_path)
    body = target.read_bytes()[52:]
    for version in (0, 2, 0xFFFF):
        refused(tmp_path, rehashed(body, version=version), f"unsupported index version {version}")
    refused(tmp_path, rehashed(body, reserved=1), "reserved")
    refused(tmp_path, BASE, "not a bgpspy index")
    refused(tmp_path, b"", "not a bgpspy index")


def test_a_rewritten_index_is_caught_only_by_the_pinned_hash(tmp_path):
    _, target, digest = saved(tmp_path)
    body = target.read_bytes()[52:]
    forged = body.replace(struct.pack(">I", 64400), struct.pack(">I", 64401))
    assert forged != body
    target.write_bytes(rehashed(forged))
    unpinned = history.Archive()
    unpinned.add_index(target)  # the hash is not a signature
    assert history.lookup_asn(unpinned, "192.0.2.77", D1) == [64401]
    refused(tmp_path, rehashed(forged), "not the one expected", expected_sha256=digest)


def test_the_size_of_an_index_is_bounded_on_read_and_write(tmp_path):
    archive, target, _ = saved(tmp_path)
    size = target.stat().st_size
    assert history.Archive().add_index(target, max_size=size).routes == 7
    refused(tmp_path, target.read_bytes(), "over the limit", max_size=size - 1)
    refused(tmp_path, rehashed(b"", length=1 << 62), "disagrees with the file")
    with pytest.raises(indexfile.IndexFormatError, match="over the limit"):
        archive.save_index(archive.dumps[0], tmp_path / "small.idx", max_size=size - 1)
    assert not (tmp_path / "small.idx").exists()


def forged_body(
    *prefixes: bytes, peers: tuple[int, ...] = (65001, 65002), routes: int = 9, count=None
) -> bytes:
    """A body laid out by hand from docs/archive/index-format.md."""
    body = struct.pack(">H2sH", 2, b"rv", 0) + struct.pack(">IQQI", DAY1, routes, 0, 2)
    body += struct.pack(">H", len(peers))
    body += b"".join(bytes([4, 192, 0, 2, 1]) + struct.pack(">I", asn) for asn in peers)
    return body + struct.pack(">I", len(prefixes) if count is None else count) + b"".join(prefixes)


def peers_of(*numbers: int) -> bytes:
    return struct.pack(f">H{len(numbers)}H", len(numbers), *numbers)


def forged_prefix(
    head: bytes = bytes([4, 8, 10]),
    origins: tuple[tuple[int, bytes], ...] = ((64500, peers_of(0)),),
    ambiguous: bytes = peers_of(),
) -> bytes:
    tail = b"".join(struct.pack(">I", asn) + who for asn, who in origins)
    return head + ambiguous + struct.pack(">I", len(origins)) + tail


@pytest.mark.parametrize(
    ("body", "match"),
    [
        (forged_body(forged_prefix(bytes([5, 8, 10]))), "address family"),
        (forged_body(forged_prefix(bytes([4, 33, 10, 0, 0, 0, 0]))), "too long"),
        (forged_body(forged_prefix(bytes([4, 7, 11]))), "host bits"),
        (forged_body(forged_prefix(), forged_prefix()), "prefixes are not strictly"),
        (forged_body(forged_prefix(origins=((64500, peers_of(2)),))), "beyond the peer table"),
        (forged_body(forged_prefix(origins=((64500, peers_of(1, 0)),))), "peer numbers"),
        (forged_body(forged_prefix(origins=((64500, peers_of(0, 0)),))), "peer numbers"),
        (forged_body(forged_prefix(origins=((64500, peers_of()),))), "without a peer"),
        (
            forged_body(forged_prefix(origins=((64500, peers_of(0)), (64500, peers_of(1))))),
            "origins are not strictly",
        ),
        (forged_body(forged_prefix(origins=())), "without a route"),
        (forged_body(peers=(65002, 65001)), "peer table is not strictly"),
        (forged_body(forged_prefix(), routes=0), "below what the index holds"),
        (forged_body(count=0xFFFFFFFF), "ends inside a field"),
        (forged_body().replace(b"rv", b"\xff\xfe"), "not UTF-8"),
    ],
)
def test_a_well_hashed_but_malformed_body_is_refused(tmp_path, body, match):
    refused(tmp_path, rehashed(body), match)


def test_the_hand_laid_body_is_readable(tmp_path):
    target = tmp_path / "hand.idx"
    target.write_bytes(rehashed(forged_body(forged_prefix())))
    archive = history.Archive()
    archive.add_index(target)
    assert history.lookup_asn(archive, "10.1.2.3", D1) == [64500]


def test_save_index_refuses_a_dump_of_another_archive(tmp_path):
    archive, _, _ = saved(tmp_path)
    other = history.Archive()
    other.add_dump(io.BytesIO(MIXED), collector="route-views2", name="rib.20231114.2213")
    with pytest.raises(ValueError, match="not one of this archive"):
        archive.save_index(other.dumps[0], tmp_path / "other.idx")


def test_content_the_format_cannot_hold_is_refused_on_write(tmp_path):
    crowd = {("192.0.2.1", asn) for asn in range(65536)}
    net = ipaddress.ip_network("203.0.113.0/24")
    for name, peers in [("x" * 65536, set()), ("\ud800", set()), ("rv", crowd)]:
        data = indexfile.DumpIndex(name, "", DAY1, 65536, 65536, 0, {net: {64500: peers}}, {})
        with pytest.raises(indexfile.IndexFormatError):
            indexfile.write_index(tmp_path / "no.idx", data)
    assert list(tmp_path.iterdir()) == []


def test_an_unknown_family_in_the_peer_table_is_refused(tmp_path):
    body = forged_body().replace(bytes([4, 192, 0, 2, 1]), bytes([9, 192, 0, 2, 1]))
    refused(tmp_path, rehashed(body), "address family")


def test_collector_from_routeviews_name():
    stamp = datetime.datetime(2026, 11, 12, 0, 0, tzinfo=datetime.UTC)
    cases = {
        # the URL layouts recorded in tools/archive/corpus.json and tools/feeds/corpus.json
        "m/archive.routeviews.org/bgpdata/2026.11/UPDATES/updates.20261112.0000.bz2": "route-views2",
        "archive.routeviews.org/iraq-ixp.bgw/bgpdata/2026.11/RIBS/rib.20261112.0000.bz2": (
            "iraq-ixp.bgw"
        ),
        "m/data.ris.ripe.net/rrc00/2026.11/updates.20261112.0000.gz": "rrc00",
        "rrc25/2026.11/bview.20261112.0000.gz": "rrc25",
    }
    for path, collector in cases.items():
        located = names.parse_path(path)
        assert (located.collector, located.name.timestamp) == (collector, stamp), path
    below_root = {
        "bgpdata/2026.11/RIBS/rib.20261112.0000.bz2": "route-views2",
        "iraq-ixp.bgw/bgpdata/2026.11/RIBS/rib.20261112.0000.bz2": "iraq-ixp.bgw",
        "rrc00/2026.11/bview.20261112.0000.gz": "rrc00",
    }
    for path, collector in below_root.items():
        root = pathlib.Path("mirror")
        assert names.parse_path(root / path, root=root).collector == collector, path


@pytest.mark.parametrize(
    ("path", "root"),
    [
        ("updates.20261112.0000.bz2", None),
        ("mirror/bgpdata/2026.11/UPDATES/updates.20261112.0000.bz2", None),
        ("a/b/bgpdata/2026.11/UPDATES/updates.20261112.0000.bz2", "."),
        ("x/rrc00/2026.11/bview.20261112.0000.gz", "."),
        ("rrc00/2026.10/bview.20261112.0000.gz", None),
        ("rrc00/2026.11/bview.20261112.0000.bz2", None),
        ("rrc00/2026.11/rib.20261112.0000.gz", None),
        ("rrc0/2026.11/bview.20261112.0000.gz", None),
        ("bgpdata/2026.11/UPDATES/rib.20261112.0000.bz2", "."),
        ("bgpdata/2026.11/RIBS/rib.20261112.0000.gz", "."),
        ("../bgpdata/2026.11/RIBS/rib.20261112.0000.bz2", "."),
        ("elsewhere/rrc00/2026.11/bview.20261112.0000.gz", "mirror"),
    ],
)
def test_a_path_that_names_no_collector_is_refused(path, root):
    with pytest.raises(ValueError):  # noqa: PT011 - each case has its own message
        names.parse_path(path, root=root)


def test_add_mirrored_takes_the_collector_from_the_path(tmp_path):
    folder = tmp_path / "rrc00" / "2023.11"
    folder.mkdir(parents=True)
    target = folder / "bview.20231114.2200.gz"
    target.write_bytes(gzip.compress(BASE))
    archive = history.Archive()
    info = archive.add_mirrored(target, root=tmp_path)
    assert (info.collector, info.name) == ("rrc00", target.name)
    assert info.timestamp == DAY1  # the MRT record's time, not the one in the name
    updates = folder / "updates.20231114.2200.gz"
    with pytest.raises(ValueError, match="not a RIB dump"):  # refused before it is opened
        archive.add_mirrored(updates, root=tmp_path)
