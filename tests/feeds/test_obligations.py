"""Row ``feeds.M5 replay fixture``: recorded MRT dumps replayed through ``bgpspy.feeds``, offline.

``test_replay_fixture`` reads the two real updates files pinned in ``tools/feeds/corpus.json``
(RouteViews route-views2 and RIS rrc00, never vendored) and skips when they are not cached. Its
counts are exact, measured on 2026-12-25. It took about 55 seconds that day, over the 30-second
line, so it runs only with ``BGPSPY_SLOW_TESTS=1``. The other tests build small files here and
always run.

These are MRT archives, not captures of RIS Live or of a polled directory, so nothing here closes
``ris.subscribe()`` or ``routeviews.follow()``.
"""

from __future__ import annotations

import collections
import datetime
import gzip
import importlib.util
import ipaddress
import os
import pathlib
import shutil
import socket
import struct
from typing import Any

import pytest

from bgpspy.archive.mrt import MrtError
from bgpspy.feeds import mrt, open_replay
from bgpspy.model import EventKind, Gap, Peer

TOOL = pathlib.Path(__file__).resolve().parents[2] / "tools" / "feeds" / "fetch_corpus.py"
SLOW = pytest.mark.skipif(
    os.environ.get("BGPSPY_SLOW_TESTS") != "1",
    reason="about 55 seconds; set BGPSPY_SLOW_TESTS=1",
)
MINUTE = datetime.timedelta(minutes=1)


def _at(hour: int, minute: int, second: int = 0) -> datetime.datetime:
    return datetime.datetime(2026, 11, 12, hour, minute, second, tzinfo=datetime.UTC)


def _tool() -> Any:
    spec = importlib.util.spec_from_file_location("feeds_fetch_corpus_replay", TOOL)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _no_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        pytest.fail("a replay opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)


def _cached(name: str, folder: pathlib.Path) -> pathlib.Path:
    """The pinned file, copied to ``folder`` under the name the archive publishes it with."""
    tool = _tool()
    (entry,) = [e for e in tool.load_manifest() if e["name"] == name]
    path = tool.cached(entry)
    if path is None:
        pytest.skip(
            f"real-data corpus absent: {name} is not in {tool.cache_dir()} with its pinned "
            f"SHA-256; run `python tools/feeds/fetch_corpus.py` (or set {tool.ENV})"
        )
    target = folder / entry["url"].rsplit("/", 1)[1]
    shutil.copyfile(path, target)
    return target


@SLOW
def test_replay_fixture(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases: list[tuple[str, str, int, dict[str, Any]]] = [
        (
            "route-views2",
            "routeviews-route-views2-updates.20261112.0000.bz2",
            15,
            {
                "kinds": {"ANNOUNCE": 264293, "WITHDRAW": 14121},
                "stats": (100953, 100953, 278414, 0),
                "unmapped": {},
                "peers": 20,
                "prefixes": 21577,
                "first": _at(0, 0, 18) + datetime.timedelta(microseconds=306301),
                "last": _at(0, 15) + datetime.timedelta(microseconds=304555),
            },
        ),
        (
            "rrc00",
            "ris-rrc00-updates.20261112.0000.gz",
            5,
            {
                "kinds": {"ANNOUNCE": 435162, "WITHDRAW": 35935, "PEER_STATE": 170},
                "stats": (194896, 194726, 471267, 0),
                "unmapped": {
                    "message:keepalive": 547,
                    "message:notification": 6,
                    "message:open": 11,
                    "update:no-routes": 1,
                },
                "peers": 159,
                "prefixes": 26475,
                "first": _at(0, 0),
                "last": _at(0, 4, 59),
            },
        ),
    ]
    _no_sockets(monkeypatch)
    for source, name, minutes, expected in cases:
        folder = tmp_path / source
        folder.mkdir()
        stats = mrt.Stats()
        replay = open_replay(
            [_cached(name, folder)], source=source, interval=minutes * MINUTE, stats=stats
        )
        kinds: collections.Counter[str] = collections.Counter()
        peers: set[Peer] = set()
        prefixes = set()
        sources = set()
        times = []
        for event in replay.events:
            kinds[event.kind.name] += 1
            peers.add(event.peer)
            sources.add(event.source)
            if event.prefix is not None:
                prefixes.add(event.prefix)
            assert event.time is not None
            times.append(event.time)
        assert dict(kinds) == expected["kinds"]
        assert (stats.records, stats.messages, stats.events, stats.malformed) == expected["stats"]
        assert stats.unmapped.snapshot() == expected["unmapped"]
        assert (len(peers), len(prefixes)) == (expected["peers"], expected["prefixes"])
        assert sources == {source}
        assert (min(times), max(times)) == (expected["first"], expected["last"])
        assert times == sorted(times)
        assert (replay.gaps.start, replay.gaps.end) == (_at(0, 0), _at(0, minutes))
        assert replay.gaps.gaps == ()


def _record(when: datetime.datetime, third_octet: int) -> bytes:
    """A BGP4MP_MESSAGE_AS4 record (RFC 6396 section 4.4.3) announcing 198.51.<n>.0/24."""
    attrs = bytes([0x40, 1, 1, 0, 0x40, 2, 6, 2, 1]) + struct.pack(">I", 64496)
    attrs += bytes([0x40, 3, 4, 192, 0, 2, 1])
    body = struct.pack(">HH", 0, len(attrs)) + attrs + bytes([24, 198, 51, third_octet])
    message = b"\xff" * 16 + struct.pack(">HB", 19 + len(body), 2) + body
    data = struct.pack(">IIHH", 64496, 64497, 0, 1) + bytes([192, 0, 2, 85, 192, 0, 2, 1])
    data += message
    return struct.pack(">IHHI", int(when.timestamp()), 16, 4, len(data)) + data


def _file(folder: pathlib.Path, minute: int, third_octet: int) -> pathlib.Path:
    path = folder / f"updates.20261112.00{minute:02d}.gz"
    path.write_bytes(gzip.compress(_record(_at(0, minute, 1), third_octet)))
    return path


def test_replay_reads_files_in_time_order_and_reports_the_missing_one(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    later, earlier = _file(tmp_path, 15, 2), _file(tmp_path, 0, 1)
    _no_sockets(monkeypatch)
    stats = mrt.Stats()
    replay = open_replay([later, earlier], source="rrc00", interval=5 * MINUTE, stats=stats)
    assert replay.files == (earlier, later)
    assert replay.gaps.gaps == (Gap("rrc00", _at(0, 5), _at(0, 15), "no archive file"),)
    assert replay.gaps.coverage == 0.5
    events = list(replay.events)
    assert [(e.kind, e.source, e.prefix, e.time) for e in events] == [
        (EventKind.ANNOUNCE, "rrc00", ipaddress.ip_network("198.51.1.0/24"), _at(0, 0, 1)),
        (EventKind.ANNOUNCE, "rrc00", ipaddress.ip_network("198.51.2.0/24"), _at(0, 15, 1)),
    ]
    assert (stats.records, stats.messages, stats.events, stats.malformed) == (2, 2, 2, 0)
    assert list(replay.events) == []


def test_replay_passes_tolerance_and_stats_through(tmp_path: pathlib.Path) -> None:
    path = _file(tmp_path, 0, 1)
    record = _record(_at(0, 0, 1), 1) + struct.pack(">IHHI", int(_at(0, 0).timestamp()), 16, 4, 3)
    path.write_bytes(gzip.compress(record + b"abc"))
    with pytest.raises(MrtError):
        list(open_replay([path], source="rrc00", interval=MINUTE).events)
    stats = mrt.Stats()
    replay = open_replay([path], source="rrc00", interval=MINUTE, stats=stats, tolerant=True)
    assert len(list(replay.events)) == 1
    assert (stats.records, stats.events, stats.malformed) == (2, 1, 1)


def test_replay_refuses_what_it_cannot_order_or_would_read_twice(tmp_path: pathlib.Path) -> None:
    good = _file(tmp_path, 0, 1)
    again = tmp_path / "updates.20261112.0000.bz2"
    refusals: list[tuple[list[pathlib.Path], str]] = [
        ([], "no archive files"),
        ([tmp_path / "ris-rrc00-updates.gz"], "not an archive file name"),
        ([tmp_path / "rib.20261112.0000.bz2"], "only updates files"),
        ([good, again], "replayed twice"),
    ]
    for paths, why in refusals:
        with pytest.raises(ValueError, match=why):
            open_replay(paths, source="rrc00", interval=MINUTE)
    with pytest.raises(ValueError, match="positive"):
        open_replay([good], source="rrc00", interval=datetime.timedelta(0))
    with pytest.raises(ValueError, match="needs a Stats"):
        open_replay([good], source="rrc00", interval=MINUTE, tolerant=True)
