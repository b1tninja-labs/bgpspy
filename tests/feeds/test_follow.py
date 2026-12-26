"""Row ``feeds.routeviews.follow()``: the poller, offline.

The site is a dict of URL to octets served by an injected transport, with an injected clock and
sleep; the listings are built in the Apache shape and the updates files here, with documentation
addresses. Nothing here is a capture, and nothing shows what RouteViews does.
"""

from __future__ import annotations

import asyncio
import bz2
import datetime
import io
import ipaddress
import struct
import urllib.error
import urllib.request
from email.message import Message
from typing import Any

import pytest

from bgpspy.feeds import mrt, routeviews
from bgpspy.feeds.budget import Gate, policy
from bgpspy.feeds.routeviews import ArchiveChangedError, Ledger, follow, https_get
from bgpspy.feeds.state import StateStore
from bgpspy.model import Gap

UTC = datetime.UTC
ROOT = "https://archive.routeviews.org"
MONTH = f"{ROOT}/bgpdata/2026.11/UPDATES/"
QUARTER = datetime.timedelta(minutes=15)
ZERO = datetime.timedelta(0)


def at(hour: int, minute: int = 0, *, day: int = 12, month: int = 11) -> datetime.datetime:
    return datetime.datetime(2026, month, day, hour, minute, tzinfo=UTC)


def name(stamp: datetime.datetime) -> str:
    return f"updates.{stamp:%Y%m%d.%H%M}.bz2"


def updates(*thirds: int) -> bytes:
    """A bzip2 MRT updates file with one announce of 198.51.<n>.0/24 per argument."""
    out = b""
    for third in thirds:
        attrs = bytes([0x40, 1, 1, 0]) + bytes([0x40, 2, 6, 2, 1]) + struct.pack(">I", 64500)
        attrs += bytes([0x40, 3, 4, 192, 0, 2, 1])
        body = struct.pack(">HH", 0, len(attrs)) + attrs + bytes([24, 198, 51, third])
        message = b"\xff" * 16 + struct.pack(">HB", 19 + len(body), 2) + body
        head = struct.pack(">IIHH", 64500, 64501, 0, 1)
        head += ipaddress.ip_address("192.0.2.1").packed + ipaddress.ip_address("192.0.2.2").packed
        record = head + message
        out += struct.pack(">IHHI", int(at(0).timestamp()), 16, 4, len(record)) + record
    return bz2.compress(out)


def page(*names: str) -> bytes:
    links = "".join(f'<a href="{n}">{n}</a> 2026-11-12 00:15  1K\n' for n in names)
    return f'<html><body><a href="?C=N;O=D">Name</a>\n{links}</body></html>'.encode()


class Site:
    """An archive that publishes what the test puts in it, with a clock that only sleep moves."""

    def __init__(self, now: datetime.datetime) -> None:
        self.now = now
        self.pages: dict[str, bytes] = {}
        self.requests: list[str] = []
        self.sleeps: list[float] = []
        self.broken: dict[str, int] = {}
        self.on_sleep: list[Any] = []

    def publish(
        self, stamp: datetime.datetime, data: bytes, *, collector: str = "route-views2"
    ) -> str:
        prefix = "" if collector == "route-views2" else f"/{collector}"
        base = f"{ROOT}{prefix}/bgpdata/{stamp:%Y.%m}/UPDATES/"
        self.pages[base + name(stamp)] = data
        listed = sorted(
            u.removeprefix(base) for u in self.pages if u.startswith(base) and u != base
        )
        self.pages[base] = page(*listed)
        return base + name(stamp)

    async def get(self, url: str) -> bytes:
        self.requests.append(url)
        if self.broken.get(url, 0) > 0:
            self.broken[url] -= 1
            raise OSError("connection reset")
        if url not in self.pages:
            raise FileNotFoundError(url)
        return self.pages[url]

    def clock(self) -> datetime.datetime:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += datetime.timedelta(seconds=seconds)
        if seconds >= 60 and self.on_sleep:
            self.on_sleep.pop(0)()

    def polls(self) -> list[float]:
        """The sleeps between polls (the gate's own sleeps are a second or two)."""
        return [s for s in self.sleeps if s >= 60]


class NoJitter:
    """The top of every uniform draw but the spacing jitter, so backoff is exact."""

    def uniform(self, low: float, high: float) -> float:
        return high if high > 1 else low


def run(site: Site, tmp_path: Any, since: datetime.datetime, **options: Any) -> list[Any]:
    """Follow route-views2 until ``max_polls``; returns the events."""
    collectors = options.pop("collectors", ["route-views2"])
    options.setdefault("max_polls", 1)

    async def collect() -> list[Any]:
        return [
            event
            async for event in follow(
                collectors,
                since,
                directory=tmp_path / "files",
                ledger=Ledger(tmp_path / "ledger.json"),
                store=StateStore(tmp_path / "state"),
                transport=site.get,
                clock=site.clock,
                sleep=site.sleep,
                **options,
            )
        ]

    return asyncio.run(collect())


def thirds(events: list[Any]) -> list[int]:
    return [event.prefix.network_address.packed[2] for event in events]


def resumed(tmp_path: Any) -> Any:
    return StateStore(tmp_path / "state").resume("routeviews/route-views2")


def test_follow_reads_new_files_in_order_as_they_appear(tmp_path):
    site = Site(at(0, 31))
    first = site.publish(at(0, 15), updates(2))
    second = site.publish(at(0, 0), updates(1))
    site.on_sleep = [lambda: site.publish(at(0, 30), updates(3))]
    events = run(site, tmp_path, at(0), max_polls=2)
    assert thirds(events) == [1, 2, 3]
    assert {event.source for event in events} == {"route-views2"}
    assert site.requests == [MONTH, second, first, MONTH, MONTH + name(at(0, 30))]
    assert site.polls() == [QUARTER.total_seconds()]
    stored = resumed(tmp_path)
    assert (stored.position, stored.offset) == (name(at(0, 30)), 1)
    assert Ledger(tmp_path / "ledger.json").pinned(name(at(0)), collector="route-views2")


def test_follow_resumes_from_the_checkpoint_and_reads_nothing_twice(tmp_path):
    site = Site(at(0, 30))
    site.publish(at(0, 0), updates(1))
    assert thirds(run(site, tmp_path, at(0))) == [1]
    later = site.publish(at(0, 15), updates(2))
    site.requests.clear()
    # a different since does not move a stored checkpoint, forwards or back
    assert thirds(run(site, tmp_path, at(12))) == [2]
    assert site.requests == [MONTH, later]
    assert run(site, tmp_path, at(0, 0, day=1)) == []


def test_an_interrupted_file_is_read_again_without_being_fetched_again(tmp_path):
    site = Site(at(0, 30))
    url = site.publish(at(0, 0), updates(1, 2))

    async def take_one() -> None:
        stream = follow(
            ["route-views2"],
            at(0),
            directory=tmp_path / "files",
            ledger=Ledger(tmp_path / "ledger.json"),
            store=StateStore(tmp_path / "state"),
            transport=site.get,
            clock=site.clock,
            sleep=site.sleep,
        )
        assert thirds([await anext(stream)]) == [1]
        await stream.aclose()

    asyncio.run(take_one())
    assert resumed(tmp_path) is None
    assert thirds(run(site, tmp_path, at(0))) == [1, 2]
    assert site.requests.count(url) == 1


def test_work_per_poll_is_bounded_and_polls_are_no_faster_than_the_files(tmp_path):
    site = Site(at(3))
    urls = [site.publish(at(0, 0) + n * QUARTER, updates(n)) for n in range(5)]
    assert thirds(run(site, tmp_path, at(0), max_files=2, max_polls=3)) == [0, 1, 2, 3, 4]
    assert site.requests == [MONTH, *urls[:2], MONTH, *urls[2:4], MONTH, urls[4]]
    assert site.polls() == [QUARTER.total_seconds()] * 2
    spacing = [s for s in site.sleeps if s < 60]
    assert len(spacing) == len(site.requests) - 3  # none after a pause between polls
    assert min(spacing) >= 1.0


def test_a_file_whose_window_is_still_open_waits(tmp_path):
    site = Site(at(0, 14))
    site.publish(at(0, 0), updates(1))
    assert run(site, tmp_path, at(0)) == []
    assert site.requests == [MONTH]
    site.now = at(0, 15)
    assert thirds(run(site, tmp_path, at(0))) == [1]


def test_errors_back_off_are_reported_and_skip_nothing(tmp_path):
    site = Site(at(1))
    first = site.publish(at(0, 0), updates(1))
    site.publish(at(0, 15), updates(2))
    site.broken = {MONTH: 1, first: 1}
    seen: list[tuple[str, str]] = []
    gate = Gate(
        policy(
            1,
            ZERO,
            min_interval=ZERO,
            retry_base=datetime.timedelta(minutes=1),
            retry_max=datetime.timedelta(minutes=10),
        ),
        rng=NoJitter(),
        sleep=site.sleep,
    )
    events = run(
        site,
        tmp_path,
        at(0),
        gate=gate,
        max_polls=4,
        on_error=lambda url, error: seen.append((url, str(error))),
    )
    assert thirds(events) == [1, 2]
    assert seen == [(MONTH, "connection reset"), (first, "connection reset")]
    assert site.polls() == [900 + 60, 900 + 120, 900]


def test_a_cut_download_is_not_pinned_and_is_fetched_again(tmp_path):
    site = Site(at(0, 30))
    url = site.publish(at(0, 0), updates(1))
    whole = site.pages[url]
    site.pages[url] = whole[:-4]
    failures: list[str] = []
    assert run(site, tmp_path, at(0), on_error=lambda u, _: failures.append(u)) == []
    assert failures == [url]
    assert Ledger(tmp_path / "ledger.json").pinned(name(at(0)), collector="route-views2") is None
    assert resumed(tmp_path) is None
    site.pages[url] = whole
    assert thirds(run(site, tmp_path, at(0))) == [1]


def test_a_file_that_changed_since_it_was_pinned_stops_the_follow(tmp_path):
    site = Site(at(0, 30))
    url = site.publish(at(0, 0), updates(1))
    run(site, tmp_path, at(0))
    (tmp_path / "files" / "route-views2" / name(at(0))).unlink()
    site.pages[url] = updates(9)
    (tmp_path / "state").rename(tmp_path / "old-state")
    with pytest.raises(ArchiveChangedError, match=name(at(0))):
        run(site, tmp_path, at(0))
    assert resumed(tmp_path) is None


def test_holes_are_reported_as_gaps(tmp_path):
    site = Site(at(3))
    site.publish(at(0, 30), updates(1))
    site.publish(at(1, 15), updates(2))
    gaps: list[Gap] = []
    assert thirds(run(site, tmp_path, at(0), on_gap=gaps.append)) == [1, 2]
    assert gaps == [
        Gap("routeviews/route-views2", at(0), at(0, 30), "no archive file"),
        Gap("routeviews/route-views2", at(0, 45), at(1, 15), "no archive file"),
    ]


def test_a_since_inside_a_window_is_not_a_gap(tmp_path):
    site = Site(at(3))
    site.publish(at(0, 15), updates(1))
    gaps: list[Gap] = []
    run(site, tmp_path, at(0, 5), on_gap=gaps.append)
    assert gaps == []


def test_follow_crosses_months_and_waits_a_day_before_giving_one_up(tmp_path):
    october = f"{ROOT}/bgpdata/2026.10/UPDATES/"
    last = at(23, 45, day=31, month=10)
    site = Site(at(0, 20, day=1))
    site.publish(last, updates(1))
    site.publish(at(0, 0, day=1), updates(2))
    assert thirds(run(site, tmp_path, last, max_polls=2)) == [1, 2]
    assert site.requests[0] == october
    # nothing new: the month of the last file read is listed, not October again
    site.requests.clear()
    run(site, tmp_path, last)
    assert site.requests == [MONTH]


def test_months_with_no_directory_are_walked_two_per_poll(tmp_path):
    site = Site(at(0, 30))
    url = site.publish(at(0, 0), updates(1))
    missing: list[str] = []
    events = run(
        site,
        tmp_path,
        at(0, 0, day=1, month=8),
        max_polls=2,
        on_error=lambda u, _: missing.append(u),
    )
    assert thirds(events) == [1]
    months = [f"{ROOT}/bgpdata/2026.{m}/UPDATES/" for m in ("08", "09", "10")]
    assert missing == months
    assert site.requests == [months[0], months[1], months[2], MONTH, url]
    assert site.polls() == [QUARTER.total_seconds()]


def test_every_collector_has_its_own_directory_ledger_key_and_checkpoint(tmp_path):
    site = Site(at(0, 30))
    site.publish(at(0, 0), updates(1))
    other = site.publish(at(0, 0), updates(2), collector="iraq-ixp.bgw")
    assert other.startswith(f"{ROOT}/iraq-ixp.bgw/bgpdata/2026.11/UPDATES/")
    events = run(site, tmp_path, at(0), collectors=["route-views2", "iraq-ixp.bgw"])
    assert [(e.source, thirds([e])[0]) for e in events] == [
        ("route-views2", 1),
        ("iraq-ixp.bgw", 2),
    ]
    store = StateStore(tmp_path / "state")
    assert store.resume("routeviews/iraq-ixp.bgw") is not None
    assert store.resume("routeviews/route-views2") is not None


def test_a_clock_stepped_back_does_not_refuse_the_checkpoint(tmp_path):
    site = Site(at(5))
    site.publish(at(0, 0), updates(1))
    run(site, tmp_path, at(0))
    written = resumed(tmp_path).updated_utc
    site.publish(at(0, 15), updates(2))
    site.now = at(1)
    assert thirds(run(site, tmp_path, at(0))) == [2]
    assert resumed(tmp_path).updated_utc == written


def test_stats_and_tolerance_reach_the_mrt_reading(tmp_path):
    site = Site(at(1))
    site.publish(at(0, 0), updates(1))
    stats = mrt.Stats()
    run(site, tmp_path, at(0), stats=stats, tolerant=True)
    assert (stats.records, stats.events) == (1, 1)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"since": datetime.datetime(2026, 11, 12)}, "UTC"),
        ({"collectors": []}, "collectors"),
        ({"collectors": "route-views2"}, "collectors"),
        ({"collectors": ["a", "a"]}, "collectors"),
        ({"collectors": ["../x"]}, "collector name"),
        ({"max_files": 0}, "at least 1"),
        ({"max_polls": 0}, "at least 1"),
        ({"poll_interval": ZERO}, "positive"),
        ({"tolerant": True}, "Stats"),
    ],
)
def test_unusable_arguments_are_refused_before_any_request(tmp_path, changes, reason):
    site = Site(at(1))
    since = changes.get("since", at(0))
    options = {k: v for k, v in changes.items() if k != "since"}
    with pytest.raises(ValueError, match=reason):
        run(site, tmp_path, since, **options)
    assert site.requests == []


def test_the_default_transport_is_https_only_and_bounded(monkeypatch):
    class Response(io.BytesIO):
        def __init__(self, body: bytes, url: str, length: str) -> None:
            super().__init__(body)
            self.url = url
            self.headers = Message()
            self.headers["Content-Length"] = length

        def geturl(self) -> str:
            return self.url

    reply: list[Any] = []

    def open_url(request: Any, timeout: float) -> Any:
        if isinstance(reply[0], Exception):
            raise reply[0]
        return reply[0]

    monkeypatch.setattr(urllib.request, "urlopen", open_url)
    url = f"{ROOT}/x"
    with pytest.raises(ValueError, match="only https"):
        asyncio.run(https_get("http://archive.routeviews.org/x"))
    reply[:] = [Response(b"abc", url, "3")]
    assert asyncio.run(https_get(url)) == b"abc"
    reply[:] = [Response(b"abc", url, "4")]
    with pytest.raises(OSError, match="announced"):
        asyncio.run(https_get(url))
    reply[:] = [Response(b"abc", "http://elsewhere.test/x", "3")]
    with pytest.raises(OSError, match="redirected"):
        asyncio.run(https_get(url))
    monkeypatch.setattr(routeviews, "MAX_FILE_OCTETS", 2)
    reply[:] = [Response(b"abc", url, "3")]
    with pytest.raises(ValueError, match="over 2"):
        asyncio.run(https_get(url))
    reply[:] = [urllib.error.HTTPError(url, 404, "Not Found", Message(), None)]
    with pytest.raises(FileNotFoundError):
        asyncio.run(https_get(url))
