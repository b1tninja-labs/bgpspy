"""Archive discovery for RouteViews and RIPE RIS: file names, directory indexes, gaps, hashes.

Everything here is operational practice, not a specification. The archive layout and the file
naming below are what the two projects publish (``updates.YYYYMMDD.HHMM.bz2`` and
``rib.YYYYMMDD.HHMM.bz2`` for RouteViews, ``updates.YYYYMMDD.HHMM.gz`` and
``bview.YYYYMMDD.HHMM.gz`` for RIS). Three real listings, captured on 2026-11-13 and pinned by
SHA-256 in ``tools/corpus.json`` (fetched into a cache, not vendored), test the parsers: RouteViews
serves the Apache shape and RIS the nginx shape, and both print sizes with a unit (``394M``).
The operators can change either without notice.

* :func:`parse_name` (defined in :mod:`bgpspy.archive.names`) reads a file name into its kind,
  UTC timestamp and compression;
* :func:`parse_index` reads the links of an HTML directory listing, best-effort for the modified
  time and size that follow each link, and reports every link it ignored;
* :func:`find_gaps` turns the timestamps of an archive's files into a
  :class:`bgpspy.model.GapReport`; the cadence is a required argument;
* :func:`sha256_file`, :func:`verify` and :class:`Ledger` record the SHA-256 of every archive file
  read. A GET over HTTPS proves who answered, not that the file is the one the operator
  published, and these archives carry no signature, so the first digest seen is pinned and a
  later difference is reported as a mismatch rather than overwritten.
* :func:`follow` polls a collector's UPDATES listing and yields the events of each new file.

What :func:`follow` assumes about the site, and only this: the listing URLs recorded in
``tools/feeds/corpus.json`` and ``tools/archive/corpus.json`` (see :mod:`bgpspy.archive.names`),
and the 15-minute cadence of route-views2 counted on the October 2026 listing
(``routeviews.index-capture``). Not verified: that every other collector has the same layout and
cadence; how long after its window a file is published; whether a file can be listed before it is
complete; what the site answers for a month with no directory yet; any rate limit.
"""

from __future__ import annotations

import asyncio
import bz2
import datetime
import hashlib
import html.parser
import http.client
import io
import itertools
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .._replace import retry_denied
from ..archive.names import ROUTEVIEWS_HOST, ROUTEVIEWS_UNPREFIXED, ArchiveName, parse_name
from ..model import Gap, GapReport
from . import budget, mrt
from .state import Checkpoint, StateError

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable, Sequence
    from typing import Any

    from ..model import Event
    from .state import StateStore

__all__ = [
    "UPDATE_INTERVAL",
    "ArchiveChangedError",
    "ArchiveName",
    "IndexEntry",
    "Ledger",
    "Listing",
    "Verification",
    "find_gaps",
    "follow",
    "https_get",
    "parse_index",
    "parse_name",
    "sha256_file",
    "verify",
]

_APACHE = re.compile(
    r"(?P<when>[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2})\s+(?P<size>[0-9.]+[KMGkmg]?|-)"
)
_NGINX = re.compile(
    r"(?P<when>[0-9]{2}-[A-Za-z]{3}-[0-9]{4} [0-9]{2}:[0-9]{2})\s+(?P<size>[0-9.]+[KMGkmg]?|-)"
)
_UNITS = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COLLECTOR = re.compile(r"[^/\s\x00-\x1f\x7f]+")
MAX_INDEX_CHARS = 32 * 1024 * 1024
MAX_LISTED_SIZE = 1 << 50  # 1 PiB: a listing that claims more has its size left unread
UPDATE_INTERVAL = datetime.timedelta(minutes=15)  # route-views2, counted on its own listing
MAX_FILE_OCTETS = 256 * 1024 * 1024  # a fetched body over this is refused (a policy bound)
MAX_PLAIN_OCTETS = 2 * 1024**3  # as is a file that decompresses to more
_MAX_LISTINGS = 2  # month listings per collector per poll
_MONTH_CLOSED_AFTER = datetime.timedelta(days=1)  # no late file is waited for beyond this
_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_USER_AGENT = "bgpspy-follow (python-urllib)"


@dataclass(frozen=True)
class IndexEntry:
    """One file of a directory listing.

    ``modified`` and ``size`` are read from the listing text beside the link when it has one of
    the two common shapes, else ``None``; a size shown with a unit (``8.0M``) is rounded, which
    ``size_approximate`` says.
    """

    name: ArchiveName
    modified: datetime.datetime | None = None
    size: int | None = None
    size_approximate: bool = False


@dataclass(frozen=True)
class Listing:
    """The result of :func:`parse_index`: the archive files in order, and every ignored link."""

    entries: tuple[IndexEntry, ...]
    ignored: tuple[str, ...]


class _Links(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.items: list[tuple[str, str]] = []  # (href, text that follows the link)
        self._href: str | None = None
        self._after = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self.items.append((self._href, ""))
            self._after = False

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._href is not None:
            self._after = True
        elif tag == "tr":
            self._after = False  # a table row ends the text that belongs to its link

    def handle_data(self, data: str) -> None:
        if self._after and self.items:
            href, text = self.items[-1]
            self.items[-1] = (href, text + " " + data)


def _modified(text: str, shape: re.Pattern[str], fmt: str) -> tuple[datetime.datetime, str] | None:
    match = shape.search(text)
    if match is None:
        return None
    try:
        when = datetime.datetime.strptime(match["when"], fmt).replace(tzinfo=datetime.UTC)
    except ValueError:
        return None
    return when, match["size"]


def parse_index(page: str) -> Listing:
    """Read the file links of an HTML directory listing (see the module docstring).

    A link counts when its target is a bare archive file name (:func:`parse_name`); parent
    links, sort links, sub-directories and anything else go to ``ignored`` in page order. The
    modified time (taken as UTC) and size are read from the text after the link when it matches
    the Apache or the nginx listing shape; a size that is not a number or is over
    ``MAX_LISTED_SIZE`` is left ``None``. ``ValueError`` for a page over ``MAX_INDEX_CHARS``.
    """
    if len(page) > MAX_INDEX_CHARS:
        raise ValueError(f"directory listing larger than {MAX_INDEX_CHARS} characters")
    parser = _Links()
    parser.feed(page)
    parser.close()
    entries: list[IndexEntry] = []
    ignored: list[str] = []
    for href, text in parser.items:
        try:
            name = parse_name(href)
        except ValueError:
            ignored.append(href)
            continue
        found = _modified(text, _APACHE, "%Y-%m-%d %H:%M") or _modified(
            text, _NGINX, "%d-%b-%Y %H:%M"
        )
        modified = size = None
        approximate = False
        if found is not None:
            modified, raw_size = found
            if raw_size != "-":
                unit = raw_size[-1].upper() if raw_size[-1].isalpha() else ""
                number = raw_size[:-1] if unit else raw_size
                try:
                    size = round(float(number) * _UNITS[unit])
                    approximate = bool(unit)
                except (ValueError, OverflowError):  # "9" * 309 is inf: round(inf) overflows
                    size = None
                if size is not None and size > MAX_LISTED_SIZE:
                    size, approximate = None, False  # not a believable file size: not recorded
        entries.append(IndexEntry(name, modified, size, approximate))
    return Listing(tuple(entries), tuple(ignored))


def find_gaps(
    entries: Iterable[ArchiveName | IndexEntry],
    *,
    interval: datetime.timedelta,
    source: str,
) -> GapReport:
    """List the periods an archive has no file for, from the timestamps of the files it has.

    A file stamped ``t`` covers ``[t, t + interval)``. The span of the report runs from the
    earliest stamp to the latest stamp plus ``interval``, and each hole between consecutive
    stamps longer than ``interval`` is a gap with the reason ``"no archive file"``. ``interval``
    is required: the operators' cadence is not recorded in this project. The entries must be of
    one kind (all updates, or all ribs); mixing kinds is ``ValueError``, as is an empty list or a
    non-positive interval. Duplicate stamps (the same file twice) are not a gap.
    """
    if interval <= datetime.timedelta(0):
        raise ValueError("interval must be positive")
    names = [e.name if isinstance(e, IndexEntry) else e for e in entries]
    if not names:
        raise ValueError("no archive files, so no span to report on")
    if len({n.kind for n in names}) != 1:
        raise ValueError("entries of different kinds cannot share one gap report")
    stamps = sorted({n.timestamp for n in names})
    gaps = [
        Gap(source, earlier + interval, later, "no archive file")
        for earlier, later in itertools.pairwise(stamps)
        if later - earlier > interval
    ]
    return GapReport.build(source, stamps[0], stamps[-1] + interval, gaps)


def sha256_file(path: Path) -> tuple[int, str]:
    """The size in octets and the lower-case SHA-256 hex digest of the file at ``path``."""
    digest = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


@dataclass(frozen=True)
class Verification:
    """What was seen for one archive file: ``status`` is ``recorded``, ``match`` or ``mismatch``.

    ``expected`` is the digest it was compared with, ``None`` when none was known yet.
    """

    name: str
    size: int
    sha256: str
    expected: str | None
    status: str


def verify(path: Path, expected: str | None = None) -> Verification:
    """Hash the file at ``path`` and compare with ``expected`` (lower-case hex), if given.

    Without ``expected`` the result is ``recorded``: the digest is only reported. A bad
    ``expected`` is ``ValueError``.
    """
    if expected is not None and _SHA256.fullmatch(expected) is None:
        raise ValueError("expected must be 64 lower-case hex digits")
    size, digest = sha256_file(path)
    status = "recorded" if expected is None else ("match" if digest == expected else "mismatch")
    return Verification(Path(path).name, size, digest, expected, status)


class Ledger:
    """A file of pinned SHA-256 digests by collector and archive file name; the first digest wins.

    The same file name exists on every collector (``updates.20261113.0000.bz2``), so a pin is
    keyed ``<collector>/<file name>`` and every call names the collector. ``check`` hashes a
    file: a key not yet in the ledger is pinned and saved (``recorded``), an equal digest is a
    ``match``, and a different one is a ``mismatch`` that is reported and never overwrites the
    pin. Writes are atomic (a temporary file in the same directory, then a rename). A ledger
    file that is not the expected JSON object of ``collector/name`` to 64-hex digest, including
    an older one keyed by bare file name, is refused with ``ValueError``, not repaired.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._pins: dict[str, str] = {}
        if self.path.exists():
            self._pins = self._load()

    def _load(self) -> dict[str, str]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise ValueError(f"cannot read ledger {self.path}: {error}") from error
        if not isinstance(data, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and _SHA256.fullmatch(v)
            for k, v in data.items()
        ):
            raise ValueError(f"ledger {self.path} is not a map of collector/file name to SHA-256")
        for key in data:
            collector, _, _name = key.partition("/")
            if not _name or _COLLECTOR.fullmatch(collector) is None:
                raise ValueError(
                    f"ledger {self.path}: key {key!r} has no collector (expected collector/file name);"
                    " an older ledger keyed by bare file name cannot say which collector it pinned"
                )
        return dict(data)

    @staticmethod
    def _key(name: str, collector: str) -> str:
        if _COLLECTOR.fullmatch(collector) is None:
            raise ValueError(
                f"collector must be one non-empty name without '/' or whitespace: {collector!r}"
            )
        return f"{collector}/{name}"

    def pinned(self, name: str, *, collector: str) -> str | None:
        """The digest pinned for file ``name`` of ``collector``, or ``None``."""
        return self._pins.get(self._key(name, collector))

    def check(self, path: Path, *, collector: str) -> Verification:
        """Verify the file at ``path``, taken from ``collector``, pinning it on first sight."""
        key = self._key(Path(path).name, collector)
        known = self._pins.get(key)
        result = verify(path, known)
        if known is None:
            self._pins[key] = result.sha256
            self._save()
        return result

    def _save(self) -> None:
        payload: Any = dict(sorted(self._pins.items()))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle, temp = tempfile.mkstemp(dir=self.path.parent, prefix=".ledger-", suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as out:
                json.dump(payload, out, indent=1)
                out.write("\n")
                out.flush()
                os.fsync(out.fileno())
            retry_denied(lambda: os.replace(temp, self.path))
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise


class ArchiveChangedError(Exception):
    """An archive file no longer has the SHA-256 the ledger pinned for it."""


def _download(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"only https URLs are fetched: {url!r}")
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310 - https
            if not response.geturl().startswith("https://"):
                raise OSError(f"redirected away from https: {url}")
            body: bytes = response.read(MAX_FILE_OCTETS + 1)
            length = response.headers.get("Content-Length")
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise FileNotFoundError(f"not found: {url}") from error
        raise
    if len(body) > MAX_FILE_OCTETS:
        raise ValueError(f"body over {MAX_FILE_OCTETS} octets: {url}")
    if length is not None and length.isdigit() and len(body) != int(length):
        raise OSError(f"body of {len(body)} octets, {length} announced: {url}")
    return body


async def https_get(url: str) -> bytes:
    """The body at ``url`` (HTTPS only), fetched with ``urllib`` in a thread.

    ``FileNotFoundError`` for a 404, ``OSError`` for other transport failures and a short body,
    ``ValueError`` for another scheme or a body over ``MAX_FILE_OCTETS``. It is the default
    transport of :func:`follow`; it has not been run against RouteViews.
    """
    return await asyncio.to_thread(_download, url)


def _listing_url(collector: str, month: datetime.date) -> str:
    prefix = "" if collector == ROUTEVIEWS_UNPREFIXED else f"/{collector}"
    return f"https://{ROUTEVIEWS_HOST}{prefix}/bgpdata/{month:%Y.%m}/UPDATES/"


def _next_month(month: datetime.date) -> datetime.date:
    return (month + datetime.timedelta(days=31)).replace(day=1)


def _check_bz2(data: bytes) -> None:
    """Decompress ``data`` to the end, so a cut or damaged file is never pinned."""
    total = 0
    with bz2.BZ2File(io.BytesIO(data)) as stream:
        while chunk := stream.read(1 << 20):
            total += len(chunk)
            if total > MAX_PLAIN_OCTETS:
                raise ValueError(f"file decompresses to over {MAX_PLAIN_OCTETS} octets")


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp = tempfile.mkstemp(dir=path.parent, prefix=".follow-", suffix=".part")
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(data)
        retry_denied(lambda: os.replace(temp, path))
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


@dataclass
class _Cursor:
    """Where one collector stands: the last file finished and the first month worth listing."""

    collector: str
    source: str
    last: datetime.datetime | None
    month: datetime.date


async def follow(
    collectors: Sequence[str],
    since: datetime.datetime,
    *,
    directory: Path,
    ledger: Ledger,
    store: StateStore,
    transport: Callable[[str], Awaitable[bytes]] = https_get,
    clock: Callable[[], datetime.datetime] | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    gate: budget.Gate | None = None,
    interval: datetime.timedelta = UPDATE_INTERVAL,
    poll_interval: datetime.timedelta | None = None,
    max_files: int = 4,
    max_polls: int | None = None,
    stats: mrt.Stats | None = None,
    tolerant: bool = False,
    on_gap: Callable[[Gap], None] | None = None,
    on_error: Callable[[str, Exception], None] | None = None,
) -> AsyncGenerator[Event]:
    """Yield the events of RouteViews update files as they appear (behaviour defined by design).

    Each poll lists the UPDATES directory of every collector, fetches the new files in time
    order, pins each in ``ledger`` and yields its events with the collector as ``source``. See
    the module docstring for what is assumed about the site.

    * **Start and resume.** With nothing in ``store`` for a collector, files stamped ``since``
      (aware, UTC) or later are read. Otherwise the checkpoint of ``routeviews/<collector>``
      wins and ``since`` is ignored. A checkpoint is written only once every event of a file has
      been taken and the next one asked for, so delivery is at least once: a file that was
      interrupted is read again from its start, a finished one never.
    * **Files** are kept in ``directory/<collector>/`` and are not removed. One already there
      with the pinned digest is not fetched again. A download is decompressed to the end before
      it is pinned. A file whose digest differs from its pin raises
      :class:`ArchiveChangedError`.
    * **Gaps.** A file is taken only once ``interval`` has passed since its stamp. A hole before
      the next file is passed to ``on_gap`` and reading goes on; a file that appears later with
      an older stamp is not read.
    * **Politeness.** One request at a time through ``gate`` (default: at least a second apart,
      the owner's rule in ``tools/feeds/fetch_corpus.py``), at most ``max_files`` files per
      collector per poll, two listings per collector per poll, and ``poll_interval`` (default
      ``interval``) of sleep between polls.
    * **Errors.** A failed listing or download (``OSError``, ``ValueError``, ``EOFError``, an
      HTTP protocol error) is passed to ``on_error`` with the URL, ends that collector's poll
      and adds the gate's backoff to the next sleep. Nothing is skipped. A missing listing
      (``FileNotFoundError``) is reported and read as empty. Errors of the ledger, the store and
      the MRT reading propagate; ``stats`` and ``tolerant`` are those of
      :func:`bgpspy.feeds.mrt.events_from_stream`.

    ``max_polls`` ends the iteration after that many polls; ``None`` polls until closed.
    ``ValueError``, on first iteration, for unusable arguments.
    """
    if since.utcoffset() != datetime.timedelta(0):
        raise ValueError("since must be an aware UTC time")
    pause = interval if poll_interval is None else poll_interval
    if interval <= datetime.timedelta(0) or pause <= datetime.timedelta(0):
        raise ValueError("interval and poll_interval must be positive")
    if max_files < 1 or (max_polls is not None and max_polls < 1):
        raise ValueError("max_files and max_polls must be at least 1")
    if tolerant and stats is None:
        raise ValueError("a tolerant reading needs a Stats to count what it skips")
    if isinstance(collectors, str) or not collectors or len(set(collectors)) != len(collectors):
        raise ValueError("collectors must be a non-empty sequence without repeats")
    if not all(_SEGMENT.fullmatch(c) for c in collectors):
        raise ValueError(f"not a collector name among {list(collectors)!r}")
    # spacing is measured on the injected clock when there is one, else on the monotonic clock
    injected = clock
    spacing = time.monotonic if injected is None else (lambda: injected().timestamp())
    if clock is None:

        def clock() -> datetime.datetime:
            return datetime.datetime.now(datetime.UTC)

    if gate is None:
        second = datetime.timedelta(seconds=1)
        gate = budget.Gate(
            budget.policy(
                1,
                second,
                min_interval=second,
                retry_base=datetime.timedelta(minutes=1),
                retry_max=datetime.timedelta(hours=1),
            ),
            clock=spacing,
            sleep=sleep,
        )

    cursors = []
    for collector in collectors:
        source = f"routeviews/{collector}"
        stored = store.resume(source)
        last = None
        if stored is not None:
            try:
                last = parse_name(stored.position).timestamp
            except ValueError as error:
                raise StateError(f"checkpoint of {source} names no archive file") from error
        month = (since if last is None else last).date().replace(day=1)
        cursors.append(_Cursor(collector, source, last, month))

    def failed(url: str, error: Exception) -> None:
        if on_error is not None:
            on_error(url, error)

    async def get(url: str) -> bytes:
        async with gate.slot():
            return await transport(url)

    async def fetch(collector: str, name: str, url: str) -> Path:
        path = Path(directory) / collector / name
        pinned = ledger.pinned(name, collector=collector)
        if pinned is not None and path.is_file() and sha256_file(path)[1] == pinned:
            return path
        data = await get(url)
        _check_bz2(data)
        _write(path, data)
        return path

    polls = failures = 0
    while True:
        errors = False
        for cursor in cursors:
            taken = 0
            month = cursor.month
            for _ in range(_MAX_LISTINGS):
                now = clock()
                if month > now.date():
                    break
                base = _listing_url(cursor.collector, month)
                try:
                    page = await get(base)
                    entries = parse_index(page.decode("utf-8", "replace")).entries
                except FileNotFoundError as error:
                    failed(base, error)
                    entries = ()
                except (OSError, ValueError, http.client.HTTPException) as error:
                    failed(base, error)
                    errors = True
                    break
                new = {
                    e.name.timestamp: e.name
                    for e in entries
                    if e.name.kind == "updates"
                    and e.name.compression == "bz2"
                    and f"{e.name.timestamp:%Y%m}" == f"{month:%Y%m}"
                    and (
                        e.name.timestamp >= since
                        if cursor.last is None
                        else e.name.timestamp > cursor.last
                    )
                    and e.name.timestamp + interval <= now
                }
                for stamp in sorted(new)[: max_files - taken]:
                    name = new[stamp].name
                    try:
                        path = await fetch(cursor.collector, name, base + name)
                    except (OSError, ValueError, EOFError, http.client.HTTPException) as error:
                        failed(base + name, error)
                        errors = True
                        break
                    checked = ledger.check(path, collector=cursor.collector)
                    if checked.status == "mismatch":
                        raise ArchiveChangedError(
                            f"{cursor.collector}/{name} is {checked.sha256},"
                            f" pinned {checked.expected}"
                        )
                    expected = since if cursor.last is None else cursor.last + interval
                    missing = stamp - expected
                    # before the first file, less than one interval after ``since`` is no hole
                    least = interval if cursor.last is None else datetime.timedelta(minutes=1)
                    if missing >= least and on_gap is not None:
                        on_gap(Gap(cursor.source, expected, stamp, "no archive file"))
                    count = 0
                    with bz2.open(path, "rb") as stream:
                        for event in mrt.events_from_stream(
                            stream, source=cursor.collector, stats=stats, tolerant=tolerant
                        ):
                            count += 1
                            yield event
                    previous = store.resume(cursor.source)
                    written = clock()
                    if previous is not None:  # a clock stepped back must not look like a rewind
                        written = max(
                            written, datetime.datetime.fromisoformat(previous.updated_utc)
                        )
                    store.checkpoint(
                        Checkpoint(cursor.source, name, count, checked.sha256, written.isoformat())
                    )
                    cursor.last = stamp
                    cursor.month = month
                    taken += 1
                if new:
                    break  # what is left of this month comes before any later one
                following = _next_month(month)
                closed = datetime.datetime.combine(following, datetime.time(), datetime.UTC)
                if month == cursor.month and now >= closed + _MONTH_CLOSED_AFTER:
                    cursor.month = following
                month = following
        polls += 1
        if max_polls is not None and polls >= max_polls:
            return
        wait = pause
        if errors:
            wait += gate.next_retry_delay(failures)
            failures += 1
        else:
            failures = 0
        await sleep(wait.total_seconds())
