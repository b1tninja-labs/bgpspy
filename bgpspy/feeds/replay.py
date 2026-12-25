"""Replay recorded MRT updates archives of one collector: its events, what it missed, what was read.

This is the offline stand-in for a live feed: a consumer of :class:`bgpspy.model.Event`, gap and
drop accounting can be tested against dumps a RouteViews or RIS collector published, with no
socket. It is not a live capture. An MRT archive holds BGP messages as the collector received
them, not the JSON of RIS Live and not the arrival of new files that a poller would see, so
nothing here exercises :func:`bgpspy.feeds.ris.subscribe` or
:func:`bgpspy.feeds.routeviews.follow`.

The gap report is read from the file names alone (:func:`bgpspy.feeds.routeviews.find_gaps`): a
file stamped ``t`` is taken to cover ``[t, t + interval)``, and a hole between two files is a
gap. A quiet or truncated period inside a file is not detected.
Record times are delivered as read and are not clipped to that window: the pinned route-views2
file of 2026-11-12 00:00 has events stamped just after 00:15.
"""

from __future__ import annotations

import pathlib
from dataclasses import dataclass
from typing import TYPE_CHECKING

from bgpspy.archive.history import open_dump

from . import mrt, routeviews

if TYPE_CHECKING:
    import datetime
    from collections.abc import Iterable, Iterator

    from ..model import Event, GapReport

__all__ = ["Replay", "open_replay"]


@dataclass(frozen=True)
class Replay:
    """The files of one replay in time order, the gaps between them and their events.

    ``events`` is a one-shot iterator: each file is opened when it is reached, so the ``Stats``
    given to :func:`open_replay` are complete only once ``events`` is exhausted.
    """

    files: tuple[pathlib.Path, ...]
    gaps: GapReport
    events: Iterator[Event]


def open_replay(
    paths: Iterable[pathlib.Path],
    *,
    source: str,
    interval: datetime.timedelta,
    stats: mrt.Stats | None = None,
    tolerant: bool = False,
) -> Replay:
    """Replay the updates files at ``paths``, all taken from the collector ``source``.

    The files are read in the order of the timestamps in their names, whatever order they are
    given in, and ``source`` is recorded on every event and on the gap report. ``interval`` is
    the collector's cadence, which the caller states. ``stats`` and ``tolerant`` are those of
    :func:`bgpspy.feeds.mrt.events_from_stream`, and one ``Stats`` accumulates over all files.

    ``ValueError``, before anything is opened, for no files, a name that is not an archive file
    name, a file that is not an updates file, two files with one timestamp (their events would
    be delivered twice), a non-positive interval, or ``tolerant`` with no ``stats``.
    """
    if tolerant and stats is None:
        raise ValueError("a tolerant reading needs a Stats to count what it skips")
    named = [(routeviews.parse_name(path.name), path) for path in map(pathlib.Path, paths)]
    if any(name.kind != "updates" for name, _ in named):
        raise ValueError("only updates files can be replayed")
    if len({name.timestamp for name, _ in named}) != len(named):
        raise ValueError("two files with the same timestamp would be replayed twice")
    gaps = routeviews.find_gaps([name for name, _ in named], interval=interval, source=source)
    named.sort(key=lambda item: item[0].timestamp)
    files = tuple(path for _, path in named)
    return Replay(files, gaps, _events(files, source, stats, tolerant))


def _events(
    files: tuple[pathlib.Path, ...], source: str, stats: mrt.Stats | None, tolerant: bool
) -> Iterator[Event]:
    for path in files:
        with open_dump(path) as stream:
            yield from mrt.events_from_stream(stream, source=source, stats=stats, tolerant=tolerant)
