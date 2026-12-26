"""RouteViews and RIPE RIS archive file names, and the collector a mirrored path names.

Operational practice, not a specification; the operators can change it without notice.
A file name is ``kind.YYYYMMDD.HHMM.compression``. The directory layouts read here are the ones
this project has recorded URLs for (``tools/archive/corpus.json``, ``tools/feeds/corpus.json``):

* ``https://archive.routeviews.org/bgpdata/YYYY.MM/{RIBS,UPDATES}/`` is route-views2;
* ``https://archive.routeviews.org/<collector>/bgpdata/YYYY.MM/{RIBS,UPDATES}/`` is another
  RouteViews collector (recorded once, for ``iraq-ixp.bgw``);
* ``https://data.ris.ripe.net/<rrcNN>/YYYY.MM/`` is a RIS collector.

Nothing here does I/O. :func:`parse_path` refuses a path it cannot attribute rather than guess.
"""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass
from pathlib import PurePath

__all__ = ["ArchiveName", "LocatedName", "parse_name", "parse_path"]

ROUTEVIEWS_HOST = "archive.routeviews.org"
ROUTEVIEWS_UNPREFIXED = "route-views2"  # the collector whose bgpdata sits at the host root

_NAME = re.compile(
    r"(?P<kind>updates|rib|bview)\.(?P<date>[0-9]{8})\.(?P<time>[0-9]{4})\.(?P<comp>bz2|gz|xz)"
)
_MONTH = re.compile(r"[0-9]{4}\.[0-9]{2}")
_RIS = re.compile(r"rrc[0-9]{2}")


@dataclass(frozen=True)
class ArchiveName:
    """A parsed archive file name: ``kind`` is ``updates``, ``rib`` or ``bview``."""

    name: str
    kind: str
    timestamp: datetime.datetime
    compression: str


@dataclass(frozen=True)
class LocatedName:
    """A file in an archive layout: the ``collector`` its directories name, and its file name."""

    collector: str
    name: ArchiveName


def parse_name(name: str) -> ArchiveName:
    """Read ``kind.YYYYMMDD.HHMM.compression`` into an :class:`ArchiveName`.

    The timestamp is UTC (the archives name files by UTC). ``ValueError`` for a name of another
    shape, an impossible date or time, or one containing a path separator.
    """
    match = _NAME.fullmatch(name)
    if match is None:
        raise ValueError(f"not an archive file name: {name!r}")
    try:
        stamp = datetime.datetime.strptime(match["date"] + match["time"], "%Y%m%d%H%M").replace(
            tzinfo=datetime.UTC
        )
    except ValueError as error:
        raise ValueError(f"impossible date or time in {name!r}") from error
    return ArchiveName(name, match["kind"], stamp, match["comp"])


def parse_path(path: PurePath | str, *, root: PurePath | str | None = None) -> LocatedName:
    """The collector and file name of a file kept in the operator's directory layout.

    ``root`` is the directory that stands for the archive host's root: the path below it must be
    exactly one of the layouts in the module docstring. Without ``root``, a RouteViews path must
    contain the host directory ``archive.routeviews.org`` (as a mirroring tool writes it),
    because the directory above ``bgpdata`` could otherwise be anything; a RIS path needs only
    ``rrcNN/YYYY.MM/name``.

    ``ValueError`` for a path outside ``root`` or holding ``..``, for another layout, for a
    month directory or ``RIBS``/``UPDATES`` directory that disagrees with the file name, and for
    a compression the operator does not publish (RouteViews ``bz2``, RIS ``gz``).
    """
    given = PurePath(path)
    relative = given if root is None else given.relative_to(PurePath(root))
    parts = relative.parts
    if ".." in parts:
        raise ValueError(f"path holds '..': {str(path)!r}")
    if len(parts) < 3:
        raise ValueError(f"not an archive layout: {str(path)!r}")
    name = parse_name(parts[-1])
    if len(parts) >= 4 and parts[-4] == "bgpdata":
        month, above = parts[-3], parts[:-4]
        if parts[-2] != {"rib": "RIBS", "updates": "UPDATES"}.get(name.kind):
            raise ValueError(f"{name.name} does not belong in {parts[-2]!r}")
        if name.compression != "bz2":
            raise ValueError(f"RouteViews publishes .bz2, not {name.name!r}")
        if root is None:
            if above[-1:] == (ROUTEVIEWS_HOST,):
                collector = ROUTEVIEWS_UNPREFIXED
            elif above[-2:-1] == (ROUTEVIEWS_HOST,):
                collector = above[-1]
            else:
                raise ValueError(
                    f"cannot tell the RouteViews collector of {str(path)!r} without root"
                )
        elif len(above) <= 1:
            collector = above[0] if above else ROUTEVIEWS_UNPREFIXED
        else:
            raise ValueError(f"not the RouteViews layout below root: {str(path)!r}")
    else:
        collector, month = parts[-3], parts[-2]
        if _RIS.fullmatch(collector) is None or (root is not None and len(parts) != 3):
            raise ValueError(f"not an archive layout: {str(path)!r}")
        if name.kind not in ("updates", "bview") or name.compression != "gz":
            raise ValueError(f"RIS publishes updates and bview files as .gz, not {name.name!r}")
    if _MONTH.fullmatch(month) is None or month != f"{name.timestamp:%Y.%m}":
        raise ValueError(f"month directory {month!r} does not match {name.name!r}")
    return LocatedName(collector, name)
