"""deterministic re-evaluation of history against a rule set.

`fixture_loader` reads a recorded observation set from disk or memory, so a replay is a fixture and not a network call. `reevaluate` judges the routes in such a set against a given set of RPKI and IRR data.

RFC 9324 (read in full 2026-12-23, no errata) says a speaker must not need a route refresh when new RPKI data arrives: section 4 has routes dropped by Route Origin Validation kept, so they can be judged again, and section 5 requires the full Adj-RIB-In or at least those. A recorded observation set holds every UPDATE as received, before any policy, so `reevaluate` judges it again under new data without asking a peer for anything. It drops no route and does not change the set. It is not a BGP speaker: the section 4 operator control belongs to one.
"""

from __future__ import annotations

import datetime
import enum
import os
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from .observe import Observation, Vantage
from .origin import IrrRoute, OriginVerdict, Vrp, check_origin, route_origin_asn
from .visibility import Network, route_changes

__all__ = [
    "Ending",
    "Reevaluation",
    "Rules",
    "fixture_loader",
    "reevaluate",
]


@dataclass(frozen=True, slots=True)
class Rules:
    """The data routes are judged against: VRPs, and optionally IRR route objects and the registries asked."""

    vrps: Iterable[Vrp]
    irr: Iterable[IrrRoute] = ()
    irr_sources: Iterable[str] = ()

    def __post_init__(self) -> None:
        for name in ("vrps", "irr", "irr_sources"):
            object.__setattr__(self, name, tuple(getattr(self, name)))


class Ending(enum.Enum):
    """Why a route stopped being held."""

    WITHDRAWN = "withdrawn"  # by the peer, or as RFC 7606 treat-as-withdraw
    REPLACED = "replaced"  # announced again for the same prefix and path
    UNREADABLE = "unreadable"  # a later UPDATE from this peer could not be trusted


@dataclass(frozen=True, slots=True)
class Reevaluation:
    """One announced route judged against the rules.

    ``observation`` is the record that announced it (its time, vantage and octets). ``ended_at`` is None while the set still shows the route as held.
    """

    observation: Observation
    prefix: Network
    path_id: int | None
    origin: int | None
    verdict: OriginVerdict
    ended_at: datetime.datetime | None = None
    ended_by: Ending | None = None


def fixture_loader(recorded: bytes | str | os.PathLike[str]) -> tuple[Observation, ...]:
    """Load a recorded observation set (design), in the order recorded.

    ``recorded`` is the set itself as ``bytes``, or the path of a file holding it: the concatenated `observe.Observation.to_bytes` lines, so writing the result back gives the same bytes. An empty set gives an empty tuple; it says nothing about what was consulted (see `visibility.Consultation`). The whole set is read into memory.

    Raises:
        OSError: the file cannot be read.
        ValueError: a line is not a stored observation, or the last one is cut short.
    """
    data = recorded if isinstance(recorded, bytes) else Path(recorded).read_bytes()
    *lines, rest = data.split(b"\n")
    if rest:
        raise ValueError(f"record {len(lines) + 1}: cut short, no newline at its end")
    found = []
    for number, line in enumerate(lines, start=1):
        try:
            found.append(Observation.from_bytes(line + b"\n"))
        except ValueError as error:
            raise ValueError(f"record {number}: {error}") from error
    return tuple(found)


def reevaluate(
    store: Iterable[Observation], rules: Rules, since: datetime.datetime
) -> list[Reevaluation]:
    """Judge again, under ``rules``, every unicast route held at or after ``since`` (RFC 9324).

    ``store`` is a recorded observation set from its beginning (`fixture_loader`), since a route announced before ``since`` and never touched is still held. Observations are applied in time order, equal times in the order given, and the answer is in the order the routes were announced. It depends on the arguments only.

    Every route is judged and none is filtered, whatever its state, so a route Invalid under old data is there to become Valid under new data (RFC 9324 section 4). The path is the one received; the RFC 9774 AS_SET finding is beside the state in ``verdict.as_set``.

    An UPDATE that cannot be trusted ends every route held from that peer (`Ending.UNREADABLE`), and what it announced itself is not in the answer. A session loss is not an observation, so routes stay held across one.

    Raises:
        ValueError: ``since`` is not timezone-aware UTC.
    """
    if since.utcoffset() != datetime.timedelta(0):
        raise ValueError("since must be timezone-aware UTC")
    found: list[Reevaluation | None] = []
    # vantage -> (prefix, path id) -> index in `found`
    held: dict[Vantage, dict[tuple[Network, int | None], int]] = {}

    def end(index: int, at: datetime.datetime, why: Ending) -> None:
        route = found[index]
        if route is None:
            return
        # Over before the window: not part of the answer.
        if at <= since and route.observation.at < since:
            found[index] = None
            return
        found[index] = replace(route, ended_at=at, ended_by=why)

    for observation in sorted(store, key=lambda o: o.at):
        vantage = observation.source.vantage
        routes = held.setdefault(vantage, {})
        changes = route_changes(observation)
        if changes is None:
            for index in routes.values():
                end(index, observation.at, Ending.UNREADABLE)
            routes.clear()
            continue
        for prefix, path_id, announce, segments in changes:
            previous = routes.pop((prefix, path_id), None)
            if previous is not None:
                why = Ending.REPLACED if announce else Ending.WITHDRAWN
                end(previous, observation.at, why)
            if not announce:
                continue
            origin = None if segments is None else route_origin_asn(segments, vantage.peer_asn)
            verdict = check_origin(
                prefix, origin, rules.vrps, rules.irr, rules.irr_sources, segments=segments
            )
            routes[prefix, path_id] = len(found)
            found.append(Reevaluation(observation, prefix, path_id, origin, verdict))
    return [route for route in found if route is not None]
