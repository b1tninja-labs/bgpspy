"""prefix and AS visibility tracking over collectors and time.

An answer is always about the vantages the caller says it consulted, so it keeps "asked and did not see" apart from "did not ask" and from "cannot tell". This is design; no RFC defines it.

BGP sends changes, so silence in a window proves nothing by itself: a route announced before the window and never touched sends no UPDATE. `NOT_SEEN` therefore needs the caller's assertion (`Consultation.complete_from` and ``complete_until``) that the observations hold the peer's table as of ``complete_from`` (a full initial transfer or a table snapshot recorded as UPDATEs) and every change up to ``complete_until``, with no session loss or gap between, and that interval must span the window. Session state is not an observation, so ending the interval at a session loss is the caller's duty.

Only unicast routes (SAFI 1) for exactly the prefix asked about count; a more or less specific prefix is a different route. A route announced with faults RFC 7606 treats as a withdrawal counts as a withdrawal. An UPDATE whose routes cannot be trusted at all (AFI/SAFI disable or session reset) is counted as unreadable: it rules out `NOT_SEEN` for that peer, because it might have announced the prefix.
"""

from __future__ import annotations

import datetime
import enum
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

from ..codec.attribute import Action, decode_attributes
from ..codec.errors import BgpError
from ..codec.message import Update, decode
from .observe import Address, Observation, Vantage
from .origin import route_origin_asn

__all__ = [
    "Consultation",
    "CoverageState",
    "VantageVisibility",
    "Visibility",
    "announcers",
]

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_UNICAST = 1
_MAX_MESSAGE = 65535
# An observation records no RFC 8950 capability, so an IPv4 route's IPv6 next hop is read as sent.
_ANY_NEXT_HOP = frozenset((1, safi) for safi in (1, 2, 4, 128, 129))


class CoverageState(enum.Enum):
    """What an answer can say about a prefix at one vantage, or over all of those consulted."""

    SEEN = "seen"
    NOT_SEEN = "not seen"
    UNKNOWN = "unknown"


def _utc(moment: datetime.datetime, what: str) -> None:
    if moment.utcoffset() != datetime.timedelta(0):
        raise ValueError(f"{what} must be timezone-aware UTC")


@dataclass(frozen=True, slots=True)
class Consultation:
    """One vantage that was asked, and the interval for which its observations are complete.

    Both times ``None`` means it was asked and no completeness is claimed: it can then be `SEEN` or `UNKNOWN`, never `NOT_SEEN`.
    """

    vantage: Vantage
    complete_from: datetime.datetime | None = None
    complete_until: datetime.datetime | None = None

    def __post_init__(self) -> None:
        if (self.complete_from is None) != (self.complete_until is None):
            raise ValueError("complete_from and complete_until are given together")
        if self.complete_from is not None and self.complete_until is not None:
            _utc(self.complete_from, "complete_from")
            _utc(self.complete_until, "complete_until")
            if self.complete_until < self.complete_from:
                raise ValueError("complete_until is before complete_from")


@dataclass(frozen=True, slots=True)
class VantageVisibility:
    """The answer of one consulted vantage.

    ``origins`` holds the RFC 6811 section 2 Route Origin ASNs of the routes seen, ``None`` standing for its value "NONE" (a path ending in an AS_SET). An empty AS_PATH gives the peer's AS. ``unreadable`` counts the UPDATEs that bear on the window and could not be trusted.
    """

    consultation: Consultation
    state: CoverageState
    origins: frozenset[int | None]
    unreadable: int = 0

    @property
    def vantage(self) -> Vantage:
        return self.consultation.vantage


@dataclass(frozen=True, slots=True)
class Visibility:
    """Who announced ``prefix`` in ``[since, until]``, and who was asked."""

    prefix: Network
    since: datetime.datetime
    until: datetime.datetime
    vantages: tuple[VantageVisibility, ...]

    @property
    def coverage_state(self) -> CoverageState:
        """`SEEN` if any consulted vantage saw it; `NOT_SEEN` only if at least one was consulted and every one of them can say it did not; else `UNKNOWN`."""
        states = {v.state for v in self.vantages}
        if CoverageState.SEEN in states:
            return CoverageState.SEEN
        if states == {CoverageState.NOT_SEEN}:
            return CoverageState.NOT_SEEN
        return CoverageState.UNKNOWN

    @property
    def consulted(self) -> frozenset[Vantage]:
        return frozenset(v.vantage for v in self.vantages)

    @property
    def collectors(self) -> frozenset[str]:
        """The collectors consulted."""
        return frozenset(v.vantage.collector for v in self.vantages)

    @property
    def peers(self) -> frozenset[tuple[Address, int]]:
        """The peers consulted, as (address, AS)."""
        return frozenset((v.vantage.peer_address, v.vantage.peer_asn) for v in self.vantages)

    @property
    def origins(self) -> frozenset[int | None]:
        return frozenset().union(*(v.origins for v in self.vantages))

    def asked(self, vantage: Vantage) -> bool:
        return vantage in self.consulted

    def state_of(self, vantage: Vantage) -> CoverageState:
        """The state at one vantage; `UNKNOWN` for one that was not asked (see `asked`)."""
        for answer in self.vantages:
            if answer.vantage == vantage:
                return answer.state
        return CoverageState.UNKNOWN


# One change to a unicast route in one UPDATE: prefix, path id, and for an announcement True and the
# effective AS_PATH as (segment type, ASNs) pairs; for a withdrawal False and None.
_Path = tuple[tuple[int, tuple[int, ...]], ...]
RouteChange = tuple[Network, int | None, bool, _Path | None]


def route_changes(
    observation: Observation, only: Network | None = None
) -> list[RouteChange] | None:
    """What an UPDATE does to unicast routes, withdrawals first; None when it cannot be trusted.

    ``only`` limits the answer to one exact prefix. `replay.reevaluate` reads routes through this too, so visibility and replay agree on what an UPDATE did.
    """
    source = observation.source
    try:
        update = decode(
            observation.update,
            max_length=_MAX_MESSAGE,
            four_octet_as=source.four_octet_as,
            add_path=source.add_path,
            extended_next_hop=_ANY_NEXT_HOP,
        )
    except BgpError:
        return None
    if not isinstance(update, Update) or update.action >= Action.AFI_SAFI_DISABLE:
        return None
    withdrawn: list[tuple[Network, int | None]] = []
    announced: list[tuple[Network, int | None]] = []
    for index, found in enumerate(update.withdrawn):
        ids = update.withdrawn_path_ids
        withdrawn.append((found, ids[index] if ids else None))
    for index, found in enumerate(update.nlri):
        ids = update.nlri_path_ids
        announced.append((found, ids[index] if ids else None))
    for attribute, into in ((update.mp_unreach, withdrawn), (update.mp_reach, announced)):
        if attribute is not None and attribute.safi == _UNICAST:
            into.extend((e.prefix, e.path_id) for e in attribute.nlri or ())
    if only is not None:
        withdrawn = [route for route in withdrawn if route[0] == only]
        announced = [route for route in announced if route[0] == only]
    changes: list[RouteChange] = [(prefix, path_id, False, None) for prefix, path_id in withdrawn]
    if not announced:
        return changes
    if update.action == Action.TREAT_AS_WITHDRAW:
        return changes + [(prefix, path_id, False, None) for prefix, path_id in announced]
    path = decode_attributes(
        update.attributes,
        four_octet_as=source.four_octet_as,
        add_path=source.add_path,
        extended_next_hop=_ANY_NEXT_HOP,
    ).effective_as_path
    segments = None if path is None else tuple((int(s.type), tuple(s.asns)) for s in path)
    return changes + [(prefix, path_id, True, segments) for prefix, path_id in announced]


# One change to the prefix asked about: (path id, True and the origin) or (path id, False, None).
_Change = tuple[int | None, bool, int | None]


def _changes(observation: Observation, prefix: Network) -> list[_Change] | None:
    """`route_changes` for one prefix, with the Route Origin ASN in place of the path."""
    found = route_changes(observation, prefix)
    if found is None:
        return None
    peer = observation.source.vantage.peer_asn
    return [
        (path_id, announce, None if segments is None else route_origin_asn(segments, peer))
        for _, path_id, announce, segments in found
    ]


def _answer(
    consultation: Consultation,
    observations: list[Observation],
    prefix: Network,
    since: datetime.datetime,
    until: datetime.datetime,
) -> VantageVisibility:
    start, end = consultation.complete_from, consultation.complete_until
    complete = start is not None and end is not None and start <= since and end >= until
    held: dict[int | None, int | None] = {}  # path id -> origin, the routes carried to `since`
    seen: set[int | None] = set()
    unreadable = 0
    opened = False  # the routes held at `since` have been counted
    for observation in observations:
        at = observation.at
        in_window = at >= since
        if in_window and not opened:
            seen.update(held.values())
            opened = True
        # State from before the window is carried only inside a complete interval that reaches it.
        trusted = start is not None and end is not None and start <= at <= end and end >= since
        changes = _changes(observation, prefix)
        if changes is None:
            if in_window or (start is not None and at >= start):
                unreadable += 1
            held.clear()
            continue
        for path_id, announce, origin in changes:
            if not announce:
                held.pop(path_id, None)
                continue
            if in_window:
                seen.add(origin)
            if trusted:
                held[path_id] = origin
            else:
                held.pop(path_id, None)
    if not opened:
        seen.update(held.values())
    if seen:
        state = CoverageState.SEEN
    elif complete and not unreadable:
        state = CoverageState.NOT_SEEN
    else:
        state = CoverageState.UNKNOWN
    return VantageVisibility(consultation, state, frozenset(seen), unreadable)


def announcers(
    prefix: str | Network,
    window: datetime.timedelta,
    *,
    observations: Iterable[Observation],
    consulted: Iterable[Consultation],
    until: datetime.datetime,
) -> Visibility:
    """Which of the consulted peers had ``prefix`` in the ``window`` ending at ``until`` (design).

    Both ends of the window are included. Observations of vantages that were not consulted, or later than ``until``, are ignored. Observations are applied in time order, and those with equal times in the order given. No clock is read.

    Raises:
        TypeError: ``prefix`` is neither a string nor an ipaddress network.
        ValueError: the prefix has host bits or is not one, the window is negative, ``until`` is not aware UTC, or a vantage is consulted twice.
    """
    if isinstance(prefix, str):
        prefix = ipaddress.ip_network(prefix)
    if not isinstance(prefix, ipaddress.IPv4Network | ipaddress.IPv6Network):
        raise TypeError("prefix must be a string or an ipaddress network")
    if window < datetime.timedelta(0):
        raise ValueError("window must not be negative")
    _utc(until, "until")
    since = until - window
    asked: dict[Vantage, list[Observation]] = {}
    consultations = tuple(consulted)
    for consultation in consultations:
        if consultation.vantage in asked:
            raise ValueError(f"vantage consulted twice: {consultation.vantage}")
        asked[consultation.vantage] = []
    for observation in observations:
        found = asked.get(observation.source.vantage)
        if found is not None and observation.at <= until:
            found.append(observation)
    answers = tuple(
        _answer(c, sorted(asked[c.vantage], key=lambda o: o.at), prefix, since, until)
        for c in consultations
    )
    return Visibility(prefix, since, until, answers)
