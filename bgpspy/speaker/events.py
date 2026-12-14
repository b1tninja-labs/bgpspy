"""What a session says, as ``bgpspy.model.Event`` values (the optional ``events`` extra).

This module needs ``bgpspy.feeds``; nothing else in ``bgpspy`` imports it. :class:`EventMapper` takes the
:data:`~bgpspy.speaker.session.Output` values of one peering, in order, with the wall-clock time of each,
and returns the events. It reads no clock and keeps no RIB.

* A state change is a PEER_STATE event with the state numbers of RFC 6396 section 4.4.1. Entering
  Established also sets ``session`` to up and leaving it sets down, so ``session`` is None on every
  other transition. The reason of a preceding :class:`~bgpspy.speaker.session.Down` goes on the event.
  RFC 4271 section 8.2.2 deletes the peer's routes when the connection is dropped; no WITHDRAW
  events are made for them, so a consumer drops them on ``session`` down.
* An UPDATE is a WITHDRAW event per withdrawn prefix (Withdrawn Routes and MP_UNREACH_NLRI), then
  an ANNOUNCE event per announced prefix (NLRI and MP_REACH_NLRI, RFC 4760 sections 3 and 4).
* Under treat-as-withdraw (RFC 7606 section 2) the announced prefixes are WITHDRAW events too,
  with the reason ``"treat-as-withdraw"``.
* A route leak (:attr:`~bgpspy.speaker.session.Received.leaked`, RFC 9234 section 5) is a WITHDRAW event
  with the reason ``"route-leak"``, never an ANNOUNCE. An Event has no place for OTC, so an
  ANNOUNCE does not carry it: read :attr:`~bgpspy.speaker.session.Received.otc`.
* Prefixes ignored for their next hop (:attr:`~bgpspy.speaker.session.Received.next_hop_ignored`) are
  WITHDRAW events with the reason ``"next-hop-ignored"``.
* A prefix both withdrawn and announced for one AFI and SAFI in one UPDATE is only announced
  (RFC 4271 section 4.3 for the IPv4 fields; RFC 4760 section 3 leaves the MP forms undefined, and
  they are treated the same way here).
* ``as_path`` and its width are :attr:`~bgpspy.speaker.session.Received.as_information`: the AS_PATH
  value as received, or the path rebuilt by RFC 6793 section 4.2.3. An Event has no place for
  the aggregator.

A family the session disables (:attr:`~bgpspy.speaker.session.Received.disabled`) makes no WITHDRAW events:
the consumer reads that attribute and drops the family's routes. A family not in use on the session
makes no event and is counted in :attr:`EventMapper.ignored`. An Event has no SAFI, and the session
negotiates unicast only and no ADD-PATH, so no event has a ``path_id``.
"""

from __future__ import annotations

import collections
import datetime

from bgpspy.model import Event, EventKind, Network, Peer, SessionState

from .session import (
    Down,
    Output,
    Received,
    State,
    StateChanged,
    prefix_key,
    prefix_keys,
)

__all__ = ["EventMapper"]

# RFC 6396 section 4.4.1. 2 is Connect, which a passive speaker never visits.
_STATE_NUMBER = {
    State.IDLE: 1,
    State.ACTIVE: 3,
    State.OPEN_SENT: 4,
    State.OPEN_CONFIRM: 5,
    State.ESTABLISHED: 6,
}


_IGNORED_FAMILIES = 64


class EventMapper:
    """Map the outputs of one peering to events. Feed it every output, in order.

    ``peer`` is the caller's statement of who the neighbour is: a session's outputs name neither
    its address nor its AS. ``source`` is recorded on every event. Everything the peer chose is
    untrusted data.
    """

    def __init__(self, peer: Peer, *, source: str = "bgpspy") -> None:
        self.peer = peer
        self.source = source
        self.ignored: collections.Counter[tuple[int, int]] = collections.Counter()
        """UPDATEs whose routes of an <AFI, SAFI> not in use on the session were left out; past 64 families
        the rest are counted as <0, 0>."""
        self._down_reason = ""

    def events(self, output: Output, when: datetime.datetime) -> list[Event]:
        """The events of one output, an empty list for one that says nothing about routes.

        ``when`` is timezone-aware UTC (``Event`` refuses anything else).
        """
        if isinstance(output, Received):
            return self._update(output, when)
        if isinstance(output, StateChanged):
            return [self._state(output, when)]
        if isinstance(output, Down):
            # The session reports the reason just before the state change it explains.
            self._down_reason = output.reason
            if output.notification is not None:
                way = "sent" if output.sent else "received"
                code, subcode = output.notification.code, output.notification.subcode
                self._down_reason += f" ({way} code {code}, subcode {subcode})"
        return []

    def _state(self, change: StateChanged, when: datetime.datetime) -> Event:
        session = None
        if change.new is State.ESTABLISHED:
            session = SessionState.UP
        elif change.old is State.ESTABLISHED:
            session = SessionState.DOWN
        reason, self._down_reason = self._down_reason, ""
        return Event(
            when,
            self.source,
            self.peer,
            EventKind.PEER_STATE,
            old_state=_STATE_NUMBER[change.old],
            new_state=_STATE_NUMBER[change.new],
            reason=reason,
            session=session,
        )

    def _update(self, received: Received, when: datetime.datetime) -> list[Event]:
        # Received has already applied RFC 7606 and left out the families not in use.
        for family in received.ignored:
            # The peer chooses these, so only so many get a count of their own.
            known = family in self.ignored or len(self.ignored) < _IGNORED_FAMILIES
            self.ignored[family if known else (0, 0)] += 1
        treated = received.treated_as_withdrawn
        leaked = received.leaked
        announced = received.announced
        ignored = received.next_hop_ignored
        replaced = prefix_keys(announced + treated + ignored + leaked)
        withdrawn = received.withdrawn
        # Withdrawn ends with the ignored prefixes, then the treated or the leaked ones.
        explicit = withdrawn[: len(withdrawn) - len(ignored) - len(treated) - len(leaked)]

        def withdrawal(prefix: Network, reason: str) -> Event:
            return Event(
                when,
                self.source,
                self.peer,
                EventKind.WITHDRAW,
                prefix=prefix,
                four_octet_as=received.four_octet_as,
                reason=reason,
            )

        events = [withdrawal(p, "") for p in explicit if prefix_key(p) not in replaced]
        events += [withdrawal(p, "next-hop-ignored") for p in ignored]
        events += [withdrawal(p, "treat-as-withdraw") for p in treated]
        events += [withdrawal(p, "route-leak") for p in leaked]
        if announced:
            information = received.as_information
            events += [
                Event(
                    when,
                    self.source,
                    self.peer,
                    EventKind.ANNOUNCE,
                    prefix=prefix,
                    as_path=information.as_path,
                    four_octet_as=information.four_octet_as,
                )
                for prefix in announced
            ]
        return events
