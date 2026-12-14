"""What a session says, as ``bgpfeed.model.Event`` values (the optional ``events`` extra).

This module needs ``bgpfeed``; nothing else in ``bgpspy`` imports it. :class:`EventMapper` takes the
:data:`~bgpspy.session.Output` values of one peering, in order, with the wall-clock time of each,
and returns the events. It reads no clock and keeps no RIB.

* A state change is a PEER_STATE event with the state numbers of RFC 6396 section 4.4.1. Entering
  Established also sets ``session`` to up and leaving it sets down, so ``session`` is None on every
  other transition. The reason of a preceding :class:`~bgpspy.session.Down` goes on the event.
  RFC 4271 section 8.2.2 deletes the peer's routes when the connection is dropped; no WITHDRAW
  events are made for them, so a consumer drops them on ``session`` down.
* An UPDATE is a WITHDRAW event per withdrawn prefix (Withdrawn Routes and MP_UNREACH_NLRI), then
  an ANNOUNCE event per announced prefix (NLRI and MP_REACH_NLRI, RFC 4760 sections 3 and 4).
* Under treat-as-withdraw (RFC 7606 section 2) the announced prefixes are WITHDRAW events too,
  with the reason ``"treat-as-withdraw"``.
* A route leak (:attr:`~bgpspy.session.Received.leaked`, RFC 9234 section 5) is a WITHDRAW event
  with the reason ``"route-leak"``, never an ANNOUNCE. An Event has no place for OTC, so an
  ANNOUNCE does not carry it: read :attr:`~bgpspy.session.Received.otc`.
* A prefix both withdrawn and announced for one AFI and SAFI in one UPDATE is only announced
  (RFC 4271 section 4.3 for the IPv4 fields; RFC 4760 section 3 leaves the MP forms undefined, and
  they are treated the same way here).
* ``as_path`` is the AS_PATH value as received, except from a peer without four-octet AS numbers
  that also sent AS4_PATH: then it is the path rebuilt by RFC 6793 section 4.2.3, written with
  four-octet numbers, because an Event has no place for AS4_PATH.

A family the session disables (:attr:`~bgpspy.session.Received.disabled`) makes no WITHDRAW events:
the consumer reads that attribute and drops the family's routes. A family not in use on the session
makes no event and is counted in :attr:`EventMapper.ignored`. An Event has no SAFI, and the session
negotiates unicast only and no ADD-PATH, so no event has a ``path_id``.
"""

from __future__ import annotations

import collections
import datetime

from bgpfeed.model import Event, EventKind, Network, Peer, SessionState
from pathattr.aspath import AS_TRANS, encode_as_path
from pathattr.attribute import AttrType, decode_attributes

from .session import Down, Output, Received, State, StateChanged

__all__ = ["EventMapper"]

# RFC 6396 section 4.4.1. 2 is Connect, which a passive speaker never visits.
_STATE_NUMBER = {
    State.IDLE: 1,
    State.ACTIVE: 3,
    State.OPEN_SENT: 4,
    State.OPEN_CONFIRM: 5,
    State.ESTABLISHED: 6,
}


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
        """UPDATEs whose routes of an <AFI, SAFI> not in use on the session were left out."""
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
        self.ignored.update(received.ignored)
        treated = received.treated_as_withdrawn
        leaked = received.leaked
        announced = received.announced
        replaced = set(announced) | set(treated) | set(leaked)
        withdrawn = received.withdrawn
        # Withdrawn ends with the treated or the leaked prefixes; never both are non-empty.
        explicit = withdrawn[: len(withdrawn) - len(treated) - len(leaked)]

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

        events = [withdrawal(p, "") for p in explicit if p not in replaced]
        events += [withdrawal(p, "treat-as-withdraw") for p in treated]
        events += [withdrawal(p, "route-leak") for p in leaked]
        if announced:
            as_path, four_octet_as = _as_path(received)
            events += [
                Event(
                    when,
                    self.source,
                    self.peer,
                    EventKind.ANNOUNCE,
                    prefix=prefix,
                    as_path=as_path,
                    four_octet_as=four_octet_as,
                )
                for prefix in announced
            ]
        return events


def _as_path(received: Received) -> tuple[bytes | None, bool]:
    """The AS_PATH octets for an announcement and the width of the AS numbers in them."""
    attributes = received.update.attributes
    raw = next((a.value for a in attributes if a.type_code == AttrType.AS_PATH), None)
    if received.four_octet_as:
        return raw, True
    decoded = decode_attributes(attributes, four_octet_as=False)
    # RFC 6793 section 4.2.3: with both aggregator attributes and an AGGREGATOR AS other than
    # AS_TRANS, AS4_PATH is ignored.
    aggregated_by_old = (
        decoded.aggregator is not None
        and decoded.as4_aggregator is not None
        and decoded.aggregator.asn != AS_TRANS
    )
    path = decoded.effective_as_path
    if decoded.as4_path is None or path is None or aggregated_by_old:
        return raw, False
    return encode_as_path(path, True), True
