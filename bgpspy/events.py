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
* A prefix both withdrawn and announced for one AFI and SAFI in one UPDATE is only announced
  (RFC 4271 section 4.3 for the IPv4 fields; RFC 4760 section 3 leaves the MP forms undefined, and
  they are treated the same way here).
* ``as_path`` is the AS_PATH value as received, except from a peer without four-octet AS numbers
  that also sent AS4_PATH: then it is the path rebuilt by RFC 6793 section 4.2.3, written with
  four-octet numbers, because an Event has no place for AS4_PATH.

An Event has no SAFI: unicast and multicast prefixes (RFC 4760 section 6) look alike. A family whose
NLRI ``pathattr`` does not decode makes no event and is counted in :attr:`EventMapper.undecoded`.
The session negotiates no ADD-PATH, so no event has a ``path_id``.
"""

from __future__ import annotations

import collections
import datetime

from bgpfeed.model import Event, EventKind, Network, Peer, SessionState
from pathattr.aspath import AS_TRANS, encode_as_path
from pathattr.attribute import Action, AttrType, decode_attributes
from pathattr.nlri import parse_mp_reach, parse_mp_unreach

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
_IPV4_UNICAST = (1, 1)

_Route = tuple[tuple[int, int], Network]  # <AFI, SAFI> and prefix


class EventMapper:
    """Map the outputs of one peering to events. Feed it every output, in order.

    ``peer`` is the caller's statement of who the neighbour is: a session's outputs name neither
    its address nor its AS. ``source`` is recorded on every event. Everything the peer chose is
    untrusted data.
    """

    def __init__(self, peer: Peer, *, source: str = "bgpspy") -> None:
        self.peer = peer
        self.source = source
        self.undecoded: collections.Counter[tuple[int, int]] = collections.Counter()
        """MP attributes seen, by <AFI, SAFI>, whose routes could not be reported."""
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
        update = received.update
        # Session ends the connection instead of delivering these; nothing in one can be trusted.
        if update.action >= Action.AFI_SAFI_DISABLE:
            return []
        withdrawn: list[_Route] = [(_IPV4_UNICAST, p) for p in update.withdrawn]
        announced: list[_Route] = [(_IPV4_UNICAST, p) for p in update.nlri]
        for attribute in update.attributes:
            if attribute.type_code == AttrType.MP_REACH_NLRI:
                reach = parse_mp_reach(attribute.value)
                family = (reach.afi, reach.safi)
                if reach.nlri is None:
                    self.undecoded[family] += 1
                announced += [(family, entry.prefix) for entry in reach.nlri or ()]
            elif attribute.type_code == AttrType.MP_UNREACH_NLRI:
                unreach = parse_mp_unreach(attribute.value)
                family = (unreach.afi, unreach.safi)
                if unreach.nlri is None:
                    self.undecoded[family] += 1
                withdrawn += [(family, entry.prefix) for entry in unreach.nlri or ()]

        replaced = set(announced)
        events = [
            Event(
                when,
                self.source,
                self.peer,
                EventKind.WITHDRAW,
                prefix=prefix,
                four_octet_as=received.four_octet_as,
            )
            for family, prefix in withdrawn
            if (family, prefix) not in replaced
        ]
        treat = update.action == Action.TREAT_AS_WITHDRAW
        as_path, four_octet_as = (None, received.four_octet_as) if treat else _as_path(received)
        events += [
            Event(
                when,
                self.source,
                self.peer,
                EventKind.WITHDRAW if treat else EventKind.ANNOUNCE,
                prefix=prefix,
                as_path=as_path,
                four_octet_as=four_octet_as,
                reason="treat-as-withdraw" if treat else "",
            )
            for _, prefix in announced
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
