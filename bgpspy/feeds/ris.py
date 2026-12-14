"""the websocket protocol, viewers and resubscription.

:func:`subscribe` is a placeholder until the milestone named in ROADMAP.md lands: a stub raises
instead of returning a plausible empty value, because a protocol library that silently answers
nothing is worse than one that refuses to answer. :class:`ReconnectPolicy` is the part that needs
no transport: the delay before each reconnect attempt and the gap a lost connection leaves.
"""

from __future__ import annotations

import datetime
from typing import TYPE_CHECKING

from ..model import Gap

if TYPE_CHECKING:
    from typing import Any

    from .budget import Gate

    Sink = Any  # placeholder: give it a real type in the milestone that needs it
    Stream = Any  # placeholder: give it a real type in the milestone that needs it

__all__ = [
    "ReconnectPolicy",
    "subscribe",
]


def _utc(moment: datetime.datetime) -> datetime.datetime:
    if moment.tzinfo is None or moment.utcoffset() != datetime.timedelta(0):
        raise ValueError("ReconnectPolicy needs timezone-aware UTC times")
    return moment


class ReconnectPolicy:
    """When to reconnect a live feed and what the outage cost, with no socket in it (sans-IO).

    The caller reports what happened and when; the policy answers with a delay and a
    :class:`~bgpspy.model.Gap`. It never sleeps and never reads a clock.

    * :meth:`connection_lost` is called each time a connection ends or an attempt fails. It
      returns the delay before the next attempt, from ``gate.next_retry_delay(attempt)`` (full
      jitter, the politeness budget's own backoff), and counts the attempt. The gap starts at
      the first loss of a run of failures, so a failed attempt does not move it.
    * :meth:`connected` is called when a connection is up again. It returns the
      :class:`~bgpspy.model.Gap` from the first loss to now, reason ``"disconnected"`` (``None``
      when there was no loss, or none that took any time), and starts the clock of the new
      connection.
    * A connection that lasted at least ``stable_after`` before it was lost starts the backoff
      over, so one long-lived session followed by a drop is retried quickly, while a feed that
      accepts and drops at once keeps backing off. ``stable_after`` has no default: no figure here
      is taken from an operator's terms, which are operational sources (see
      :mod:`bgpspy.feeds.budget`).

    Nothing is replayed: RIS Live does not hold messages for a client that was away, so the gap
    is real and is reported, not repaired.
    """

    def __init__(self, gate: Gate, source: str, *, stable_after: datetime.timedelta) -> None:
        if stable_after <= datetime.timedelta(0):
            raise ValueError("stable_after must be positive")
        self._gate = gate
        self.source = source
        self.stable_after = stable_after
        self.attempt = 0
        self._lost_at: datetime.datetime | None = None
        self._up_since: datetime.datetime | None = None

    def connection_lost(self, at: datetime.datetime) -> datetime.timedelta:
        """Record a lost connection or a failed attempt at ``at``; the delay before the next."""
        at = _utc(at)
        # Validate everything before changing anything: a refused call leaves the state as it was.
        if self._lost_at is not None and at < self._lost_at:
            raise ValueError("a loss cannot be earlier than the first loss of the outage")
        if self._up_since is not None and at < self._up_since:
            raise ValueError("a connection cannot be lost before it was made")
        attempt = self.attempt
        if self._up_since is not None and at - self._up_since >= self.stable_after:
            attempt = 0
        delay = self._gate.next_retry_delay(attempt)
        if self._lost_at is None:
            self._lost_at = at
        self._up_since = None
        self.attempt = attempt + 1
        return delay

    def connected(self, at: datetime.datetime) -> Gap | None:
        """Record a connection made at ``at``; the gap the outage left, if any."""
        at = _utc(at)
        lost = self._lost_at
        if lost is not None and at < lost:
            # refused before any state changes, so the outage is still on record
            raise ValueError("a connection cannot be made before the loss it follows")
        self._lost_at = None
        self._up_since = at
        if lost is None:
            return None
        if at == lost:
            return None
        return Gap(self.source, lost, at, "disconnected")


async def subscribe(viewers: list, collectors: list, sink: Sink) -> Stream:
    """Pending behaviour defined by design.

    Not implemented yet. See the ``ris.subscribe()`` row in ROADMAP.md; this stub raises
    on purpose so nothing downstream mistakes it for working code.
    """
    raise NotImplementedError("subscribe() is not implemented: design")
