"""``ris.ReconnectPolicy``: row ``ris.reconnect_policy`` (the sans-IO part).

The delays are the budget's own full-jitter backoff; here the random generator is replaced by one
that always answers the top of the range, so each delay equals its ceiling and the tests can say
exactly how many attempts the policy has counted.
"""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

import pytest

from bgpspy.feeds.budget import Gate, policy
from bgpspy.feeds.ris import ReconnectPolicy
from bgpspy.model import Gap

T0 = datetime(2026, 11, 12, 12, 0, tzinfo=UTC)


def s(seconds: float) -> timedelta:
    return timedelta(seconds=seconds)


class _Ceiling(random.Random):
    def uniform(self, a: float, b: float) -> float:
        return b


def make(stable: float = 60.0) -> ReconnectPolicy:
    budget = policy(1, s(0), min_interval=s(0), retry_base=s(1), retry_max=s(30))
    return ReconnectPolicy(Gate(budget, rng=_Ceiling()), "ris-live", stable_after=s(stable))


def test_failed_attempts_back_off_and_the_gap_starts_at_the_first_loss():
    p = make()
    assert p.connected(T0) is None  # the first connection: nothing was lost
    lost = T0 + s(100)
    delays = [p.connection_lost(lost + s(i)) for i in range(7)]
    assert delays == [s(1), s(2), s(4), s(8), s(16), s(30), s(30)]  # doubling, then capped
    gap = p.connected(lost + s(50))
    assert gap == Gap("ris-live", lost, lost + s(50), "disconnected")


def test_a_connection_that_lasted_resets_the_backoff_and_a_flapping_one_does_not():
    p = make(stable=60)
    p.connected(T0)
    assert p.connection_lost(T0 + s(10)) == s(1)  # up 10 s: not stable
    p.connected(T0 + s(11))
    assert p.connection_lost(T0 + s(12)) == s(2)  # up 1 s: backoff goes on
    p.connected(T0 + s(14))
    assert p.attempt == 2
    assert p.connection_lost(T0 + s(14 + 60)) == s(1)  # up exactly stable_after: starts over
    assert p.attempt == 1


def test_each_outage_is_its_own_gap_and_a_loss_without_time_is_none():
    p = make()
    p.connected(T0)
    p.connection_lost(T0 + s(5))
    first = p.connected(T0 + s(9))
    p.connection_lost(T0 + s(20))
    second = p.connected(T0 + s(20))  # back in the same instant: nothing was missed
    assert first == Gap("ris-live", T0 + s(5), T0 + s(9), "disconnected")
    assert second is None
    p.connection_lost(T0 + s(30))
    third = p.connected(T0 + s(31))
    assert third is not None
    assert third.duration == s(1)


def test_times_must_be_utc_and_in_order():
    p = make()
    with pytest.raises(ValueError, match="UTC"):
        p.connection_lost(datetime(2026, 11, 12, 12, 0))
    with pytest.raises(ValueError, match="UTC"):
        p.connected(datetime(2026, 11, 12, 12, 0, tzinfo=timezone_plus_one()))
    p.connection_lost(T0)
    with pytest.raises(ValueError, match="earlier than the first loss"):
        p.connection_lost(T0 - s(1))
    with pytest.raises(ValueError, match="before the loss"):
        p.connected(T0 - s(1))
    p.connected(T0 + s(1))
    with pytest.raises(ValueError, match="before it was made"):
        p.connection_lost(T0)


def test_a_refused_connected_keeps_the_outage_so_the_gap_is_not_lost():
    # review-F finding 4: connected() cleared the loss before it validated the time
    p = make()
    p.connected(T0)
    p.connection_lost(T0 + s(100))
    with pytest.raises(ValueError, match="before the loss"):
        p.connected(T0 + s(50))
    assert p.connected(T0 + s(130)) == Gap("ris-live", T0 + s(100), T0 + s(130), "disconnected")


def test_a_refused_connection_lost_changes_nothing():
    p = make()
    p.connected(T0 + s(10))
    with pytest.raises(ValueError, match="before it was made"):
        p.connection_lost(T0)
    # the refused call neither opened an outage nor ended the connection nor counted an attempt
    assert p.attempt == 0
    p.connection_lost(T0 + s(40))
    assert p.connected(T0 + s(50)) == Gap("ris-live", T0 + s(40), T0 + s(50), "disconnected")
    q = make()
    q.connected(T0 + s(10))
    with pytest.raises(ValueError, match="before it was made"):
        q.connection_lost(T0)
    assert q.connected(T0 + s(20)) is None  # no outage was opened by the refused call


def test_stable_after_must_be_positive():
    budget = policy(1, s(0), min_interval=s(0), retry_base=s(1), retry_max=s(30))
    with pytest.raises(ValueError, match="stable_after"):
        ReconnectPolicy(Gate(budget), "x", stable_after=s(0))


def timezone_plus_one():
    from datetime import timezone

    return timezone(timedelta(hours=1))
