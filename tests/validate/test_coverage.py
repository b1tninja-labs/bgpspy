"""The typed coverage state travels with every visibility answer."""

from __future__ import annotations

import datetime

from bgpspy.validate.observe import record
from bgpspy.validate.visibility import Consultation, CoverageState, announcers

from .observed import PREFIX, announce, at, source, vantage

WINDOW = datetime.timedelta(minutes=10)


def test_coverage_state():
    saw = record(announce(64500), source(1), at(1))
    complete = Consultation(vantage(2), at(-60), at(10))
    partial = Consultation(vantage(3), at(5), at(10))
    silent = Consultation(vantage(4))
    seer = Consultation(vantage(1))

    def state(*consulted):
        answer = announcers(PREFIX, WINDOW, observations=[saw], consulted=consulted, until=at(10))
        assert isinstance(answer.coverage_state, CoverageState)
        assert all(isinstance(v.state, CoverageState) for v in answer.vantages)
        return answer.coverage_state

    assert state() is CoverageState.UNKNOWN  # nobody asked is not "not seen"
    assert state(complete) is CoverageState.NOT_SEEN
    assert state(partial) is CoverageState.UNKNOWN
    assert state(silent) is CoverageState.UNKNOWN
    assert (
        state(complete, partial) is CoverageState.UNKNOWN
    )  # one that cannot say spoils "not seen"
    assert state(seer, partial) is CoverageState.SEEN  # positive evidence needs no completeness
    assert {s.value for s in CoverageState} == {"seen", "not seen", "unknown"}
