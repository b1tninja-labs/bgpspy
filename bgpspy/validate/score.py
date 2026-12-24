"""confidence from collector diversity and disagreement.

`confidence` is a heuristic of this library (design). No RFC or other standard defines it. The formula, and what it leaves out, are in docs/validate/confidence.md.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass

from .observe import Vantage
from .origin import IrrStatus, OriginVerdict, RovState

__all__ = [
    "BANDS",
    "Confidence",
    "confidence",
]

# The strength range of each RFC 6811 state. The ranges are disjoint, so IRR data, which only places
# a route inside its range, cannot make one state score like another.
BANDS: dict[RovState, tuple[float, float]] = {
    RovState.VALID: (0.0, 0.1),
    RovState.NOT_FOUND: (0.3, 0.6),
    RovState.INVALID: (0.8, 1.0),
}


@dataclass(frozen=True, slots=True)
class Confidence:
    """The score and the parts it was made from.

    ``value`` is ``strength`` times ``1 - 2**-observers``. ``rov`` is the RFC 6811 state of the verdict, unchanged.
    """

    value: float
    rov: RovState
    strength: float
    observers: int


def confidence(verdict: OriginVerdict, observers: Iterable[Vantage]) -> Confidence:
    """How much to believe that a route's origin is wrong, from 0 to 1 (design, a library heuristic).

    ``verdict`` is `origin.check_origin` for the route and ``observers`` the vantages that saw that route with that origin, not the ones merely asked. Independent observers are distinct peer AS numbers: one AS feeding several collectors or sessions counts once. Adding an observer never lowers the value; with none it is 0, and one alone cannot exceed 0.5.

    The RFC 6811 state chooses the range of the strength (`BANDS`) and the IRR evidence only the place inside it: the share of the registries with a route object for the prefix whose objects name another origin, or one half when none has any. ``verdict.as_set`` is not used.
    """
    ases = set()
    for observer in observers:
        if not isinstance(observer, Vantage):
            raise TypeError("observers must be Vantage values")
        ases.add(observer.peer_asn)
    statuses = [source.status for source in verdict.irr.by_source]
    conflicting = statuses.count(IrrStatus.CONFLICTING)
    opinions = conflicting + statuses.count(IrrStatus.REGISTERED)
    low, high = BANDS[verdict.rov.state]
    strength = low + (high - low) * (conflicting / opinions if opinions else 0.5)
    value = strength * (1.0 - math.ldexp(1.0, -len(ases)))
    return Confidence(value, verdict.rov.state, strength, len(ases))
