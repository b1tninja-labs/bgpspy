# Confidence

Design note for the row `validate.score.confidence()`; the code is `bgpspy/validate/score.py`.

This score is a heuristic of this library. It is not a standard, no RFC defines it, and it is not a probability: nothing
has calibrated it against a labelled corpus (see the row `validate.replay.historical_corpus`). The constants below are
choices.

## Question

`confidence(verdict, observers)` says how much to believe that a route's origin is wrong, from 0 to 1. `verdict` is
`origin.check_origin` for the route; `observers` are the vantages that saw that route with that origin.

## Formula

    value = strength * (1 - 2**-n)

- `n` is the number of distinct peer AS numbers among the observers. One AS feeding two collectors, or two sessions,
  is one observer. So one independent observer gives at most 0.5, two at most 0.75, three at most 0.875.
- `strength = low + (high - low) * p`, with `low` and `high` taken from the RFC 6811 state:

| State | low | high |
|---|---|---|
| Valid | 0.0 | 0.1 |
| NotFound | 0.3 | 0.6 |
| Invalid | 0.8 | 1.0 |

- `p = conflicting / (conflicting + registered)`, counted over the IRR sources in the verdict: `CONFLICTING` means the
  source has route objects for the prefix but none with this origin, `REGISTERED` that it has one with this origin.
  Sources with no object (`ABSENT`) do not count. With no counted source `p` is 0.5.

## Properties

- Adding an observer never lowers the value, because `n` never falls and `1 - 2**-n` never falls with it.
- IRR data cannot move an RPKI state. The state is returned unchanged, the three ranges do not overlap, and `p` only
  places a route inside its range. At equal `n` above 0, any Valid route scores below any NotFound route, and any
  NotFound route below any Invalid one, whatever the registries say.
- Across different `n` the states are not ordered: a NotFound route seen by many can score above an Invalid route seen
  by one.

## Left out

- Vantages that were asked and did not see the route. Counting them against the score would mean that asking one more
  peer could lower it.
- Collector diversity beyond the peer AS, and any relation between peer ASes (one organisation, one upstream).
- The RFC 9774 AS_SET finding, IRR registries' differing reliability, the age of the data, and route leaks
  (`leak.check_path`), which are not about the origin.
