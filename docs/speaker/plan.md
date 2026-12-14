# Plan

Hand-written. `projecthub shells generate --plan bgpspy` does not render a plan for an untiered project
(2026-12-13), so there is no generated copy.

## Position

Untiered and unsequenced (`D:\code\PORTFOLIO.md` section 3). The order of work is the milestone ladder in
[ROADMAP.md](../../ROADMAP.md) section 2.

## Scope

A BGP-4 speaker that is passive and receive-only: the RFC 4271 session state machine, its timers and a TCP
listener. The owner approved this scope and the name on 2026-12-13. Dialling and announcing are milestone M4
and wait for the owner again.

## Depends on

| Project | For | State |
|---|---|---|
| `pathattr` | every message and attribute encoded or decoded | pre-alpha, unpublished; resolved from `../pathattr`, at c777385 or later |

`bgpfeed` is needed only by the `events` extra, `bgpspy.speaker.events`, which imports `bgpspy.model` and so not `asnkit`.

## Not built

Best path selection, policy, route installation, collectors, BMP, and a codec: see ROADMAP.md section 4.

## Next

1. The open M3 rows in ROADMAP.md, among them the Send Hold Timer off Linux and Windows.
2. A test for each thing a `[part]` row says nothing pins.
3. A run against a real router, on a lab the owner names.
