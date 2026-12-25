# Changelog

## Unreleased

- Implemented, where 0.0.1 raised `NotImplementedError`: `archive.rov.annotate`; `irr` `matches_prefix`, `origins`,
  `conflicts` and rtr-set expansion; `validate` `observe.record`, `visibility.announcers`, `score.confidence`,
  `event.emit`, `replay.reevaluate` and `leak.check_path`. These are library functions; the `bgpspy` command has no new
  subcommand or option.
- New: on-disk dump indexes (`archive`), a WHOIS-backed set store and filter-set and peering-set parsing (`irr`),
  evidence bundles and `replay.fixture_loader` (`validate`), and an opt-in idle timeout and per-peer IBGP or EBGP
  detection (`bmp`).
- Behaviour change: `irr.objects.route_view` now refuses a route prefix with a range operator.
- `bgpspy.updates` holds the UPDATE to event mapping that `feeds` and `bmp` share.
- Still not implemented: `feeds.ris.subscribe`, `feeds.routeviews.follow` and `validate.leak.infer_relationships`.

Details: [archive](docs/archive/CHANGELOG.md), [bmp](docs/bmp/CHANGELOG.md), [feeds](docs/feeds/CHANGELOG.md),
[irr](docs/irr/CHANGELOG.md), [validate](docs/validate/CHANGELOG.md).

## 0.0.1 - 2026-12-14

- `pathattr`, `asnkit`, `bgpfeed`, `bmpkit` and `routevalid` are now modules of `bgpspy`. Imports change:
  `pathattr` to `bgpspy.codec`, `asnkit` to `bgpspy.archive`, `bgpfeed` to `bgpspy.feeds` (`bgpfeed.model` to
  `bgpspy.model`), `bmpkit` to `bgpspy.bmp`, `routevalid` to `bgpspy.validate`, and the speaker to
  `bgpspy.speaker`. The `mrt`, `feeds`, `codec`, `paths` and `events` extras are gone.
- `rpslkit` is now `bgpspy.irr`.
- One `bgpspy` command in place of six.

Changes before the merge: [codec](docs/codec/CHANGELOG.md), [speaker](docs/speaker/CHANGELOG.md),
[archive](docs/archive/CHANGELOG.md), [feeds](docs/feeds/CHANGELOG.md), [bmp](docs/bmp/CHANGELOG.md),
[validate](docs/validate/CHANGELOG.md), [irr](docs/irr/CHANGELOG.md).
