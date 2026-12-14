# Changelog

## Unreleased

- `pathattr`, `asnkit`, `bgpfeed`, `bmpkit` and `routevalid` are now modules of `bgpspy`. Imports change:
  `pathattr` to `bgpspy.codec`, `asnkit` to `bgpspy.archive`, `bgpfeed` to `bgpspy.feeds` (`bgpfeed.model` to
  `bgpspy.model`), `bmpkit` to `bgpspy.bmp`, `routevalid` to `bgpspy.validate`, and the speaker to
  `bgpspy.speaker`. The `mrt`, `feeds`, `codec`, `paths` and `events` extras are gone.
- `rpslkit` is now `bgpspy.irr`.
- One `bgpspy` command in place of six.

Changes before the merge: [codec](docs/codec/CHANGELOG.md), [speaker](docs/speaker/CHANGELOG.md),
[archive](docs/archive/CHANGELOG.md), [feeds](docs/feeds/CHANGELOG.md), [bmp](docs/bmp/CHANGELOG.md),
[validate](docs/validate/CHANGELOG.md), [irr](docs/irr/CHANGELOG.md).
