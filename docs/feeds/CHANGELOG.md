# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

### Added

- `bgpspy feeds replay`: the events of local MRT updates files as NDJSON, with what gave no event counted on standard
  error. It replaces the command line that only said it was not written.
- `routeviews.follow`: polls the UPDATES listings of RouteViews collectors and yields the events of each new file,
  resuming from a `StateStore` checkpoint and pinning files in a `Ledger`. Transport, clock and sleep are injectable.
  It is tested on built listings only and has not been run against the site.
- `routeviews.https_get` (its default transport), `routeviews.ArchiveChangedError`, `routeviews.UPDATE_INTERVAL`.

### Changed

- API break: `follow` was a stub taking a `sink`; it is now an async iterator that takes `directory`, `ledger` and
  `store`.
- `parse_name` and `ArchiveName` are defined in `bgpspy.archive.names` and still importable from `routeviews`.
- The mapping of an UPDATE to events in `mrt` is now `bgpspy.updates`, shared with `bgpspy.bmp`. It is meant to give
  the same events as before.

### Fixed

- On Windows, writing a state checkpoint or the RouteViews ledger no longer fails when another handle has the file
  open for a moment: it retries for about a second, then raises.

## 0.0.1 - 2026-12-14

### Fixed

- `mrt` keeps IPv4 routes that have an IPv6 next hop (RFC 8950), which pathattr now refuses unless told
  the capability was negotiated. Needs pathattr at d1eae56 or later.

### Added

- `open_replay` (`replay` module): recorded MRT updates files of one collector as events, with stats and a gap report from the file names, offline.
- `model`: `Event`, `EventKind`, `Peer`, `Gap` and `GapReport`.
- `mrt.iter_updates`, `mrt.events_from_stream`, `mrt.Stats`: BGP4MP updates archives as events, through asnkit's MRT codec and pathattr's BGP decoding, with everything unmapped or malformed counted.
- `ris.ReconnectPolicy`: the delay before each reconnect attempt and the `Gap` an outage leaves, with no socket in it.
- `budget.DropCounter`: drops counted by reason.
- `routeviews.parse_name`, `parse_index`, `find_gaps`, `verify`, `Ledger`: archive file names, directory listings, gaps between files and pinned SHA-256 digests.
- `tools/feeds/fetch_corpus.py`, `tools/feeds/corpus.json`: real RouteViews and RIS directory listings fetched into a cache outside the repository, pinned by SHA-256 and size; `tests/feeds/test_routeviews_corpus.py` parses them and skips loudly without them.

### Changed

- API break: `routeviews.Ledger.check(path, *, collector)` and `Ledger.pinned(name, *, collector)` take a required
  `collector`, and pins are keyed `collector/file name`, because the same archive file name exists on every
  RouteViews collector and a bare-name ledger mixed their digests. A ledger file keyed by bare file name is
  refused with `ValueError` (re-pin it per collector). (review-F finding 3)
- `routeviews.parse_index` leaves `IndexEntry.size` as `None` for a size above 1 PiB (`MAX_LISTED_SIZE`).
- The package namespace is lazy (PEP 562): `import bgpspy.feeds.budget` imports neither asnkit nor pathattr.
- `tests/` is a package, so a sibling checkout on the path cannot shadow it.

### Fixed

- `routeviews.parse_index` raised `OverflowError` for a size of 309 or more digits; it raises only `ValueError`
  now. (review-F finding 2)
- `ris.ReconnectPolicy.connected` and `connection_lost` changed state before validating, so a refused call lost
  the outage gap or opened a false one; they now validate first. (review-F finding 4)
- `routeviews.parse_index` read an nginx listing size with a unit (`394M`, as RIS prints it) as that many octets.

The rest of the package is a shell: the public surface exists as typed stubs that raise
`NotImplementedError`, and [ROADMAP.md](../../ROADMAP.md) lists what has to happen first.

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for bgpfeed.
- `bgpspy.feeds.apps` namespace reserved for composition that is not protocol behaviour.
