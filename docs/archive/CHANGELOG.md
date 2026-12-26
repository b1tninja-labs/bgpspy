# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

### Added

- `bgpspy archive lookup`: longest-prefix match of addresses against one local TABLE_DUMP_V2 dump, as JSON lines. It
  gives no validation state. It replaces the command line that only said it was not written.
- `names.parse_path`, `history.Archive.add_mirrored`: the collector and dump time of a RouteViews or RIS file from
  its name and directory layout. A path that does not say the collector is refused.
- `rov.annotate`: the RFC 6811 state of each RIB row against caller-supplied VRPs. The classifier (`bgpspy.validate.origin.rov_state`) is passed in, so the rule stays defined once and `archive` does not import `validate`.
  `rov.annotate` was a stub in 0.0.1. It returns an `Annotation` per row, takes the VRPs from the caller and raises
  `AsPathError` for a row whose origin cannot be read, unless `on_skip` is given.
- `history.Archive.save_index`, `history.Archive.add_index`, `indexfile`: a versioned, SHA-256 hashed index file per dump ([format](index-format.md)), so a lookup does not re-read the dump.
  The file is read as untrusted input and is at most 512 MiB unless `max_size` says otherwise. Its hash finds damage
  and is not a signature; pin the returned digest with `expected_sha256`. Memory and time for a full RIB are not
  measured. The `bgpspy` command has no option for it.

### Changed

- The skip reason for TABLE_DUMP_V2 subtype 7 now names GEO_PEER_TABLE (RFC 6397 section 4.1); it is still not
  decoded.

### Fixed

- On Windows, `write_index` retries for about a second when another handle has the file open, then raises.

## 0.0.1 - 2026-12-14

### Added

- `mrt.parse_rib_afi_safi`, `mrt.parse_rib_generic`: TABLE_DUMP_V2 RIB records, subtypes 2-6 and the RFC 8050 ADD-PATH subtypes 8-12.
- `mrt.parse_bgp4mp`, `mrt.iter_bgp4mp`: BGP4MP and BGP4MP_ET message and state-change records, including the `_AS4`, `_LOCAL` and `_ADDPATH` variants.
- `rib.iter_rib_entries`, `rib.origin_of`: one row per RIB entry with the AS_PATH octets cut out raw, and the RFC 6811 section 2 origin with an AS_SET reported as ambiguous.
- `history.Archive`, `history.lookup`, `history.lookup_asn`: origin AS of an address on a date from local RIB dumps, with the dump and per-origin peer counts as evidence.
- `rib.iter_rib_entries(strict_adjacency=True)`: refuses a RIB record that does not immediately follow the PEER_INDEX_TABLE (RFC 6396 section 4.3.1); the default stays lenient.
- `rib.mp_reach_next_hop`, `rib.next_hop_addresses`: the next hop of the MRT-form MP_REACH_NLRI of a RIB entry (RFC 6396 section 4.3.4).
- `tests/archive/test_mrt_iana.py`: the type and subtype codes checked against the IANA MRT registry, pinned in `tools/archive/corpus.json` (CC0) and read from the cache.
- `tools/archive/fetch_corpus.py` and `tools/archive/corpus.json`: three real MRT files (a RouteViews RIB and one RouteViews and one RIS updates file), fetched into a cache outside the repository and pinned by SHA-256 and size; `tests/archive/test_mrt_corpus.py` reads them end to end and skips loudly without them.

### Changed

- AS_PATH decoding and attribute framing in `rib` now go through `pathattr` (`aspath.parse_as_path`, `attribute.walk`), a sibling by path. `rib.decode_as_path` and `rib.AsSegment` are removed; segments are `bgpspy.codec.aspath.Segment` (re-exported as `rib.Segment`).
- `tests/` is a package, so a sibling checkout on the path cannot shadow it.

The rest of the package is a shell: the public surface exists as typed stubs that raise
`NotImplementedError`, and [ROADMAP.md](../../ROADMAP.md) lists what has to happen first.

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for asnkit.
- `bgpspy.archive.apps` namespace reserved for composition that is not protocol behaviour.
