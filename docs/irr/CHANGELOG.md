# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

### Added

- `bgpspy irr parse FILE` and `bgpspy irr expand NAME FILE...` (and `python -m bgpspy.irr`): RPSL from local files as
  JSON. No registry is queried. A file over 16 MiB needs `--max-bytes`. `expand` exits 3 when the result is incomplete
  or an object was rejected. They replace a command that only said it was not written.
- `objects.matches_prefix` (a stub in 0.0.1): whether a route or route6 object is for exactly this prefix (RFC 2622
  section 4).
- `resolve.origins` (a stub in 0.0.1): asks the caller's `RouteSource` objects who originates a prefix and returns
  every claim, choosing none. `ObjectSource` serves parsed objects; no server source is built in.
- `compare.conflicts` (a stub in 0.0.1): route objects against RPKI, observed routes against RPKI, and observed
  origins against route objects for the same prefix. Absence is not a conflict.
- `sets.expand` expands an rtr-set to router names and addresses (`Expansion.routers`, RFC 2622 section 5.5,
  RFC 4012 section 4.6); it raised `NotImplementedError` before. `objects.inet_rtr_view` reads `inet-rtr` objects for
  `mbrs-by-ref`.
- `sets.WhoisStore`: a store that reads one WHOIS server, one reply per request, and raises `StoreError` rather than
  take an unclear reply as empty. No inverse-query syntax is built in: without `InverseQueries`, expanding a set that
  needs one raises `NotImplementedError`. A reply cut off between two objects is not detected.
- `objects.filter_set_view`, `objects.peering_set_view` and `exprs.parse_filter`, `exprs.parse_peering`: filter-set
  and peering-set objects and their expressions (RFC 2622 sections 5.4 and 5.6, RFC 4012). AS-path expressions and
  policy attribute tests are kept as text, nothing evaluates a filter, and `NOT` in a peering is refused.

### Changed

- `objects.route_view` refuses a `route` or `route6` value with a range operator (`ValueError`), which it used to
  accept and drop. `ObjectStore` lists such an object in `rejected`.
- A caller's own `Store` needs `inet_rtrs_referring` to expand an rtr-set.
- `sets.ObjectStore` now reads `inet-rtr` objects, so one it cannot read appears in `rejected`.

### Fixed

- `sets.expand` of a route-set no longer repeats the walk of the same as-sets for each route-set that names them.

## 0.0.1 - 2026-12-14

### Added

- `parser.parse` and `parser.parse_lenient`: RFC 2622 section 2 object text with continuation lines,
  comments, attribute order, the exact source text of each object and a source name.
- `ranges`: address prefix ranges and the range operators of RFC 2622 section 2 with the published
  equivalence table as tests; IPv6 under RFC 4012 section 2.4.

- `names`: RPSL object names, reserved words, AS numbers and set names, hierarchical ones included
  (RFC 2622 sections 2 and 5, Appendix B).
- `objects`: typed views of route, route6, aut-num, as-set, route-set and rtr-set objects, with `mp-members`
  (RFC 2622 sections 4 and 5, RFC 4012 sections 3 and 4); what a view cannot read is kept as an issue.
- `sets.expand`, `ObjectStore`, `report`: as-set and route-set expansion with `mbrs-by-ref`, range operators over
  named sets, cycles solved as a least fixed point, depth bound, and every missing, unreadable, ambiguous or
  predefined (`as-any`, `rs-any`) member reported; the RFC 2622 section 5 figures are the tests.
- `client.query` and `client.whois_query`: RFC 3912 over a `bgpfeed.budget.Gate`, with bounded request and response.

### Changed

- `client.query` and `client.whois_query` take a `policy` (`client.SourcePolicy`): an optional allow-list of
  hosts, the ports (default 43 only) and whether IP literals may be used (default no). There is no default
  host list, because no project document names a server and a list that refused every host would break each
  caller, so a caller that wants an allow-list passes one (`NO_HOSTS`, an empty set, refuses all). What does
  change for an existing caller: an IP literal as the source, and a port other than 43, are now refused
  unless the policy allows them. A refused source raises `SourceRefused` (a `ValueError`) before any
  connection.
- `sets.Expansion.complete` is now false for an `ambiguous` set (several conflicting definitions, unioned)
  and for a joining route or aut-num whose `member-of` or `mnt-by` value could not be read (reported as
  `unreadable`). `sets.INCOMPLETE` gains `ambiguous`. A caller that gated on `complete` and used a set
  defined in two sources now sees `False`; read `issues` for the sources. (review-F finding 4)

### Fixed

- An rtr-set member that is a DNS name starting with `rtrs-` (`rtrs-1.example.net`) is a router, not an
  unreadable set name, and an inet-rtr name written absolute, with its trailing dot, is accepted as the same
  router.
- `sets.expand` is no longer quadratic in unreadable members (20 000 of them took 19.8 s) nor in as-set members
  of a route-set that reach a common chain of as-sets. (review-F finding 3)

The rest of the package is a shell: the public surface exists as typed stubs that raise
`NotImplementedError`, and [ROADMAP.md](../../ROADMAP.md) lists what has to happen first.

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for rpslkit.
- `bgpspy.irr.apps` namespace reserved for composition that is not protocol behaviour.
