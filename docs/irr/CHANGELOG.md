# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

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
