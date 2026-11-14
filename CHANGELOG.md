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

The rest of the package is a shell: the public surface exists as typed stubs that raise
`NotImplementedError`, and [ROADMAP.md](ROADMAP.md) lists what has to happen first.

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for rpslkit.
- `rpslkit.apps` namespace reserved for composition that is not protocol behaviour.
