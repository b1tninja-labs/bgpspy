# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

### Added

`record`, `announcers`, `confidence`, `emit`, `reevaluate` and `check_path` were stubs that raised
`NotImplementedError` in 0.0.1.

- `bgpspy validate origin --vrps FILE` (and `python -m bgpspy.validate`): RFC 6811 states for prefix and origin pairs
  against a local VRP file, one `PREFIX MAXLENGTH ASN` per line, a format of this command's own. No signature is
  checked and nothing is fetched. It replaces a command that only said it was not written.
- `observe.record` and the stored observation form, `visibility.announcers` with a typed `CoverageState` and the
  vantages consulted, and `replay.fixture_loader`.
- `score.confidence` (a library heuristic, `docs/validate/confidence.md`), `event.emit` with a typed `Event` and its
  evidence bundle, and `replay.reevaluate`, which judges recorded routes again under new RPKI and IRR data (RFC 9324).
- Limits of the above: `observe.record` takes the octets of one whole UPDATE, and nothing in the package records them
  for you from BMP or MRT. `visibility.announcers` and `replay.reevaluate` read unicast routes only, and `announcers`
  says "not seen" only when the caller asserts that the observations are complete over the window. `reevaluate` needs
  the recorded set from its beginning and does not end routes at a session loss. `event.emit` sends and writes
  nothing, and the evidence digest is not a signature. `score.confidence` is not a probability.
- `event.build_bundle`, `event.verify_bundle` and `event.check_schema_version`: the evidence bundle holds SHA-256
  hashes of the inputs, not the inputs, and documents carry a `schema_version` ([schema](event-schema.md)).
- `leak.check_path`: applies the RFC 9234 section 3.1 and 5 rules to a whole AS path, from Roles the caller declares
  and the OTC value, and answers leak detected, no leak evident or cannot tell. "No leak evident" is not proof. The
  confederation and private-ASN rules of section 5 are not applied, and `leak.infer_relationships` is not written.

## 0.0.1 - 2026-12-14

### Added

- `origin.rov_state`: the RFC 6811 section 2 validation state on plain data, returning the state with
  the covering and matching VRPs that decided it. Tested against an independent bit-string oracle.
- `origin.route_origin_asn`: the Route Origin ASN rules of RFC 6811 section 2 from AS_PATH segments.
- `origin.irr_evidence` and `origin.check_origin`: IRR route-object evidence kept in its own type, per
  source, and paired with (never merged into) the RPKI state.
- ROADMAP rows for the rest of the work, the spec spine corrected (RFC 8893, RFC 9774, RFC 4271,
  RFC 5065, RFC 2622, RFC 7854 added), and owner decision D1: RFC 6811 lives here.

- `origin.effective_origin` and `origin.effective_path` (RFC 8893 sections 1, 3, 4): the Route Origin ASN of
  the UPDATE as it will be sent, with explicit knobs for Private Use AS removal (RFC 6996 ranges),
  confederation stripping (RFC 5065 section 4.1) and local-AS prepend (RFC 4271 section 5.1.2).
- `origin.as_set_policy` (RFC 9774 sections 3 and 4): treat-as-withdraw, ROV never Valid and ASPA Invalid
  for an AS_SET.
- `bgpspy.validate.aspa`: ASPA AS_PATH verification pinned to draft-ietf-sidrops-aspa-verification-29
  (provider authorization, ramp bounds, upstream and downstream algorithms), checked against an
  independent enumeration oracle.
- `aspa.feed` (the U-SPAS table from pairs, a mapping or rtrkit's `PayloadDb`), `aspa.verify_update`
  and `aspa.segments_from_path` (verification of pathattr's reconstructed AS_PATH) and
  `aspa.direction_from_role` (upstream or downstream from the RFC 9234 Role, with the Complex
  relationship fallback). pathattr and rtrkit are sibling checkouts for the tests, listed in
  pyproject as the `paths` extra and the pytest and mypy paths.

### Changed

- `origin.check_origin` returns an `OriginVerdict` with `rov` and `irr` fields; it previously mixed an
  RFC 6811 state with IRR evidence in one `OriginVerdict`, and its row cited RFC 6480, the
  architecture document, instead of RFC 6811.

[ROADMAP.md](../../ROADMAP.md) lists what is not done.

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for routevalid.
- `bgpspy.validate.apps` namespace reserved for composition that is not protocol behaviour.
