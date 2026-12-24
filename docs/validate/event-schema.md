# Event schema version and evidence bundle

Design note for the rows `validate.event.schema_version`, `validate.event.verify_bundle` and `validate.event.emit()`.
The code is `bgpspy/validate/event.py`.

## Version

Every event and bundle document carries `"schema_version": "MAJOR.MINOR"` (decimal integers, no
leading zeros). `event.SCHEMA_VERSION` is the version this library writes and the newest MAJOR it reads.

The additive-change rule:

- A new **optional** member bumps MINOR. A reader of the same MAJOR accepts the document and ignores
  members it does not know. A writer never makes a new member mandatory within a MAJOR.
- Removing, renaming or changing the meaning or type of a member bumps MAJOR and resets MINOR to 0.
- A reader refuses (`SchemaVersionError`) a document with a MAJOR newer than its own, and one whose
  version is missing or malformed. It does not guess.

## Evidence bundle

`build_bundle(inputs)` takes the named raw inputs of an evaluation (an MRT slice, a VRP set, an IRR
snapshot) and returns:

    {"schema_version": "1.0",
     "inputs": {"<name>": "<sha256 hex of the bytes>", ...},
     "digest": "<sha256 hex over the canonical JSON of schema_version and inputs>"}

The bundle holds hashes, not the data. `verify_bundle(bundle, inputs)` re-hashes the supplied inputs and
returns `None` or raises `BundleError`. It fails on a malformed manifest, a manifest whose `digest` does
not match (so the hash table cannot be edited to fit changed data), a missing or extra input, and any
input that differs by one byte. The digest is an integrity check, not a signature: whoever can rewrite
both the manifest and its digest can forge a bundle, so authenticity needs a signature outside this module.

## Event

`emit(kind, evidence, severity)` returns an `Event`; it sends and writes nothing. `Event.to_bytes()` is one line of
canonical JSON (ASCII, sorted keys, no spaces, ended by a newline):

| Member | Value |
|---|---|
| `schema_version` | as above |
| `kind` | a lower-case token such as `origin-invalid`; which kinds exist is the caller's policy |
| `severity` | `info`, `warning` or `critical` |
| `at` | UTC time of the event, taken from the data, microseconds |
| `details` | a flat object of strings, numbers, booleans and nulls |
| `evidence` | the bundle of the previous section |

The bundle covers the named inputs only. `kind`, `severity`, `at` and `details` are not hashed, so an edit to them is
not detected. Keep the input bytes: with them, `verify_bundle` checks that a replay reads what the event was made from.
