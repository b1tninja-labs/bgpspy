"""typed events with severity, evidence and replay references.

Every object in this module is a placeholder until the milestone named in ROADMAP.md lands. A
stub raises instead of returning a plausible empty value: a protocol library that silently
answers nothing is worse than one that refuses to answer.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping
    from typing import Any

    Event = Any  # placeholder: give it a real type in the milestone that needs it
    Evidence = Any  # placeholder: give it a real type in the milestone that needs it

__all__ = [
    "SCHEMA_VERSION",
    "BundleError",
    "SchemaVersionError",
    "build_bundle",
    "check_schema_version",
    "emit",
    "verify_bundle",
]

# Event and bundle documents carry "schema_version": "MAJOR.MINOR". The additive-change rule
# (docs/validate/event-schema.md): a new optional member bumps MINOR and a reader of the same
# MAJOR ignores members it does not know; removing, renaming or re-meaning a member bumps MAJOR
# and a reader refuses any MAJOR newer than its own.
SCHEMA_VERSION = "1.0"

_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class SchemaVersionError(ValueError):
    """The document's schema_version is missing, malformed, or newer than this reader."""


class BundleError(ValueError):
    """An evidence bundle is malformed or does not match the inputs it claims to cover."""


def _parse_version(text: object) -> tuple[int, int]:
    match = _VERSION.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise SchemaVersionError(f"schema_version {text!r} is not MAJOR.MINOR")
    return int(match.group(1)), int(match.group(2))


def check_schema_version(document: Mapping[str, Any]) -> tuple[int, int]:
    """Return the document's (major, minor), or raise SchemaVersionError.

    A newer MINOR of this reader's MAJOR is accepted (unknown members are to be ignored); a
    newer MAJOR is refused, because a reader cannot know what changed.
    """
    if "schema_version" not in document:
        raise SchemaVersionError("document has no schema_version")
    found = _parse_version(document["schema_version"])
    if found[0] > _parse_version(SCHEMA_VERSION)[0]:
        raise SchemaVersionError(
            f"schema_version {document['schema_version']} is newer than this reader's {SCHEMA_VERSION}"
        )
    return found


def _manifest_digest(version: str, inputs: Mapping[str, str]) -> str:
    canonical = json.dumps(
        {"schema_version": version, "inputs": dict(sorted(inputs.items()))},
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def build_bundle(inputs: Mapping[str, bytes]) -> dict[str, Any]:
    """Describe `inputs` (name -> raw bytes) as a bundle of SHA-256 hashes plus a manifest digest."""
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in inputs.items()}
    return {
        "schema_version": SCHEMA_VERSION,
        "inputs": hashes,
        "digest": _manifest_digest(SCHEMA_VERSION, hashes),
    }


def verify_bundle(bundle: Mapping[str, Any], inputs: Mapping[str, bytes]) -> None:
    """Return None if `inputs` are exactly the bytes `bundle` was built over, else raise.

    Raises SchemaVersionError for a bundle from a newer MAJOR and BundleError for a malformed
    manifest, a manifest whose digest does not match, or any input that is missing, extra or
    changed by one byte.
    """
    check_schema_version(bundle)
    hashes = bundle.get("inputs")
    digest = bundle.get("digest")
    if not isinstance(hashes, dict) or not isinstance(digest, str):
        raise BundleError("bundle lacks an inputs table or a digest")
    if not all(
        isinstance(k, str) and isinstance(v, str) and _SHA256.fullmatch(v)
        for k, v in hashes.items()
    ):
        raise BundleError("bundle inputs must map names to lowercase SHA-256 hex")
    expected = _manifest_digest(str(bundle["schema_version"]), hashes)
    if not hmac.compare_digest(expected, digest):
        raise BundleError("bundle manifest does not match its digest")
    if set(hashes) != set(inputs):
        raise BundleError(
            "bundle and inputs differ in names: " + ", ".join(sorted(set(hashes) ^ set(inputs)))
        )
    for name, data in inputs.items():
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), hashes[name]):
            raise BundleError(f"input {name!r} does not match its recorded hash")


def emit(kind: str, evidence: Evidence, severity: str) -> Event:
    """Pending behaviour defined by design.

    Not implemented yet. See the ``event.emit()`` row in ROADMAP.md; this stub raises on
    purpose so nothing downstream mistakes it for working code.
    """
    raise NotImplementedError("emit() is not implemented: design")
