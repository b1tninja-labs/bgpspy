"""typed events with severity, evidence and replay references.

The event document and the evidence bundle are this library's own design (docs/validate/event-schema.md); no RFC defines them.
"""

from __future__ import annotations

import datetime
import enum
import hashlib
import hmac
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "BundleError",
    "Event",
    "Evidence",
    "SchemaVersionError",
    "Severity",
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
_KIND = re.compile(r"[a-z][a-z0-9]*([._-][a-z0-9]+)*")

Scalar = str | int | float | bool | None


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


class Severity(enum.StrEnum):
    """How urgent an event is. The levels are design; the caller's policy chooses one."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class Evidence:
    """What an event rests on.

    ``inputs`` names the raw inputs of the evaluation (stored observations, a VRP set, an IRR snapshot): the bytes themselves, which the caller keeps for replay. ``at`` is the time of the event, taken from the data, since no clock is read. ``details`` are flat facts about it, such as the prefix, the origin and the confidence.
    """

    inputs: Mapping[str, bytes]
    at: datetime.datetime
    details: Mapping[str, Scalar] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Event:
    """One typed event. Build it with `emit`; it holds hashes of its inputs, not the inputs."""

    kind: str
    severity: Severity
    at: datetime.datetime
    details: tuple[tuple[str, Scalar], ...]
    input_hashes: tuple[tuple[str, str], ...]
    digest: str

    @property
    def bundle(self) -> dict[str, Any]:
        """The evidence bundle, as `verify_bundle` takes it: the event's replay reference."""
        return {
            "schema_version": SCHEMA_VERSION,
            "inputs": dict(self.input_hashes),
            "digest": self.digest,
        }

    def to_document(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": self.kind,
            "severity": self.severity.value,
            "at": self.at.isoformat(timespec="microseconds"),
            "details": dict(self.details),
            "evidence": self.bundle,
        }

    def to_bytes(self) -> bytes:
        """One line of canonical JSON (ASCII, sorted keys, no spaces, ended by a newline)."""
        text = json.dumps(
            self.to_document(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        return text.encode("ascii") + b"\n"


def emit(kind: str, evidence: Evidence, severity: str) -> Event:
    """Make one typed event with its evidence bundle (design).

    Nothing is sent or written: the event is returned, and the same arguments give the same bytes. ``kind`` is a lower-case token such as ``origin-invalid``; which kinds exist is the caller's policy. ``severity`` is a `Severity` value.

    Raises:
        TypeError: an argument, input or detail has the wrong type.
        ValueError: a bad kind or severity, no inputs, a time that is not aware UTC, or a float that is not finite.
    """
    if not isinstance(evidence, Evidence):
        raise TypeError("evidence must be an Evidence")
    if not isinstance(kind, str) or not _KIND.fullmatch(kind):
        raise ValueError(f"kind must be a lower-case token, not {kind!r}")
    level = Severity(severity)
    at = evidence.at
    if not isinstance(at, datetime.datetime) or at.utcoffset() != datetime.timedelta(0):
        raise ValueError("an event time must be timezone-aware UTC")
    if not evidence.inputs:
        raise ValueError("an event without evidence inputs cannot be replayed")
    for name, data in evidence.inputs.items():
        if not isinstance(name, str) or not name or not isinstance(data, bytes):
            raise TypeError("evidence inputs map non-empty names to bytes")
    for name, value in evidence.details.items():
        if not isinstance(name, str) or not isinstance(value, Scalar):
            raise TypeError(f"detail {name!r} must be a string, number, boolean or None")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"detail {name!r} is not a finite number")
    bundle = build_bundle(evidence.inputs)
    return Event(
        kind,
        level,
        at.astimezone(datetime.UTC),
        tuple(sorted(evidence.details.items())),
        tuple(sorted(bundle["inputs"].items())),
        bundle["digest"],
    )
