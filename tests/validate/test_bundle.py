"""An evidence bundle hashes its inputs and can be re-verified; tampering is detected."""

from __future__ import annotations

import copy

import pytest

from bgpspy.validate import event

INPUTS = {"updates.mrt": b"\x00\x01\x02 update bytes", "vrps.json": b'{"roas": []}'}


def test_verify_bundle():
    bundle = event.build_bundle(INPUTS)
    assert bundle["schema_version"] == event.SCHEMA_VERSION
    assert event.verify_bundle(bundle, INPUTS) is None

    # one changed byte in one input
    tampered = dict(INPUTS, **{"updates.mrt": b"\x00\x01\x03 update bytes"})
    with pytest.raises(event.BundleError, match=r"updates\.mrt"):
        event.verify_bundle(bundle, tampered)

    # a missing and an extra input
    with pytest.raises(event.BundleError):
        event.verify_bundle(bundle, {"updates.mrt": INPUTS["updates.mrt"]})
    with pytest.raises(event.BundleError):
        event.verify_bundle(bundle, dict(INPUTS, extra=b""))

    # the manifest itself cannot be rewritten to match changed inputs
    forged = copy.deepcopy(bundle)
    forged["inputs"]["updates.mrt"] = event.build_bundle(tampered)["inputs"]["updates.mrt"]
    with pytest.raises(event.BundleError, match="digest"):
        event.verify_bundle(forged, tampered)

    # a bundle from an unknown newer major is refused; a newer minor is still verified
    newer_major = copy.deepcopy(bundle)
    newer_major["schema_version"] = "99.0"
    with pytest.raises(event.SchemaVersionError):
        event.verify_bundle(newer_major, INPUTS)
    newer_minor = event.build_bundle(INPUTS)
    newer_minor["schema_version"] = "1.7"
    newer_minor["digest"] = event._manifest_digest("1.7", newer_minor["inputs"])
    newer_minor["added_later"] = True
    assert event.verify_bundle(newer_minor, INPUTS) is None

    # malformed manifests raise rather than pass
    with pytest.raises(event.BundleError):
        event.verify_bundle({"schema_version": "1.0"}, INPUTS)
