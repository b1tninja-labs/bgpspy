"""The event schema carries a version; a newer MINOR is read, a newer MAJOR is refused."""

from __future__ import annotations

import pytest

from bgpspy.validate import event


def test_schema_version():
    major, minor = (int(p) for p in event.SCHEMA_VERSION.split("."))
    assert event.check_schema_version({"schema_version": event.SCHEMA_VERSION}) == (major, minor)
    # additive change: a newer minor with a member this reader has never heard of is accepted
    newer_minor = {"schema_version": f"{major}.{minor + 1}", "new_member": 1}
    assert event.check_schema_version(newer_minor) == (major, minor + 1)
    # unknown newer major, missing and malformed versions are refused, never guessed at
    for bad in (
        {"schema_version": f"{major + 1}.0"},
        {},
        {"schema_version": "1"},
        {"schema_version": "01.0"},
        {"schema_version": 1.0},
    ):
        with pytest.raises(event.SchemaVersionError):
            event.check_schema_version(bad)
