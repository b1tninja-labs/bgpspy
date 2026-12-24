"""A recorded observation set loads from disk as a fixture, byte for byte and without a network."""

from __future__ import annotations

import datetime
import socket

import pytest

from bgpspy.validate.observe import record
from bgpspy.validate.replay import fixture_loader
from bgpspy.validate.visibility import Consultation, announcers

from .observed import PREFIX, announce, at, source, vantage, withdraw


def test_fixture_loader(tmp_path, monkeypatch):
    recorded = [
        record(announce(64497, 64500), source(1), at(1)),
        record(announce(64498, 64501), source(2), at(2)),
        record(withdraw(), source(1), at(3)),
    ]
    stored = b"".join(o.to_bytes() for o in recorded)
    path = tmp_path / "set.observations"
    path.write_bytes(stored)

    def no_network(*args, **kwargs):
        pytest.fail("a replay opened a socket")

    monkeypatch.setattr(socket, "socket", no_network)
    for given in (path, str(path), stored):
        loaded = fixture_loader(given)
        assert loaded == tuple(recorded)
        assert b"".join(o.to_bytes() for o in loaded) == stored

    consulted = [Consultation(vantage(n), at(0), at(10)) for n in (1, 2)]

    def ask(observations):
        return announcers(
            PREFIX,
            datetime.timedelta(minutes=5),
            observations=observations,
            consulted=consulted,
            until=at(10),
        )

    assert ask(fixture_loader(path)) == ask(recorded)

    assert fixture_loader(b"") == ()
    with pytest.raises(ValueError, match="record 3: cut short"):
        fixture_loader(stored[:-1])
    with pytest.raises(ValueError, match="record 2"):
        fixture_loader(recorded[0].to_bytes() + b"{}\n")
    with pytest.raises(FileNotFoundError):
        fixture_loader(tmp_path / "missing")
