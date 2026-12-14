from __future__ import annotations

import sys

import pytest
from peer import config, keepalive_octets, open_octets, update_octets

from bgpspy import Down, Received, Session, StateChanged
from bgpspy.cli import describe, main


def events(octets: bytes) -> list[dict[str, object]]:
    session = Session(config())
    session.start()
    outputs = session.connected(0.0)
    outputs += session.received(open_octets() + keepalive_octets() + octets, 0.0)
    return [describe(o) for o in outputs if isinstance(o, StateChanged | Received)]


def test_an_update_is_described() -> None:
    last = events(update_octets())[-1]
    assert last["announced"] == ["198.51.100.0/24"]
    assert last["withdrawn"] == []


def test_treat_as_withdraw_is_never_reported_as_an_announcement() -> None:
    last = events(update_octets(origin=9))[-1]
    assert last["announced"] == []
    assert last["withdrawn"] == ["198.51.100.0/24"]


def test_down_is_described() -> None:
    session = Session(config())
    session.start()
    session.connected(0.0)
    down = next(o for o in session.stop() if isinstance(o, Down))
    assert describe(down) == {
        "event": "down",
        "reason": "stopped",
        "sent": True,
        "code": 6,
        "subcode": 2,
    }


def test_main_refuses_a_public_bind_without_an_allowed_peer(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as raised:
        main(["listen", "--local-as", "64496", "--bgp-id", "192.0.2.1", "--bind", "0.0.0.0"])  # noqa: S104
    assert raised.value.code == 2
    assert "allow_peer" in capsys.readouterr().err


def test_main_refuses_gtsm_it_cannot_enforce(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(SystemExit) as raised:
        main(["listen", "--local-as", "64496", "--bgp-id", "192.0.2.1", "--gtsm"])
    assert raised.value.code == 2
    assert "GTSM" in capsys.readouterr().err
