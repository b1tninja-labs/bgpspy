from __future__ import annotations

import pytest
from peer import (
    config,
    families_open,
    keepalive_octets,
    mp_reach,
    mp_update,
    open_octets,
    update_octets,
)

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


def test_mp_routes_and_a_disabled_family_are_described() -> None:
    session = Session(config())
    session.start()
    session.connected(0.0)
    session.received(families_open((2, 1)) + keepalive_octets(), 0.0)
    (good,) = session.received(mp_update(mp_reach()), 0.0)
    assert isinstance(good, Received)
    found = describe(good)
    assert found["announced"] == ["2001:db8:1::/48"]
    assert found["next_hops"] == ["2001:db8::2"]
    assert "3" not in found["attributes"]  # type: ignore[operator]
    assert "message" not in found
    octets = mp_update(mp_reach(nlri=bytes([129])))
    (bad,) = session.received(octets, 0.0)
    assert isinstance(bad, Received)
    found = describe(bad)
    assert found["disabled"] == ["2/1"]
    assert found["message"] == octets.hex()
    assert found["issues"]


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
