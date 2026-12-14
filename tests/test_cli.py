from __future__ import annotations

import json
import sys

import pytest
from pathattr import message as wire
from pathattr.attribute import RawAttribute
from pathattr.roles import Role
from peer import (
    PREFIX,
    config,
    families_open,
    keepalive_octets,
    mp_reach,
    mp_update,
    open_octets,
    update_octets,
)

from bgpspy import Down, Listener, Received, Session, SessionConfig, StateChanged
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


def test_a_peers_shutdown_communication_cannot_forge_an_output_line() -> None:
    text = 'bye\n{"event": "state"}\u2028\x1b[2J'.encode()
    session = Session(config())
    session.start()
    session.connected(0.0)
    session.received(open_octets() + keepalive_octets(), 0.0)
    octets = wire.encode(wire.Notification(6, 2, bytes([len(text)]) + text))
    down = next(o for o in session.received(octets, 0.0) if isinstance(o, Down))
    line = json.dumps(describe(down))
    assert line.isascii()
    assert "\n" not in line
    assert "\x1b" not in line
    assert json.loads(line)["communication"] == text.decode()


def test_a_bad_shutdown_communication_is_described_in_hex() -> None:
    down = Down("NOTIFICATION received", communication_error="invalid UTF-8", peer_data=b"\x01\xff")
    found = describe(down)
    assert found["communication_data"] == "01ff"
    assert "communication" not in found


def test_main_passes_the_policy_to_the_session(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[SessionConfig] = []

    async def capture(listener: Listener) -> None:
        seen.append(listener.config)

    monkeypatch.setattr("bgpspy.cli._listen", capture)
    argv = "listen --local-as 64496 --bgp-id 192.0.2.1 --peer-as 64497 --role rs-client"
    argv += " --strict-role --max-prefixes 10 --shutdown-message bye"
    assert main(argv.split()) == 0
    (found,) = seen
    assert found.role is Role.RS_CLIENT
    assert found.strict_role
    assert found.max_prefixes == 10
    assert found.shutdown_communication == "bye"


def test_main_refuses_gtsm_it_cannot_enforce(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(SystemExit) as raised:
        main(["listen", "--local-as", "64496", "--bgp-id", "192.0.2.1", "--gtsm"])
    assert raised.value.code == 2
    assert "GTSM" in capsys.readouterr().err


def test_a_route_leak_is_described_and_never_as_an_announcement() -> None:
    session = Session(config(role=Role.PROVIDER))
    session.start()
    session.connected(0.0)
    session.received(open_octets() + keepalive_octets(), 0.0)
    attribute = RawAttribute(0xC0, 35, (64497).to_bytes(4, "big"))
    (leak,) = session.received(mp_update(attribute, nlri=(PREFIX,)), 0.0)
    assert isinstance(leak, Received)
    found = describe(leak)
    assert found["announced"] == []
    assert found["withdrawn"] == found["leaked"] == [str(PREFIX)]
    assert found["leak"] == "OTC received from a CUSTOMER"
    assert found["otc"] == 64497
