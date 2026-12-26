"""``bgpspy codec decode``: what it prints and what it refuses. The messages are built here."""

from __future__ import annotations

import ipaddress
import json
import pathlib
import subprocess
import sys

import pytest

from bgpspy.cli import main as bgpspy_main
from bgpspy.codec import cli
from bgpspy.codec.attribute import RawAttribute
from bgpspy.codec.message import Keepalive, Update, encode

ORIGIN = RawAttribute(0x40, 1, b"\x00")
AS_PATH = RawAttribute(0x40, 2, bytes.fromhex("02010000fbf0"))  # AS_SEQUENCE 64496
NEXT_HOP = RawAttribute(0x40, 3, bytes([192, 0, 2, 1]))
PREFIX = ipaddress.IPv4Network("203.0.113.0/24")
UPDATE = encode(Update(attributes=(ORIGIN, AS_PATH, NEXT_HOP), nlri=(PREFIX,)))
KEEPALIVE = encode(Keepalive())


def lines(text: str) -> list[dict[str, object]]:
    return [json.loads(line) for line in text.splitlines()]


def test_decode_hex_prints_one_json_object_per_message(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert bgpspy_main(["codec", "decode", (KEEPALIVE + UPDATE).hex()]) == 0
    first, second = lines(capsys.readouterr().out)
    assert first == {"type": "keepalive"}
    assert second["type"] == "update"
    assert second["action"] == "none"
    assert second["nlri"] == ["203.0.113.0/24"]
    decoded = second["decoded"]
    assert isinstance(decoded, dict)
    assert decoded["as_path"] == [{"type": "as_sequence", "asns": [64496]}]
    assert decoded["next_hop"] == "192.0.2.1"
    assert decoded["origin"] == "igp"


def test_decode_reads_raw_messages_from_a_file(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "messages.bin"
    path.write_bytes(KEEPALIVE * 2)
    assert cli.main(["decode", "--file", str(path)]) == 0
    assert lines(capsys.readouterr().out) == [{"type": "keepalive"}] * 2


@pytest.mark.parametrize(
    "text",
    ["zz", "", KEEPALIVE.hex()[:-2], "00" * 19, KEEPALIVE.hex() + "ff"],
    ids=["not-hex", "empty", "cut-short", "bad-marker", "trailing-octet"],
)
def test_decode_refuses_malformed_input_without_a_traceback(
    text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["decode", text]) == 1
    error = capsys.readouterr().err
    assert error.startswith("bgpspy codec: ")
    assert "Traceback" not in error


def test_decode_exits_1_for_an_update_to_be_treated_as_withdrawn(
    capsys: pytest.CaptureFixture[str],
) -> None:
    bad = encode(Update(attributes=(AS_PATH, NEXT_HOP), nlri=(PREFIX,)))  # no ORIGIN
    assert cli.main(["decode", bad.hex()]) == 1
    captured = capsys.readouterr()
    (described,) = lines(captured.out)
    assert described["action"] == "treat_as_withdraw"
    assert described["issues"]
    assert "malformed UPDATE" in captured.err


def test_decode_refuses_a_file_over_the_cap(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "MAX_INPUT", len(KEEPALIVE))
    path = tmp_path / "messages.bin"
    path.write_bytes(KEEPALIVE * 2)
    assert cli.main(["decode", "--file", str(path)]) == 1
    assert "over" in capsys.readouterr().err


def test_decode_applies_the_update_budget(capsys: pytest.CaptureFixture[str]) -> None:
    attributes = (
        ORIGIN,
        AS_PATH,
        NEXT_HOP,
        *(RawAttribute(0xC0, code, b"") for code in range(100, 165)),
    )
    over = encode(Update(attributes=attributes, nlri=(PREFIX,)))
    assert cli.main(["decode", over.hex()]) == 1
    assert "budget" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["decode"], ["decode", "00", "--file", "x"], []])
def test_decode_wants_exactly_one_input(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        cli.main(argv)
    assert stopped.value.code == 2


def test_python_dash_m_runs_the_command() -> None:
    done = subprocess.run(
        [sys.executable, "-m", "bgpspy.codec", "--help"],
        capture_output=True,
        text=True,
        check=False,
        cwd=pathlib.Path(__file__).resolve().parents[2],
    )
    assert done.returncode == 0
    assert "usage: bgpspy codec" in done.stdout
