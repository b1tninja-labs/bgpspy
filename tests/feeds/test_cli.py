"""``bgpspy feeds replay`` against updates files built here (RFC 6396 section 4.4 layouts)."""

from __future__ import annotations

import bz2
import json
import pathlib
import subprocess
import sys

import pytest

from bgpspy.cli import main as bgpspy_main
from bgpspy.feeds import cli

from .test_mrt_events import ASPATH4, NEXTHOP, ORIGIN, TS, bgp4mp, upd

ANNOUNCE = bgp4mp(4, upd(attrs=ORIGIN + ASPATH4 + NEXTHOP, nlri=bytes([24, 203, 0, 113])))
WITHDRAW = bgp4mp(4, upd(withdrawn=bytes([24, 203, 0, 113])), when=TS + 1)
BAD_MESSAGE = bgp4mp(4, b"\x00" * 16 + bytes([0, 19, 4]))  # the Marker is not all ones


def events(text: str) -> list[dict[str, object]]:
    return [json.loads(line) for line in text.splitlines()]


def test_replay_prints_the_events_of_each_file_in_order(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first = tmp_path / "a.mrt"
    first.write_bytes(ANNOUNCE)
    second = tmp_path / "b.bz2"
    second.write_bytes(bz2.compress(WITHDRAW))
    assert bgpspy_main(["feeds", "replay", str(first), str(second)]) == 0
    captured = capsys.readouterr()
    assert events(captured.out) == [
        {
            "time": "2011-03-18T19:15:00+00:00",
            "source": "a.mrt",
            "kind": "announce",
            "peer": {"address": "192.0.2.85", "asn": 64496},
            "prefix": "203.0.113.0/24",
            "as_path": [{"type": "as_sequence", "asns": [64496, 64502]}],
        },
        {
            "time": "2011-03-18T19:15:01+00:00",
            "source": "b.bz2",
            "kind": "withdraw",
            "peer": {"address": "192.0.2.85", "asn": 64496},
            "prefix": "203.0.113.0/24",
        },
    ]
    assert "2 records, 2 events, 0 malformed" in captured.err


def test_replay_counts_a_bad_message_goes_on_and_exits_1(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "updates.mrt"
    path.write_bytes(BAD_MESSAGE + ANNOUNCE)
    assert cli.main(["replay", str(path)]) == 1
    captured = capsys.readouterr()
    assert [e["kind"] for e in events(captured.out)] == ["announce"]
    assert "1 malformed" in captured.err


@pytest.mark.parametrize(
    ("data", "name"),
    [(ANNOUNCE[:-2], "cut.mrt"), (b"not bzip2", "junk.bz2"), (b"not gzip", "junk.gz")],
)
def test_replay_refuses_a_file_it_cannot_read(
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    data: bytes,
    name: str,
) -> None:
    path = tmp_path / name
    path.write_bytes(data)
    assert cli.main(["replay", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"{name}: " in captured.err
    assert "Traceback" not in captured.err


def test_replay_tolerant_skips_an_unreadable_record(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    short = ANNOUNCE[:8] + (4).to_bytes(4, "big") + b"\x00" * 4  # a BGP4MP body too short
    path = tmp_path / "updates.mrt"
    path.write_bytes(short + ANNOUNCE)
    assert cli.main(["replay", str(path)]) == 1
    assert capsys.readouterr().out == ""
    assert cli.main(["replay", "--tolerant", str(path)]) == 1
    assert [e["kind"] for e in events(capsys.readouterr().out)] == ["announce"]


def test_python_dash_m_runs_the_command() -> None:
    done = subprocess.run(
        [sys.executable, "-m", "bgpspy.feeds", "--help"],
        capture_output=True,
        text=True,
        check=False,
        cwd=pathlib.Path(__file__).resolve().parents[2],
    )
    assert done.returncode == 0
    assert "usage: bgpspy feeds" in done.stdout
