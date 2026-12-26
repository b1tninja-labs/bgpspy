"""``bgpspy archive lookup`` against RIB dumps built here (tests/archive/mrtbuild.py)."""

from __future__ import annotations

import gzip
import json
import pathlib
import subprocess
import sys

import pytest

from bgpspy.archive import cli
from bgpspy.cli import main as bgpspy_main

from .mrtbuild import as_path_attrs, entry, peer_table, rib

DUMP = (
    peer_table([("192.0.2.1", 64496)])
    + rib("198.51.0.0/16", [entry(0, as_path_attrs((2, [64496, 64500])))])
    + rib("198.51.100.0/24", [entry(0, as_path_attrs((2, [64496, 64501])))])
)


def dump_file(tmp_path: pathlib.Path, data: bytes = DUMP, name: str = "rib.mrt") -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def test_lookup_answers_with_the_longest_prefix_and_reports_a_miss(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = dump_file(tmp_path, gzip.compress(DUMP), "rib.mrt.gz")
    argv = ["archive", "lookup", "--rib", path, "--collector", "test"]
    assert bgpspy_main([*argv, "198.51.100.7", "198.51.7.7", "203.0.113.1"]) == 0
    specific, covering, miss = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert (specific["prefix"], specific["origins"]) == ("198.51.100.0/24", [64501])
    assert specific["agreement"] == {"64501": 1}
    assert specific["dump"]["collector"] == "test"
    assert specific["dump"]["date"] == "2011-03-18"
    assert (covering["prefix"], covering["origins"]) == ("198.51.0.0/16", [64500])
    assert (miss["prefix"], miss["origins"]) == (None, [])


@pytest.mark.parametrize(
    ("data", "name"),
    [
        (DUMP[:-3], "rib.mrt"),
        (b"", "rib.mrt"),
        (b"not an MRT file at all", "rib.mrt"),
        (b"not gzip", "rib.gz"),
        (gzip.compress(DUMP)[:-12], "rib.gz"),
        (gzip.compress(DUMP)[:10] + b"\xff" * 20, "rib.gz"),
        (b"not bzip2", "rib.bz2"),
    ],
    ids=["cut", "empty", "junk", "not-gzip", "cut-gzip", "bad-deflate", "not-bzip2"],
)
def test_lookup_refuses_a_malformed_dump_without_a_traceback(
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    data: bytes,
    name: str,
) -> None:
    path = dump_file(tmp_path, data, name)
    assert cli.main(["lookup", "--rib", path, "198.51.100.7"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("bgpspy archive: ")


@pytest.mark.parametrize("address", ["198.51.100.0/24", "example", "fe80::1%1"])
def test_lookup_refuses_a_bad_address_before_reading_the_dump(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], address: str
) -> None:
    missing = str(tmp_path / "no-such-file")
    assert cli.main(["lookup", "--rib", missing, address]) == 1
    assert "no-such-file" not in capsys.readouterr().err


def test_lookup_reports_a_missing_file(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = str(tmp_path / "no-such-file")
    assert cli.main(["lookup", "--rib", missing, "198.51.100.7"]) == 1
    assert "no-such-file" in capsys.readouterr().err


def test_python_dash_m_runs_the_command() -> None:
    done = subprocess.run(
        [sys.executable, "-m", "bgpspy.archive", "--help"],
        capture_output=True,
        text=True,
        check=False,
        cwd=pathlib.Path(__file__).resolve().parents[2],
    )
    assert done.returncode == 0
    assert "usage: bgpspy archive" in done.stdout
