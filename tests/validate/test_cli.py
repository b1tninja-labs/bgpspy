"""``bgpspy validate origin`` over files built here, on documentation prefixes and AS numbers."""

from __future__ import annotations

import json
import pathlib
from typing import Any

import pytest

from bgpspy.cli import main

VRPS = """\
# prefix max-length asn
192.0.2.0/24 26 64496
2001:db8::/32 48 AS64500
198.51.100.0/24 24 0
"""


def run(
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    *extra: str,
    vrps: str = VRPS,
) -> tuple[int, list[dict[str, Any]], str]:
    path = tmp_path / "vrps.txt"
    path.write_text(vrps, encoding="utf-8")
    status = main(["validate", "origin", "--vrps", str(path), *extra])
    out, err = capsys.readouterr()
    return status, [json.loads(line) for line in out.splitlines()], err


def test_origin_prints_the_state_and_the_vrps_that_decided_it(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    routes = tmp_path / "routes.txt"
    routes.write_text(
        "192.0.2.0/27 64496\n2001:db8:1::/48 as64500  # v6\n198.51.100.0/24 0\n"
        "203.0.113.0/24 NONE\n",
        encoding="ascii",
    )
    status, lines, err = run(tmp_path, capsys, "192.0.2.64/26", "AS64496", "--routes", str(routes))
    assert (status, err) == (0, "")
    assert [line["state"] for line in lines] == [
        "Valid",
        "Invalid",
        "Valid",
        "Invalid",
        "NotFound",
    ]
    assert lines[0]["matched"] == [{"prefix": "192.0.2.0/24", "max_length": 26, "asn": 64496}]
    assert lines[1]["matched"] == []
    assert len(lines[1]["covering"]) == 1
    assert lines[4]["origin"] is None


@pytest.mark.parametrize(
    "bad",
    [
        "192.0.2.0/24 64496",
        "192.0.2.1/24 24 64496",
        "192.0.2.0 24 64496",
        "192.0.2.0/255.255.255.0 24 64496",
        "192.0.2.0/24 23 64496",
        "192.0.2.0/24 24 4294967296",
        "192.0.2.0/24 24 -1",
        "192.0.2.0/24 24 " + "9" * 5000,
        "192.0.2.0/24 24 64496 é",
    ],
)
def test_origin_refuses_a_malformed_vrp_file_and_prints_no_verdict(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], bad: str
) -> None:
    status, lines, err = run(tmp_path, capsys, "192.0.2.0/24", "64496", vrps=VRPS + bad + "\n")
    assert (status, lines) == (1, [])
    assert err.startswith("bgpspy validate: ")
    assert "Traceback" not in err


@pytest.mark.parametrize(
    "routes", [[], ["192.0.2.0/24"], ["192.0.2.0/24", "64496", "192.0.2.0/33", "64496"]]
)
def test_origin_refuses_bad_routes_before_judging_any(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], routes: list[str]
) -> None:
    status, lines, err = run(tmp_path, capsys, *routes)
    assert (status, lines) == (1, [])
    assert err.startswith("bgpspy validate: ")


def test_origin_bounds_the_file_it_reads(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    status, lines, err = run(tmp_path, capsys, "--max-bytes", "10", "192.0.2.0/24", "64496")
    assert (status, lines) == (1, [])
    assert "--max-bytes" in err
