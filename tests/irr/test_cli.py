"""``bgpspy irr`` over files built here, on documentation prefixes and AS numbers."""

from __future__ import annotations

import json
import pathlib
from typing import Any

import pytest

from bgpspy.cli import main

SETS = """\
as-set: AS-EXAMPLE
members: AS64496, AS-DOWN

as-set: AS-DOWN
members: AS64497

route-set: RS-EXAMPLE
members: AS-EXAMPLE^24, 203.0.113.0/24^+
"""
ROUTES = """\
route: 192.0.2.0/24
origin: AS64496

route: 198.51.100.0/24   # documentation
origin: AS64497
"""


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, list[dict[str, Any]], str]:
    status = main(["irr", *args])
    out, err = capsys.readouterr()
    return status, [json.loads(line) for line in out.splitlines()], err


def write(tmp_path: pathlib.Path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_bytes(text.encode("latin-1"))
    return str(path)


def test_parse_prints_each_object(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, "routes.rpsl", ROUTES)
    status, lines, err = run(capsys, "parse", path, "--source", "EXAMPLE")
    assert (status, err) == (0, "")
    assert [line["class"] for line in lines] == ["route", "route"]
    assert lines[1]["key"] == ["198.51.100.0/24", "as64497"]
    assert lines[1]["source"] == "EXAMPLE"
    assert lines[1]["attributes"][0]["comment"] == "documentation"


def test_parse_refuses_a_malformed_file_and_prints_nothing(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, "bad.rpsl", ROUTES + "\nroute: 192.0.2.0/24\nno colon \x1b[2J\n")
    status, lines, err = run(capsys, "parse", path)
    assert (status, lines) == (1, [])
    assert err.startswith("bgpspy irr: ")
    assert "line 8" in err
    assert "\x1b" not in err
    assert "Traceback" not in err


def test_parse_lenient_prints_what_it_can_and_still_fails(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, "bad.rpsl", "person: A\nremarks: caf\xe9\nno colon\n")
    status, lines, err = run(capsys, "parse", path, "--lenient")
    assert status == 1
    assert lines[0]["class"] == "person"
    assert "non-ascii" in err
    assert "no colon" in err


def test_expand_an_as_set_and_a_route_set_across_files(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sets = write(tmp_path, "sets.rpsl", SETS)
    routes = write(tmp_path, "routes.rpsl", ROUTES)
    status, (found,), _ = run(capsys, "expand", "as-example", sets, routes)
    assert status == 0
    assert found["asns"] == [64496, 64497]
    assert found["complete"] is True
    assert found["sets"] == ["AS-EXAMPLE", "AS-DOWN"]
    status, (found,), _ = run(capsys, "expand", "RS-EXAMPLE", sets, routes)
    assert status == 0
    assert found["ranges"][-1] == {"prefix": "203.0.113.0/24", "min_length": 24, "max_length": 32}
    assert [r["prefix"] for r in found["ranges"]] == [
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
    ]


def test_expand_that_is_not_the_whole_answer_exits_3(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sets = write(tmp_path, "sets.rpsl", SETS)
    status, (found,), _ = run(capsys, "expand", "AS-EXAMPLE", sets, "--depth", "0")
    assert status == 3
    assert found["complete"] is False
    assert found["issues"][0]["kind"] == "depth"
    bad = write(tmp_path, "bad.rpsl", "route: 192.0.2.0/24\norigin: nobody\n")
    status, (found,), _ = run(capsys, "expand", "AS-EXAMPLE", sets, bad)
    assert status == 3
    assert found["complete"] is True
    assert found["rejected"][0]["line"] == 1


@pytest.mark.parametrize(
    ("name", "text"),
    [("AS-EXAMPLE", "no colon\n"), ("not-a-set", SETS), ("AS-ANY", SETS)],
)
def test_expand_refuses_a_bad_file_or_name(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], name: str, text: str
) -> None:
    status, lines, err = run(capsys, "expand", name, write(tmp_path, "f.rpsl", text))
    assert (status, lines) == (1, [])
    assert err.startswith("bgpspy irr: ")


def test_files_over_the_bound_and_absent_files_are_refused(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, "routes.rpsl", ROUTES)
    status, lines, err = run(capsys, "parse", path, "--max-bytes", "10")
    assert (status, lines) == (1, [])
    assert "--max-bytes" in err
    status, _, err = run(capsys, "parse", str(tmp_path / "absent"))
    assert status == 1
    assert err.startswith("bgpspy irr: ")
