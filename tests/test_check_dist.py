"""tools/check_dist.py refuses a wheel that lacks something the documentation promises."""

from __future__ import annotations

import importlib.util
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("check_dist", ROOT / "tools" / "check_dist.py")
if SPEC is None or SPEC.loader is None:
    raise ImportError("tools/check_dist.py")
check_dist = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_dist)

SHIPPED = (
    "bgpspy/__init__.py",
    "bgpspy/py.typed",
    "bgpspy/codec/__init__.py",
)
NAMES = {
    *SHIPPED,
    "bgpspy-0.dist-info/licenses/LICENSE",
    "bgpspy-0.dist-info/licenses/NOTICE",
}
ENTRY_POINTS = "[console_scripts]\nbgpspy = bgpspy.cli:main\n"


@pytest.fixture
def tree(tmp_path):
    for name in (*check_dist.REQUIRED, *SHIPPED):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
    (tmp_path / "README.md").write_text("| `bgpspy.codec` | codec |\n", encoding="utf-8")
    return tmp_path


def problems(tree, names=NAMES, entry_points=ENTRY_POINTS):
    return check_dist.check(tree, names, entry_points)


def test_complete_wheel_passes(tree):
    if found := problems(tree):
        pytest.fail(str(found))


@pytest.mark.parametrize("missing", sorted(NAMES))
def test_missing_file_is_reported(tree, missing):
    name = missing.rsplit("/", 1)[1]
    if not any(name in p for p in problems(tree, NAMES - {missing})):
        pytest.fail(missing)


def test_missing_command_is_reported(tree):
    if not problems(tree, entry_points=""):
        pytest.fail("a wheel without the bgpspy command passed")


def test_listed_module_must_ship(tree):
    (tree / "README.md").write_text("| `bgpspy.nothing` | x |\n", encoding="utf-8")
    if not any("bgpspy.nothing" in p for p in problems(tree)):
        pytest.fail("a module the README lists but nothing ships passed")


def test_fixture_promise_is_reported(tree):
    readme = tree / "docs" / "codec" / "README.md"
    readme.parent.mkdir(parents=True)
    readme.write_text("The wheel ships a Fixture.\n", encoding="utf-8")
    if not any("docs/codec/README.md" in p for p in problems(tree)):
        pytest.fail("an unchecked fixture promise passed")
