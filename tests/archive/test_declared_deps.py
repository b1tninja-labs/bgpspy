"""Every sibling package the code imports is declared in pyproject.toml.

asnkit imports pathattr at module level (``asnkit.rib``), so a wheel that does not
declare it installs and then fails on ``import asnkit``.
"""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIBLINGS = {"pathattr"}


def _imported_siblings() -> set[str]:
    found: set[str] = set()
    for path in (ROOT / "asnkit").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            found.update(n.split(".")[0] for n in names if n.split(".")[0] in SIBLINGS)
    return found


def _declared() -> set[str]:
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    specs = list(meta["dependencies"])
    for extra in meta.get("optional-dependencies", {}).values():
        specs.extend(extra)
    return {m.group(0).lower() for s in specs if (m := re.match(r"[A-Za-z0-9_.-]+", s))}


def test_imported_siblings_are_declared():
    assert _imported_siblings() == {"pathattr"}
    assert _imported_siblings() <= _declared()


def test_required_import_is_a_required_dependency():
    # asnkit/__init__ imports rib, which imports pathattr unconditionally.
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert any(s.lower().startswith("pathattr") for s in meta["dependencies"])
