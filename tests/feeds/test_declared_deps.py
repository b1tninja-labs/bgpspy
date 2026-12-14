"""Every sibling package the code imports is declared in pyproject.toml.

bgpfeed.mrt imports asnkit and pathattr; the rest of the package does not (see
test_lazy_import), so they are the ``mrt`` extra rather than hard dependencies.
"""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIBLINGS = {"asnkit", "pathattr"}


def _imported_siblings() -> set[str]:
    found: set[str] = set()
    for path in (ROOT / "bgpfeed").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            found.update(n.split(".")[0] for n in names if n.split(".")[0] in SIBLINGS)
    return found


def _names(specs: list[str]) -> set[str]:
    return {m.group(0).lower() for s in specs if (m := re.match(r"[A-Za-z0-9_.-]+", s))}


def test_imported_siblings_are_declared_in_the_mrt_extra():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert "pathattr" in _imported_siblings()
    assert _imported_siblings() <= _names(meta["optional-dependencies"]["mrt"])
