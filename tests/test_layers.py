"""Which module of bgpspy may import which.

Six repositories used to enforce this: the codec could not import a socket user because it could not see
one. One package can, so the boundary is stated here and checked.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1] / "bgpspy"
ALLOWED = {
    "_replace": set(),
    "codec": set(),
    "model": set(),
    "updates": {"codec", "model"},
    "archive": {"_replace", "codec"},
    "feeds": {"_replace", "archive", "codec", "model", "updates"},
    "bmp": {"codec", "model", "updates"},
    "speaker": {"codec", "model"},
    "validate": {"codec"},
    "irr": {"feeds"},
}
# Imported where a function needs them, from the unpublished projects of the rpki extra.
OPTIONAL = {"rpkit", "rtrkit"}


def _sources(module: str) -> list[Path]:
    folder = PACKAGE / module
    return sorted(folder.rglob("*.py")) if folder.is_dir() else [PACKAGE / f"{module}.py"]


def _imports(path: Path) -> set[str]:
    """Every module ``path`` imports, anywhere in it, as an absolute dotted name."""
    package = ["bgpspy", *path.relative_to(PACKAGE).parts[:-1]]
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = package[: len(package) - node.level + 1] if node.level else []
            name = ".".join(base + ([node.module] if node.module else []))
            if name == "bgpspy":
                found.update(f"bgpspy.{alias.name}" for alias in node.names)
            else:
                found.add(name)
    return found


def test_every_module_has_a_rule() -> None:
    modules = {
        p.stem for p in PACKAGE.iterdir() if p.suffix == ".py" or (p / "__init__.py").is_file()
    }
    assert modules - {"__init__", "__main__", "cli"} == set(ALLOWED)


@pytest.mark.parametrize("module", sorted(ALLOWED))
def test_imports_stay_within_the_layer(module: str) -> None:
    for path in _sources(module):
        for name in _imports(path):
            top, _, rest = name.partition(".")
            if top == "bgpspy":
                target = rest.split(".")[0]
                assert target in ALLOWED[module] | {module, "__version__"}, f"{path.name}: {name}"
            else:
                assert top in sys.stdlib_module_names | OPTIONAL, f"{path.name}: {name}"


def test_importing_the_codec_loads_no_other_module() -> None:
    code = (
        "import sys, bgpspy.codec\n"
        "print(sorted({m.split('.')[1] for m in sys.modules if m.startswith('bgpspy.')}))"
    )
    done = subprocess.run(  # noqa: S603 - this interpreter on a literal program
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, cwd=PACKAGE.parent
    )
    assert done.stdout.strip() == "['codec']"
