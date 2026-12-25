#!/usr/bin/env python3
"""Assert the built wheel ships what the documentation promises.

Run after a wheel build: ``python tools/check_dist.py [dist-directory]``. It checks that the wheel holds
every file of the package source, the modules the README's table lists, the ``bgpspy`` command and the
license files. No README promises a packaged fixture; one that starts to fails this check until the fixture
is named here and looked for in the wheel.
"""

from __future__ import annotations

import pathlib
import re
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKG = "bgpspy"
REQUIRED = ("README.md", "ROADMAP.md", "LICENSE", "NOTICE", "SECURITY.md")
LICENSES = ("LICENSE", "NOTICE")
ENTRY_POINT = "bgpspy = bgpspy.cli:main"
MODULE_ROW = re.compile(r"^\| `(bgpspy\.\w+)` \|", re.MULTILINE)


def check(root, names, entry_points):
    """The problems with a wheel holding ``names``, built from the tree at ``root``."""
    problems = [
        f + " missing from the repository root" for f in REQUIRED if not (root / f).exists()
    ]
    source = {
        path.relative_to(root).as_posix()
        for path in (root / PKG).rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }
    problems += [f + " missing from the wheel" for f in sorted(source - names)]
    if PKG + "/py.typed" not in source:
        problems.append(PKG + "/py.typed missing from the source")
    modules = MODULE_ROW.findall((root / "README.md").read_text(encoding="utf-8"))
    if not modules:
        problems.append("README.md: no module table found")
    problems += [
        "README.md lists " + m + ", which the wheel does not hold"
        for m in modules
        if m.replace(".", "/") + "/__init__.py" not in names
    ]
    if ENTRY_POINT not in entry_points.splitlines():
        problems.append("the wheel does not declare " + ENTRY_POINT)
    for name in LICENSES:
        if not any(n.endswith(".dist-info/licenses/" + name) for n in names):
            problems.append(name + " missing from the wheel")
    for readme in [root / "README.md", *sorted(root.glob("docs/*/README.md"))]:
        if "fixture" in readme.read_text(encoding="utf-8").lower():
            problems.append(
                readme.relative_to(root).as_posix()
                + " mentions a fixture, and this script does not look for it in the wheel"
            )
    return problems


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    dist = pathlib.Path(args[0]) if args else ROOT / "dist"
    wheels = sorted(dist.glob("*.whl"))
    if not wheels:
        print(f"no wheel in {dist}: run python -m build first")
        return 1
    with zipfile.ZipFile(wheels[-1]) as wheel:
        names = set(wheel.namelist())
        entry_points = "".join(
            wheel.read(n).decode("utf-8")
            for n in names
            if n.endswith(".dist-info/entry_points.txt")
        )
    problems = check(ROOT, names, entry_points)
    for item in problems:
        print("problem:", item)
    print(f"{wheels[-1].name}: {len(names)} entries, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
