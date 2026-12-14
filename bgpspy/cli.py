"""The ``bgpspy`` command: ``listen`` for the speaker, otherwise the name of a module."""

from __future__ import annotations

import importlib
import sys
from collections.abc import Sequence

MODULES = ("codec", "archive", "feeds", "bmp", "validate", "irr")
USAGE = "usage: bgpspy listen [options] | bgpspy {" + ",".join(MODULES) + "} [options]"


def main(argv: Sequence[str] | None = None) -> int:
    """Hand the arguments to the module they name, importing only that one."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in MODULES:
        return importlib.import_module(f".{args[0]}.cli", __package__).main(args[1:])
    if args and args[0] in ("-h", "--help"):
        print(USAGE)
        return 0
    if not args or args[0] != "listen":
        print(USAGE, file=sys.stderr)
        return 2
    from .speaker.cli import main as speaker

    return speaker(args)
