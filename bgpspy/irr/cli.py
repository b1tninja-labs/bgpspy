"""``bgpspy irr``: RPSL files on disk as JSON, and set expansion over them. No server is asked.

Objects are read by :mod:`bgpspy.irr.parser` and expanded by :mod:`bgpspy.irr.sets` from an
:class:`~bgpspy.irr.sets.ObjectStore`; this module only reads the files and prints what they return.
The whois client is not reachable from here.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from typing import Any

from .parser import RpslObject, RpslSyntaxError, parse_bytes, parse_lenient
from .sets import ObjectStore, expand

__all__ = ["MAX_FILE_BYTES", "build_parser", "main"]

# The reply bound of bgpspy.irr.client.query; a database dump needs --max-bytes.
MAX_FILE_BYTES = 16 * 1024 * 1024

EPILOG = """\
Examples:
  bgpspy irr parse objects.rpsl
  bgpspy irr expand AS-EXAMPLE sets.rpsl routes.rpsl

Exit status: 0 on success; 1 for a file that cannot be read or is not RPSL; 3 when "expand"
printed a result that is not the whole answer (see its "issues" and "rejected")."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bgpspy irr",
        description="Read RPSL (RFC 2622) from local files. No registry is queried.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    limits = argparse.ArgumentParser(add_help=False)
    limits.add_argument(
        "--max-bytes",
        type=int,
        default=MAX_FILE_BYTES,
        help="refuse a larger input file (default %(default)s)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    parse = commands.add_parser(
        "parse",
        parents=[limits],
        help="print the objects of a file as JSON lines",
        description="Print one JSON object for each RPSL object of a file.",
    )
    parse.add_argument("file")
    parse.add_argument("--source", help="the source recorded on each object (default: the file)")
    parse.add_argument(
        "--lenient",
        action="store_true",
        help="print what can be read and report each bad line; the exit status is still 1",
    )
    expansion = commands.add_parser(
        "expand",
        parents=[limits],
        help="expand an as-set, route-set or rtr-set from the objects of local files",
        description="Expand a set from the objects of local files, printed as one JSON object.",
    )
    expansion.add_argument("name", help="the set, for example AS-EXAMPLE or RS-EXAMPLE")
    expansion.add_argument("files", nargs="+", metavar="FILE")
    expansion.add_argument(
        "--depth", type=int, default=32, help="levels of nested sets to open (default %(default)s)"
    )
    return parser


def _read(path: str, limit: int) -> bytes:
    if limit < 0:
        raise ValueError("--max-bytes must not be negative")
    data = bytearray()
    with open(path, "rb") as source:
        while len(data) <= limit and (chunk := source.read(min(1 << 20, limit + 1 - len(data)))):
            data += chunk
    if len(data) > limit:
        raise ValueError(f"{path}: larger than --max-bytes {limit}")
    return bytes(data)


def _object(obj: RpslObject) -> dict[str, Any]:
    return {
        "class": obj.cls,
        "key": obj.key,
        "source": obj.source,
        "line": obj.line,
        "attributes": [
            {"name": a.name, "value": a.value, "comment": a.comment, "line": a.line}
            for a in obj.attributes
        ],
    }


def _printable(text: str) -> str:
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def _fail(message: str) -> None:
    print(f"bgpspy irr: {_printable(message)}", file=sys.stderr)


def _parse_strict(path: str, source: str, limit: int) -> list[RpslObject]:
    data = _read(path, limit)
    try:
        return parse_bytes(data, source)
    except RpslSyntaxError as error:
        raise ValueError(f"{path}: {error}") from error


def _parse(args: argparse.Namespace) -> int:
    source = args.file if args.source is None else args.source
    if args.lenient:
        # One octet to one character, as parse_bytes reads them.
        objects, issues = parse_lenient(_read(args.file, args.max_bytes).decode("latin-1"), source)
    else:
        objects, issues = _parse_strict(args.file, source, args.max_bytes), []
    for obj in objects:
        print(json.dumps(_object(obj)))
    for issue in issues:
        _fail(f"{args.file}: line {issue.line}: {issue.reason}: {issue.text[:80]!r}")
    return 1 if issues else 0


def _expand(args: argparse.Namespace) -> int:
    store = ObjectStore()
    for path in args.files:
        for obj in _parse_strict(path, path, args.max_bytes):
            store.add(obj)
    found = expand(args.name, store, args.depth)
    result = {
        "name": found.name,
        "kind": found.kind,
        "complete": found.complete,
        "asns": sorted(found.asns),
        "ranges": [
            {"prefix": str(r.network), "min_length": r.low, "max_length": r.high}
            for r in sorted(
                found.ranges, key=lambda r: (r.network.version, r.network, r.low, r.high)
            )
        ],
        "routers": sorted(found.routers),
        "sets": found.sets,
        "sources": found.sources,
        "issues": [
            {"kind": i.kind, "subject": i.subject, "detail": i.detail} for i in found.issues
        ],
        "rejected": [
            {"source": source, "line": line, "reason": reason}
            for source, line, reason in store.rejected
        ],
    }
    print(json.dumps(result))
    return 0 if found.complete and not store.rejected else 3


def main(argv: Sequence[str] | None = None) -> int:
    """Run ``bgpspy irr``; see the exit statuses in ``--help``."""
    args = build_parser().parse_args(argv)
    try:
        return _parse(args) if args.command == "parse" else _expand(args)
    except (OSError, ValueError) as error:
        _fail(str(error))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
