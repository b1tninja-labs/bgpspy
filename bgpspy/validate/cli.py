"""``bgpspy validate origin``: RFC 6811 origin validation against a local VRP file.

The states and the evidence are those of :func:`bgpspy.validate.origin.rov_state`; this module only
reads text. The VRP and route file formats are this command's own, described by no RFC:

    VRP file    one ``PREFIX MAXLENGTH ASN`` per line, for example ``192.0.2.0/24 26 64496``
    route file  one ``PREFIX ORIGIN`` per line, for example ``192.0.2.0/25 64496``

Fields are separated by white space, ``#`` starts a comment and blank lines are skipped. An AS
number is decimal, with or without ``AS`` in front. A route's ORIGIN may be ``NONE``, RFC 6811
section 2's value for a path that names no origin AS. Nothing is fetched, and no signature is
checked: the VRPs are taken as already validated.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from collections.abc import Iterator, Sequence
from typing import Any

from .origin import MAX_ASN, Network, Vrp, rov_state

__all__ = ["MAX_FILE_BYTES", "build_parser", "main"]

MAX_FILE_BYTES = 64 * 1024 * 1024

EPILOG = """\
Examples:
  bgpspy validate origin --vrps vrps.txt 192.0.2.0/24 64496
  bgpspy validate origin --vrps vrps.txt --routes routes.txt

VRP file: one "PREFIX MAXLENGTH ASN" per line. Route file: one "PREFIX ORIGIN" per line, where
ORIGIN is an AS number or NONE. "#" starts a comment. These formats are this command's own.

One JSON object is printed for each route. The exit status is 0 when every input could be read,
whatever the states, and 1 otherwise."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bgpspy validate",
        description="RFC 6811 route origin validation from local files. Nothing is fetched.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = parser.add_subparsers(dest="command", required=True)
    origin = commands.add_parser(
        "origin",
        help="validate prefix and origin AS pairs against a VRP file",
        description="Validate prefix and origin AS pairs against a VRP file.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    origin.add_argument("--vrps", required=True, help="the VRP file")
    origin.add_argument("--routes", help="a file of routes to validate")
    origin.add_argument(
        "--max-bytes",
        type=int,
        default=MAX_FILE_BYTES,
        help="refuse a larger input file (default %(default)s)",
    )
    origin.add_argument("pairs", nargs="*", metavar="PREFIX ORIGIN", help="routes to validate")
    return parser


def _lines(path: str, limit: int) -> Iterator[tuple[int, list[str]]]:
    """(line number, fields) of every line that holds something, from a file within ``limit``."""
    data = bytearray()
    with open(path, "rb") as source:
        while len(data) <= limit and (chunk := source.read(min(1 << 20, limit + 1 - len(data)))):
            data += chunk
    if len(data) > limit:
        raise ValueError(f"{path}: larger than --max-bytes {limit}")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as error:
        raise ValueError(f"{path}: not ASCII at octet {error.start}") from error
    for number, line in enumerate(text.split("\n"), start=1):
        fields = line.partition("#")[0].split()
        if fields:
            yield number, fields


def _number(text: str, what: str) -> int:
    if not (text.isascii() and text.isdigit() and len(text) <= len(str(MAX_ASN))):
        raise ValueError(f"not {what}: {text[:40]!r}")
    return int(text)


def _asn(text: str) -> int:
    number = _number(text[2:] if text[:2].upper() == "AS" else text, "an AS number")
    if number > MAX_ASN:
        raise ValueError(f"AS number above {MAX_ASN}: {number}")
    return number


def _prefix(text: str) -> Network:
    length = text.partition("/")[2]
    if not (length.isascii() and length.isdigit()) or "%" in text:
        raise ValueError(f"not a prefix in ADDRESS/LENGTH form: {text[:60]!r}")
    return ipaddress.ip_network(text)


def _read_vrps(path: str, limit: int) -> tuple[Vrp, ...]:
    found = []
    for number, fields in _lines(path, limit):
        try:
            if len(fields) != 3:
                raise ValueError("a VRP line is PREFIX MAXLENGTH ASN")
            length = _number(fields[1], "a maximum length")
            found.append(Vrp(_prefix(fields[0]), length, _asn(fields[2])))
        except ValueError as error:
            raise ValueError(f"{path}: line {number}: {error}") from error
    return tuple(found)


def _route(prefix: str, origin: str) -> tuple[Network, int | None]:
    return _prefix(prefix), None if origin.upper() == "NONE" else _asn(origin)


def _read_routes(args: argparse.Namespace) -> list[tuple[Network, int | None]]:
    """Every route asked for, all read before the first is judged."""
    if len(args.pairs) % 2:
        raise ValueError("routes are given as PREFIX ORIGIN pairs")
    routes = [_route(p, o) for p, o in zip(args.pairs[::2], args.pairs[1::2], strict=True)]
    if args.routes is not None:
        for number, fields in _lines(args.routes, args.max_bytes):
            try:
                if len(fields) != 2:
                    raise ValueError("a route line is PREFIX ORIGIN")
                routes.append(_route(*fields))
            except ValueError as error:
                raise ValueError(f"{args.routes}: line {number}: {error}") from error
    elif not routes:
        raise ValueError("no route to validate: give PREFIX ORIGIN pairs or --routes")
    return routes


def _vrp(vrp: Vrp) -> dict[str, Any]:
    return {"prefix": str(vrp.prefix), "max_length": vrp.max_length, "asn": vrp.asn}


def _printable(text: str) -> str:
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def main(argv: Sequence[str] | None = None) -> int:
    """Run ``bgpspy validate``; 0 on success, 1 for input that cannot be read."""
    args = build_parser().parse_args(argv)
    try:
        if args.max_bytes < 0:
            raise ValueError("--max-bytes must not be negative")
        vrps = _read_vrps(args.vrps, args.max_bytes)
        for prefix, origin in _read_routes(args):
            result = rov_state(prefix, origin, vrps)
            line = {
                "prefix": str(prefix),
                "origin": origin,
                "state": result.state.value,
                "matched": [_vrp(v) for v in result.matched],
                "covering": [_vrp(v) for v in result.covering],
            }
            print(json.dumps(line))
    except (OSError, ValueError) as error:
        print(f"bgpspy validate: {_printable(str(error))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
