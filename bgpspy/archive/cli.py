"""``bgpspy archive lookup``: longest-prefix match of addresses against one local RIB dump.

It reads the file it is given and no network; the answer is :func:`bgpspy.archive.history.lookup`'s.
The dump is untrusted: each MRT record is bounded by :func:`bgpspy.archive.mrt.iter_records`, while
the index held in memory grows with the dump. No validation state is given: ``archive`` may not
import ``validate``, and the library reads no VRPs from a file.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import zlib
from collections.abc import Sequence

from .history import Archive, Lookup, lookup
from .lpm import build_radix, longest_match

__all__ = ["build_parser", "describe", "main"]

_EXAMPLES = """\
Example:
  bgpspy archive lookup --rib rib.20260101.0000.bz2 192.0.2.1 2001:db8::1"""


def describe(found: Lookup) -> dict[str, object]:
    """One answer and the dump it came from, as a JSON object."""
    return {
        "address": found.address,
        "prefix": None if found.prefix is None else str(found.prefix),
        "origins": list(found.origins),
        "agreement": {str(asn): peers for asn, peers in found.agreement.items()},
        "peers_seen": found.peers_seen,
        "ambiguous_peers": found.ambiguous_peers,
        "dump": {
            "collector": found.dump.collector,
            "name": found.dump.name,
            "date": found.when.isoformat(),
            "routes": found.dump.routes,
            "peers": found.dump.peers,
            "unreadable": found.dump.unreadable,
        },
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bgpspy archive",
        description="Longest-prefix match against a local MRT RIB dump. Reads no network.",
        epilog=_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("lookup", help="the prefix and origin AS of each address")
    one.add_argument("addresses", nargs="+", metavar="ADDRESS")
    one.add_argument(
        "--rib",
        type=pathlib.Path,
        required=True,
        help="a TABLE_DUMP_V2 dump: plain, .gz or .bz2",
    )
    one.add_argument("--collector", default="", help="a name to report for the dump")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Return 0 when every address was answered (a miss is an answer), else 1."""
    args = build_parser().parse_args(argv)
    try:
        # Refuse a bad address before reading what may be a very large file.
        nothing = build_radix(())
        for address in args.addresses:
            longest_match(nothing, address)
        archive = Archive()
        dump = archive.add_path(args.rib, collector=args.collector)
        for address in args.addresses:
            print(json.dumps(describe(lookup(archive, address, dump.date))))
    except (ValueError, OSError, EOFError, zlib.error) as error:
        print(f"bgpspy archive: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
