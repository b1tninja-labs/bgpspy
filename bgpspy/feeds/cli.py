"""``bgpspy feeds replay``: local MRT updates files as events, one JSON object per line.

It reads the files it is given and no network; the events are :func:`bgpspy.feeds.mrt.iter_updates`'.
The files are untrusted: each MRT record is bounded by :func:`bgpspy.archive.mrt.iter_records`.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import zlib
from collections.abc import Sequence

from bgpspy.codec.aspath import parse_as_path
from bgpspy.codec.errors import BgpError

from ..model import Event
from .mrt import Stats, iter_updates

__all__ = ["build_parser", "describe", "main"]

_EXAMPLES = """\
Example:
  bgpspy feeds replay updates.20260101.0000.bz2 updates.20260101.0015.bz2"""


def describe(event: Event) -> dict[str, object]:
    """One event as a JSON object. Everything in it that a peer chose is untrusted data."""
    described: dict[str, object] = {
        "time": None if event.time is None else event.time.isoformat(),
        "source": event.source,
        "kind": event.kind.value,
        "peer": {
            "address": None if event.peer.address is None else str(event.peer.address),
            "asn": event.peer.asn,
        },
    }
    if event.prefix is not None:
        described["prefix"] = str(event.prefix)
    if event.path_id is not None:
        described["path_id"] = event.path_id
    if event.as_path is not None:
        described["as_path"] = [
            {"type": segment.type.name.lower(), "asns": list(segment.asns)}
            for segment in parse_as_path(event.as_path, event.four_octet_as)
        ]
    if event.old_state is not None:
        described["old_state"] = event.old_state
        described["new_state"] = event.new_state
    if event.reason:
        described["reason"] = event.reason
    return described


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bgpspy feeds",
        description="Replay local MRT updates files as events in NDJSON. Reads no network.",
        epilog=_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("replay", help="print the events of each file, in the order given")
    one.add_argument(
        "files", nargs="+", type=pathlib.Path, metavar="FILE", help="plain, .gz or .bz2"
    )
    one.add_argument(
        "--tolerant",
        action="store_true",
        help="skip and count a BGP4MP record that cannot be read instead of stopping",
    )
    return parser


def _summary(stats: Stats) -> None:
    """What was read and what gave no event, on standard error."""
    print(
        f"bgpspy feeds: {stats.records} records, {stats.events} events, "
        f"{stats.malformed} malformed",
        file=sys.stderr,
    )
    for reason, count in stats.unmapped.snapshot().items():
        print(f"bgpspy feeds: no event: {reason}: {count}", file=sys.stderr)
    for reason in stats.examples:
        print(f"bgpspy feeds: malformed: {reason}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Return 0 when everything was read, 1 for a malformed record or a file that cannot be."""
    args = build_parser().parse_args(argv)
    stats = Stats()
    status = 0
    for path in args.files:
        try:
            for event in iter_updates(path, stats=stats, tolerant=args.tolerant):
                print(json.dumps(describe(event)))
        except (BgpError, ValueError, OSError, EOFError, zlib.error) as error:
            print(f"bgpspy feeds: {path}: {error}", file=sys.stderr)
            status = 1
            break
    _summary(stats)
    return 1 if stats.malformed else status


if __name__ == "__main__":
    raise SystemExit(main())
