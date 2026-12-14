"""Command line entry point for bgpspy.archive.

The CLI is how most people meet a protocol library, so it is part of the public surface and
gets the same typing and testing discipline as the rest of the package.
"""

from __future__ import annotations

import argparse
import sys

USAGE = """\
Examples:
  bgpspy.archive lookup 8.8.8.8 -- asn, prefix, source RIB and validation state"""


def build_parser():
    return argparse.ArgumentParser(
        prog="bgpspy archive",
        description="MRT RIB table parsing, radix longest-prefix match and historical AS lookups with optional route origin validation state joined in",
        epilog=USAGE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )


def main(argv=None):
    """Parse arguments, then refuse to pretend the protocol works.

    Exiting non-zero is the correct behaviour for a shell. A CLI that printed a friendly
    banner and exited 0 would be indistinguishable from one that actually did something.
    """
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_usage(sys.stderr)
    print(
        "bgpspy.archive: no protocol behaviour is implemented yet; see ROADMAP.md", file=sys.stderr
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
