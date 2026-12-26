"""``bgpspy codec decode``: BGP messages given as hex or as a file, one JSON object per message.

It reads no network and holds no protocol rule: :func:`bgpspy.codec.message.decode_stream` frames
and judges, :func:`bgpspy.codec.attribute.decode_attributes` reads the values and
:func:`bgpspy.codec.limits.check` bounds them. The input is untrusted. An MRT file is not read here,
because ``codec`` imports no other module; ``bgpspy feeds replay`` reads MRT.
"""

from __future__ import annotations

import argparse
import dataclasses
import enum
import ipaddress
import json
import pathlib
import sys
from collections.abc import Sequence

from . import limits
from .attribute import Action, decode_attributes
from .errors import BgpError
from .message import Message, Open, RouteRefresh, Update, decode_stream, measure
from .registry import attribute_name

__all__ = ["MAX_INPUT", "build_parser", "describe", "jsonable", "main"]

MAX_INPUT = 1 << 24
"""The most octets read from ``--file``. A chosen bound."""

_ADD_PATH = frozenset({(1, 1), (1, 2), (2, 1), (2, 2)})

_EXAMPLES = """\
Examples:
  bgpspy codec decode ffffffffffffffffffffffffffffffff001304
  bgpspy codec decode --file messages.bin"""


def jsonable(value: object) -> object:
    """A decoded value as JSON types: octets in hex, addresses as text, enumerations by name."""
    if isinstance(value, enum.Enum):
        return value.name.lower() if value.name else value.value
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(
        value,
        ipaddress.IPv4Address
        | ipaddress.IPv6Address
        | ipaddress.IPv4Network
        | ipaddress.IPv6Network,
    ):
        return str(value)
    if isinstance(value, tuple | list):
        return [jsonable(item) for item in value]
    if dataclasses.is_dataclass(value):
        return {f.name: jsonable(getattr(value, f.name)) for f in dataclasses.fields(value)}
    raise TypeError(f"no JSON form for {type(value).__name__}")


def describe(
    message: Message, *, four_octet_as: bool = True, add_path: bool = False
) -> tuple[dict[str, object], Action]:
    """``message`` as a JSON object, with the strongest RFC 7606 action any of its attributes needs.

    Raises :class:`bgpspy.codec.limits.BudgetExceeded` for an UPDATE over the default budget.
    """
    if isinstance(message, Update):
        decoded = decode_attributes(
            message.attributes,
            four_octet_as=four_octet_as,
            add_path=_ADD_PATH if add_path else frozenset(),
        )
        limits.check(measure(message, decoded))
        action = max([message.action, *(u.action for u in decoded.undecodable)])
        values = {
            f.name: jsonable(found)
            for f in dataclasses.fields(decoded)
            if f.name not in ("four_octet_as", "unknown", "undecodable")
            # Identity, not equality: ORIGIN IGP and a MED of 0 are values.
            and (found := getattr(decoded, f.name)) is not None
            and found is not False
            and found != ()
        }
        described: dict[str, object] = {
            "type": "update",
            "action": jsonable(action),
            "withdrawn": jsonable(message.withdrawn),
            "nlri": jsonable(message.nlri),
            "attributes": [
                {
                    "type_code": a.type_code,
                    "name": attribute_name(a.type_code),
                    "flags": a.flags,
                    "value": a.value.hex(),
                }
                for a in message.attributes
            ],
            "decoded": values,
        }
        for name in ("withdrawn_path_ids", "nlri_path_ids"):
            if ids := getattr(message, name):
                described[name] = list(ids)
        faults = [
            {"type_code": i.type_code, "action": jsonable(i.action), "reason": i.reason}
            for i in message.issues
        ] + [
            {
                "type_code": u.attribute.type_code,
                "action": jsonable(u.action),
                "reason": u.reason,
            }
            for u in decoded.undecodable
        ]
        if faults:
            described["issues"] = faults
        return described, action
    kind = "route-refresh" if isinstance(message, RouteRefresh) else type(message).__name__.lower()
    described = {"type": kind}
    described.update(
        {f.name: jsonable(getattr(message, f.name)) for f in dataclasses.fields(message)}
    )
    if isinstance(message, Open):
        described["capabilities"] = jsonable(message.capabilities)
    return described, Action.NONE


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bgpspy codec",
        description="Decode BGP messages to JSON lines. Reads no network.",
        epilog=_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("decode", help="decode whole BGP messages, header included")
    one.add_argument("hex", nargs="*", help="the octets in hex; the arguments are joined")
    one.add_argument("--file", type=pathlib.Path, help="a file of raw messages, back to back")
    one.add_argument("--two-octet-as", action="store_true", help="AS numbers are two octets")
    one.add_argument("--internal", action="store_true", help="the session was internal")
    one.add_argument(
        "--extended-message", action="store_true", help="allow messages of up to 65535 octets"
    )
    one.add_argument(
        "--add-path",
        action="store_true",
        help="IPv4 and IPv6 unicast and multicast NLRI carry Path Identifiers",
    )
    return parser


def _read(args: argparse.Namespace) -> bytes:
    if args.file is None:
        return bytes.fromhex("".join(args.hex))
    with args.file.open("rb") as stream:
        raw: bytes = stream.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError(f"the file is over {MAX_INPUT} octets")
    return raw


def main(argv: Sequence[str] | None = None) -> int:
    """Return 0, or 1 for input that does not decode or an UPDATE that is not to be used as sent."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if bool(args.hex) == (args.file is not None):
        parser.error("give the message in hex or with --file, not both and not neither")
    status = 0
    try:
        raw = _read(args)
        messages, used = decode_stream(
            raw,
            max_length=limits.EXTENDED_MESSAGE_LENGTH
            if args.extended_message
            else limits.MAX_MESSAGE_LENGTH,
            four_octet_as=not args.two_octet_as,
            internal=args.internal,
            add_path=_ADD_PATH if args.add_path else frozenset(),
        )
        for number, message in enumerate(messages, start=1):
            described, action = describe(
                message, four_octet_as=not args.two_octet_as, add_path=args.add_path
            )
            print(json.dumps(described))
            if action >= Action.TREAT_AS_WITHDRAW:
                print(
                    f"bgpspy codec: message {number}: malformed UPDATE ({action.name.lower()})",
                    file=sys.stderr,
                )
                status = 1
        if used != len(raw):
            raise ValueError(f"{len(raw) - used} octets at the end are not a whole message")
        if not messages:
            raise ValueError("no message in the input")
    except (BgpError, ValueError, OSError) as error:
        print(f"bgpspy codec: {error}", file=sys.stderr)
        return 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
