"""``bgpspy listen``: accept one peer and print what it says, one JSON object per line."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import sys
from collections.abc import Sequence

from bgpspy.codec.attribute import AttrType
from bgpspy.codec.roles import Role

from .session import Down, Received, SessionConfig, StateChanged
from .transport import DEFAULT_PORT, Listener

__all__ = ["build_parser", "describe", "main"]

_ROLES = {role.name.lower().replace("_", "-"): role for role in Role}


def describe(event: Received | StateChanged | Down) -> dict[str, object]:
    """One event as a JSON object. Everything in it that the peer chose is untrusted data."""
    if isinstance(event, StateChanged):
        return {"event": "state", "old": str(event.old), "new": str(event.new)}
    if isinstance(event, Down):
        found: dict[str, object] = {"event": "down", "reason": event.reason, "sent": event.sent}
        if event.notification is not None:
            found["code"] = event.notification.code
            found["subcode"] = event.notification.subcode
        if event.update_raw:
            # RFC 7606 section 6: log the NLRI involved and the whole message.
            found["nlri"] = [str(p) for p in event.nlri]
            found["message"] = event.update_raw.hex()
        if event.communication is not None:
            found["communication"] = event.communication
        if event.communication_error is not None:
            found["communication_error"] = event.communication_error
            found["communication_data"] = event.peer_data.hex()
        return found
    update = event.update
    attributes = {str(a.type_code): a.value.hex() for a in update.attributes}
    described: dict[str, object] = {
        "event": "update",
        "withdrawn": [str(p) for p in event.withdrawn],
        "announced": [str(p) for p in event.announced],
        "action": event.action.name.lower(),
        "attributes": attributes,
        # The width of the AS numbers in "attributes" as received (RFC 6793 section 4).
        "four_octet_as": event.four_octet_as,
    }
    if event.announced:
        information = event.as_information
        if information.as_path is not None:
            described["as_path"] = information.as_path.hex()
            described["as_path_four_octet_as"] = information.four_octet_as
        if information.aggregator is not None:
            described["aggregator"] = {
                "asn": information.aggregator.asn,
                "address": str(information.aggregator.address),
            }
    if event.next_hop_ignored:
        described["next_hop_ignored"] = [str(p) for p in event.next_hop_ignored]
    if event.mp_reach is not None:
        described["next_hops"] = [str(a) for a in event.mp_reach.next_hops]
        if not update.nlri:
            # RFC 4760 section 3: NEXT_HOP means nothing when only MP_REACH_NLRI announces.
            attributes.pop(str(int(AttrType.NEXT_HOP)), None)
    if event.otc is not None:
        described["otc"] = event.otc
    if event.leaked:
        described["leaked"] = [str(p) for p in event.leaked]
        described["leak"] = event.leak
    if event.unexpected:
        described["multicast_ignored"] = [str(p) for p in event.unexpected]
    for name, families in (("disabled", event.disabled), ("ignored", event.ignored)):
        if families:
            described[name] = [f"{afi}/{safi}" for afi, safi in families]
    if event.faults:
        # RFC 7606 section 6 and RFC 4271 section 6.3: log what was wrong, the NLRI and the
        # whole message.
        described["issues"] = list(event.faults)
        described["nlri"] = [str(p) for p in event.nlri]
        described["message"] = event.raw.hex()
    return described


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bgpspy", description="A receive-only BGP speaker.")
    commands = parser.add_subparsers(dest="command", required=True)
    listen = commands.add_parser("listen", help="accept one peer and print its messages")
    listen.add_argument("--local-as", type=int, required=True)
    listen.add_argument("--bgp-id", type=ipaddress.IPv4Address, required=True)
    listen.add_argument("--peer-as", type=int, help="refuse any other AS")
    listen.add_argument("--hold-time", type=int, default=90)
    listen.add_argument("--role", choices=_ROLES, help="our BGP Role (RFC 9234); needs --peer-as")
    listen.add_argument("--strict-role", action="store_true", help="refuse a peer with no Role")
    listen.add_argument(
        "--max-prefixes", type=int, help="end the session past this many per family"
    )
    listen.add_argument("--shutdown-message", default="", help="sent when stopping (RFC 9003)")
    listen.add_argument("--bind", default="127.0.0.1")
    listen.add_argument("--port", type=int, default=DEFAULT_PORT)
    listen.add_argument("--allow-peer", help="the only source address accepted")
    listen.add_argument(
        "--interface",
        action="append",
        default=[],
        type=ipaddress.ip_interface,
        metavar="ADDRESS/LENGTH",
        help="our address on a subnet shared with a peer one hop away, for the next hop checks",
    )
    listen.add_argument(
        "--gtsm",
        action="store_true",
        help="RFC 5082 TTL security for a directly connected peer (Linux only)",
    )
    return parser


def _print(event: Received | StateChanged | Down) -> None:
    print(json.dumps(describe(event)), flush=True)


async def _listen(listener: Listener) -> None:
    """Serve until cancelled, or until an event cannot be written, which raises its ``OSError``."""
    failed: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    handler = listener.on_event

    def report(event: Received | StateChanged | Down) -> None:
        # Raised here, the transport would take it for a fault of the connection.
        if failed.done():
            return
        try:
            handler(event)
        except OSError as error:
            failed.set_exception(error)

    listener.on_event = report
    async with listener:
        print(f"listening on {listener.host} port {listener.port}", file=sys.stderr)
        await failed  # the listener serves from the moment it is open


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = SessionConfig(
            args.local_as,
            args.bgp_id,
            args.peer_as,
            args.hold_time,
            role=None if args.role is None else _ROLES[args.role],
            strict_role=args.strict_role,
            max_prefixes=args.max_prefixes,
            shutdown_communication=args.shutdown_message,
            interfaces=tuple(args.interface),
        )
        listener = Listener(
            config,
            _print,
            host=args.bind,
            port=args.port,
            allow_peer=args.allow_peer,
            gtsm=args.gtsm,
        )
    except ValueError as error:
        parser.error(str(error))
    try:
        asyncio.run(_listen(listener))
    except KeyboardInterrupt:
        return 0
    except OSError as error:
        print(f"bgpspy: {error}", file=sys.stderr)
        return 1
    return 0
