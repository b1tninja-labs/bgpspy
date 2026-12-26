"""``bgpspy bmp decode``: a local file of BMP messages as JSON lines. It opens no socket.

The file is either BMP messages one after another, each as it was on the connection, or a capture
written by :mod:`bgpspy.bmp.store`; the capture magic tells them apart. Both are read as one
session through :class:`bgpspy.bmp.server.Connection`, so its limits and its lifecycle (Initiation
first, nothing after Termination, RFC 7854 section 3.3) apply to a file as to a live session.
Every field is what the package's decoders return: nothing is decoded here.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator, Sequence
from typing import Any, BinaryIO, cast

from .header import (
    COMMON_HEADER_LENGTH,
    MAX_MESSAGE_LENGTH,
    PER_PEER_HEADER_LENGTH,
    BmpError,
    CommonHeader,
    MsgType,
    PerPeerHeader,
    decode_common,
    decode_per_peer,
)
from .messages import (
    InfoTlv,
    PeerDownReason,
    PeerSessions,
    PeerUp,
    TermReason,
    add_path_families,
    decode_initiation,
    decode_peer_down,
    decode_peer_up,
    decode_route_mirroring,
    decode_statistics,
    decode_termination,
)
from .server import Connection
from .store import MAGIC, CaptureError, read_capture

__all__ = ["build_parser", "main"]

EPILOG = """\
Example:
  bgpspy bmp decode session.bmp

One JSON object is printed for each message, in file order. Decoding stops at the first message
that cannot be decoded: what came before it has been printed, and the exit status is 1."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bgpspy bmp",
        description="Decode BMP (RFC 7854) from a local file. No socket is opened.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = parser.add_subparsers(dest="command", required=True)
    decode = commands.add_parser(
        "decode",
        help="print a file of BMP messages as JSON lines",
        description="Print a file of BMP messages, or a bgpspy.bmp capture, as JSON lines.",
    )
    decode.add_argument("file", help="BMP messages one after another, or a capture file")
    return parser


class _Bounded:
    """A capture file whose records cannot make the reader ask for more than one message."""

    def __init__(self, source: BinaryIO) -> None:
        self._source = source

    def read(self, count: int) -> bytes:
        if count > MAX_MESSAGE_LENGTH:
            raise CaptureError(f"record of {count} octets is over the {MAX_MESSAGE_LENGTH} limit")
        return self._source.read(count)


def _stream(source: BinaryIO) -> Iterator[bytes]:
    """Cut a file of back-to-back messages by the length of each common header."""
    while head := source.read(COMMON_HEADER_LENGTH):
        length = decode_common(head).length
        rest = source.read(length - COMMON_HEADER_LENGTH)
        if len(rest) != length - COMMON_HEADER_LENGTH:
            raise BmpError(f"the file ends inside a message of {length} octets")
        yield head + rest


def _messages(source: BinaryIO) -> Iterator[tuple[int | None, bytes]]:
    """(collector time or None, one whole message) from either file format."""
    start = source.read(len(MAGIC) - 1)
    source.seek(0)
    if start == MAGIC[:-1]:
        for record in read_capture(cast("BinaryIO", _Bounded(source))):
            yield record.time, record.message
    else:
        for message in _stream(source):
            yield None, message


def _tlvs(items: Sequence[InfoTlv]) -> list[dict[str, Any]]:
    return [{"type": item.type, "value": item.value.hex()} for item in items]


def _peer(peer: PerPeerHeader) -> dict[str, Any]:
    return {
        "type": peer.peer_type,
        "flags": peer.flags,
        "distinguisher": peer.distinguisher.hex(),
        "address": None if peer.address is None else str(peer.address),
        "asn": peer.asn,
        "bgp_id": str(peer.bgp_id),
        "time": None if peer.time is None else peer.time.isoformat(),
    }


class _Decoder:
    """One file's session: what a Peer Up said is needed to read that peer's routes."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.sessions = PeerSessions()
        self.ups: dict[tuple[int, bytes, str], PeerUp] = {}

    def fields(self, header: CommonHeader, body: bytes) -> dict[str, Any]:
        kind = header.known_type
        if kind is None:
            return {"ignored": True}  # RFC 7854 section 4.1
        if kind is MsgType.INITIATION:
            initiation = decode_initiation(body)
            return {
                "sys_name": initiation.sys_name,
                "sys_descr": initiation.sys_descr,
                "strings": initiation.strings,
                "other": _tlvs(initiation.other),
            }
        if kind is MsgType.TERMINATION:
            termination = decode_termination(body)
            known = termination.known_reason
            return {
                "reason": termination.reason,
                "reason_name": None if known is None else TermReason(known).name,
                "strings": termination.strings,
                "other": _tlvs(termination.other),
            }
        peer = decode_per_peer(body)
        rest = body[PER_PEER_HEADER_LENGTH:]
        key = (peer.peer_type, peer.distinguisher, str(peer.address))
        found: dict[str, Any] = {"peer": _peer(peer)}
        if kind is MsgType.PEER_UP:
            up = decode_peer_up(rest, peer)
            self.sessions.peer_up(peer, up)
            self.ups[key] = up
            found.update(
                local_address=None if up.local_address is None else str(up.local_address),
                local_port=up.local_port,
                remote_port=up.remote_port,
                sent_open=up.sent_open.hex(),
                received_open=up.received_open.hex(),
                vrf_names=up.vrf_names,
                admin_labels=up.admin_labels,
                strings=up.strings,
                other=_tlvs(up.other),
            )
        elif kind is MsgType.PEER_DOWN:
            down = decode_peer_down(rest)
            self.sessions.peer_down(peer)
            self.ups.pop(key, None)
            reason = down.known_reason
            found.update(
                reason=down.reason,
                reason_name=None if reason is None else PeerDownReason(reason).name,
                notification=None if down.notification is None else down.notification.hex(),
                fsm_event=down.fsm_event,
                vrf_names=down.vrf_names,
                extra=down.extra.hex(),
            )
        elif kind is MsgType.ROUTE_MONITORING:
            found.update(self.routes(peer, key, rest))
        elif kind is MsgType.STATISTICS_REPORT:
            found["statistics"] = [
                {
                    "type": item.type,
                    "kind": item.kind,
                    "value": item.value,
                    "afi": item.afi,
                    "safi": item.safi,
                    "raw": item.raw.hex(),
                }
                for item in decode_statistics(rest).items
            ]
        else:
            mirror = decode_route_mirroring(rest)
            found.update(
                information=mirror.info,
                bgp_message=None if mirror.bgp_message is None else mirror.bgp_message.hex(),
                other=_tlvs(mirror.other),
            )
        return found

    def routes(
        self, peer: PerPeerHeader, key: tuple[int, bytes, str], pdu: bytes
    ) -> dict[str, Any]:
        # Imported here: both load bgpspy.codec, which the other messages do not need.
        from ..codec.limits import DEFAULT_BUDGET
        from .events import route_monitoring_events

        up = self.ups.get(key)
        add_path = frozenset() if up is None else add_path_families(up, peer)
        message = self.sessions.decode_route_monitoring(
            pdu, peer, add_path=add_path, budget=DEFAULT_BUDGET
        )
        events = [
            {
                "kind": event.kind.value,
                "prefix": str(event.prefix),
                "path_id": event.path_id,
                "as_path": None if event.as_path is None else event.as_path.hex(),
                "four_octet_as": event.four_octet_as,
                "reason": event.reason,
                "view": None if event.view is None else event.view.value,
            }
            for event in route_monitoring_events(message, peer, source=self.source)
        ]
        found: dict[str, Any] = {"events": events, "end_of_rib": message.end_of_rib}
        if not events and message.end_of_rib is None:
            found["pdu"] = pdu.hex()  # nothing the event model holds: keep the UPDATE visible
        return found


def _printable(text: str) -> str:
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def _decode(path: str) -> None:
    decoder = _Decoder(path)
    connection = Connection()
    with open(path, "rb") as source:
        messages = _messages(source)
        index = 0
        while True:
            try:
                item = next(messages, None)
                if item is None:
                    return
                time, message = item
                ((header, body),) = connection.feed(message)
                kind = header.known_type
                line: dict[str, Any] = {
                    "index": index,
                    "type": header.msg_type if kind is None else kind.name,
                    "length": header.length,
                }
                if time is not None:
                    line["collector_time_us"] = time
                line.update(decoder.fields(header, body))
            except BmpError as error:
                raise BmpError(f"message {index}: {error}") from error
            print(json.dumps(line))
            index += 1


def main(argv: Sequence[str] | None = None) -> int:
    """Run ``bgpspy bmp``; 0 on success, 1 for a file that cannot be read or decoded."""
    args = build_parser().parse_args(argv)
    from ..codec.errors import BgpError  # here, so that importing bgpspy.bmp stays light

    try:
        _decode(args.file)
    except (OSError, ValueError, BgpError) as error:
        print(f"bgpspy bmp: {_printable(str(error))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
