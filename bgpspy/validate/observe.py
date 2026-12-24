"""the normalised observation model from bgpspy.bmp and bgpspy.feeds.

An observation is one BGP UPDATE message as one peer of one collector sent it, with the time it was seen. The message is kept as its wire octets and never re-encoded, so a replay judges exactly the bytes that were received: `codec.message.encode` is not exact for an UPDATE with discarded attributes.

The stored form is this library's own design (no RFC defines it): one line of canonical JSON (ASCII, sorted keys, no spaces, ended by a newline) with the members of `_MEMBERS`, the message in lowercase hex. `Observation.from_bytes` accepts only what `Observation.to_bytes` writes, so loading and storing again gives the same bytes. The member ``format`` names the layout; any change to the layout, an added member included, needs a new name, because a reader that skipped a member could not write the same bytes back.

This module may import `bgpspy.codec` only (tests/test_layers.py), so it takes plain values and not `bgpspy.model.Event`; the caller that holds the bytes of a BMP Route Monitoring message or an MRT BGP4MP record builds the `Source`.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
from dataclasses import dataclass

from ..codec.errors import BgpError
from ..codec.message import MessageType, decode_header

__all__ = [
    "FORMAT",
    "Observation",
    "Source",
    "Vantage",
    "record",
]

FORMAT = "bgpspy.observation/1"

Address = ipaddress.IPv4Address | ipaddress.IPv6Address

_MAX_MESSAGE = 65535
# Twice the largest message in hex, plus room for the other members.
_MAX_STORED = 2 * _MAX_MESSAGE + 4096
_MEMBERS = frozenset(
    {
        "add_path",
        "at",
        "collector",
        "format",
        "four_octet_as",
        "peer_address",
        "peer_asn",
        "update",
    }
)


@dataclass(frozen=True, slots=True)
class Vantage:
    """One peer of one collector: the unit that can be asked whether it saw a route."""

    collector: str
    peer_address: Address
    peer_asn: int

    def __post_init__(self) -> None:
        if not isinstance(self.collector, str) or not self.collector:
            raise ValueError("a collector name must be a non-empty string")
        if not isinstance(self.peer_address, ipaddress.IPv4Address | ipaddress.IPv6Address):
            raise TypeError("peer_address must be an ipaddress address")
        if type(self.peer_asn) is not int or not 0 <= self.peer_asn <= 0xFFFFFFFF:
            raise ValueError(f"peer_asn must be an integer 0..4294967295, not {self.peer_asn!r}")


@dataclass(frozen=True, slots=True)
class Source:
    """Where an UPDATE came from, and what is needed to decode it later.

    ``four_octet_as`` is the AS number width of the session and ``add_path`` the <AFI, SAFI> pairs received with Path Identifiers. Neither is in the message, so both are recorded with it.
    """

    vantage: Vantage
    four_octet_as: bool = True
    add_path: frozenset[tuple[int, int]] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.vantage, Vantage):
            raise TypeError("vantage must be a Vantage")
        if not isinstance(self.four_octet_as, bool):
            raise TypeError("four_octet_as must be a bool")
        families = frozenset(tuple(family) for family in self.add_path)
        for family in families:
            if len(family) != 2 or not all(type(n) is int and 0 <= n <= 0xFFFF for n in family):
                raise ValueError(f"add_path holds (AFI, SAFI) pairs, not {family!r}")
        object.__setattr__(self, "add_path", families)


@dataclass(frozen=True, slots=True)
class Observation:
    """One UPDATE, its source and its time. Build it with `record`."""

    source: Source
    at: datetime.datetime
    update: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.source, Source):
            raise TypeError("source must be a Source")
        if not isinstance(self.at, datetime.datetime) or self.at.utcoffset() != datetime.timedelta(
            0
        ):
            raise ValueError("an observation time must be timezone-aware UTC")
        if not isinstance(self.update, bytes | bytearray | memoryview):
            raise TypeError("update must be the octets of a BGP message")
        octets = bytes(self.update)
        try:
            header = decode_header(octets, max_length=_MAX_MESSAGE)
        except BgpError as error:
            raise ValueError(f"not a BGP message: {error}") from error
        if header.type != MessageType.UPDATE or header.length != len(octets):
            raise ValueError("an observation holds exactly one whole UPDATE message")
        object.__setattr__(self, "update", octets)
        object.__setattr__(self, "at", self.at.astimezone(datetime.UTC))

    def to_bytes(self) -> bytes:
        """The stored form (see the module docstring)."""
        vantage = self.source.vantage
        document = {
            "add_path": sorted(list(family) for family in self.source.add_path),
            "at": self.at.isoformat(timespec="microseconds"),
            "collector": vantage.collector,
            "format": FORMAT,
            "four_octet_as": self.source.four_octet_as,
            "peer_address": str(vantage.peer_address),
            "peer_asn": vantage.peer_asn,
            "update": self.update.hex(),
        }
        text = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return text.encode("ascii") + b"\n"

    @classmethod
    def from_bytes(cls, stored: bytes) -> Observation:
        """Read one stored observation; raise ValueError for anything `to_bytes` would not write."""
        if len(stored) > _MAX_STORED:
            raise ValueError("stored observation is too long")
        try:
            document = json.loads(stored.decode("ascii"))
            if not isinstance(document, dict) or set(document) != _MEMBERS:
                raise ValueError("wrong members")
            if document["format"] != FORMAT:
                raise ValueError(f"unknown format {document['format']!r}")
            vantage = Vantage(
                document["collector"],
                ipaddress.ip_address(document["peer_address"]),
                document["peer_asn"],
            )
            source = Source(vantage, document["four_octet_as"], document["add_path"])
            found = cls(
                source,
                datetime.datetime.fromisoformat(document["at"]),
                bytes.fromhex(document["update"]),
            )
        except (ValueError, TypeError, RecursionError) as error:
            raise ValueError(f"not a stored observation: {error}") from error
        if found.to_bytes() != stored:
            raise ValueError("not a stored observation: not in canonical form")
        return found


def record(update: bytes, source: Source, at: datetime.datetime) -> Observation:
    """Record one received UPDATE (design: replayable byte for byte from its stored form).

    ``update`` is the whole message, header included. Only the header is checked here: an UPDATE whose attributes are faulty is still what was observed, and is judged when it is read. Nothing is written anywhere; keep `Observation.to_bytes`, and concatenate those lines to make a set that `replay.fixture_loader` reads.

    Raises:
        TypeError: an argument has the wrong type.
        ValueError: ``update`` is not exactly one UPDATE message, or ``at`` is not aware UTC.
    """
    return Observation(source, at, update)
