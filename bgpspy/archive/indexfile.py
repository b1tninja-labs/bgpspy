"""The on-disk form of one indexed dump: versioned, hashed with SHA-256, and read as untrusted input.

The layout is this package's own (no RFC defines it) and is written down in
``docs/archive/index-format.md``; change the two together and raise :data:`VERSION`.
:class:`bgpspy.archive.history.Archive` writes it with ``save_index`` and reads it with
``add_index``.

The hash in the header finds damage: a flipped bit, a short copy. It is not a signature, since
whoever can rewrite the file can rewrite the hash. So :func:`decode_body` checks every field as if
the hash had proved nothing, and a caller who needs to know that a file is the one it wrote pins
the digest ``save_index`` returned (``expected_sha256``).
"""

from __future__ import annotations

import hashlib
import ipaddress
import itertools
import os
import pathlib
import struct
import tempfile
from dataclasses import dataclass

from .._replace import retry_denied

__all__ = [
    "MAGIC",
    "MAX_SIZE",
    "VERSION",
    "DumpIndex",
    "IndexFormatError",
    "read_index",
    "write_index",
]

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Peer = tuple[str, int]

MAGIC = b"BGPSIDX\x00"
VERSION = 1
MAX_SIZE = 1 << 29
"""Default limit on an index file, 512 MiB. A chosen bound, not a measured need."""

_PREAMBLE = struct.Struct(">8sHHQ")  # magic, version, reserved, body length
_HEADER_SIZE = _PREAMBLE.size + hashlib.sha256().digest_size
_U8 = struct.Struct(">B")
_U16 = struct.Struct(">H")
_U32 = struct.Struct(">I")
_INFO = struct.Struct(">IQQI")  # timestamp, routes, unreadable, peers
_FAMILIES: dict[int, tuple[type[ipaddress.IPv4Network | ipaddress.IPv6Network], int]] = {
    4: (ipaddress.IPv4Network, 4),
    6: (ipaddress.IPv6Network, 16),
}


class IndexFormatError(ValueError):
    """An index file that is refused, or content the format cannot hold."""


@dataclass(frozen=True)
class DumpIndex:
    """What an index holds of one dump.

    ``votes`` maps each prefix to the peers announcing it from each origin AS, and ``ambiguous``
    maps a prefix to the peers whose route named no single origin. A prefix with only such routes
    has an empty mapping in ``votes``; every key of ``ambiguous`` is a key of ``votes``.
    """

    collector: str
    name: str
    timestamp: int
    routes: int
    peers: int
    unreadable: int
    votes: dict[Network, dict[int, set[Peer]]]
    ambiguous: dict[Network, set[Peer]]


def _peer_key(peer: Peer) -> tuple[int, bytes, int]:
    address = ipaddress.ip_address(peer[0])
    return address.version, address.packed, peer[1]


def _prefix_key(prefix: Network) -> tuple[int, int, int]:
    return prefix.version, int(prefix.network_address), prefix.prefixlen


def _text(value: str) -> bytes:
    try:
        raw = value.encode("utf-8")
        return _U16.pack(len(raw)) + raw
    except (UnicodeEncodeError, struct.error) as error:
        raise IndexFormatError("a name is not UTF-8 text of at most 65535 octets") from error


def _encode_body(index: DumpIndex) -> bytes:
    voters: set[Peer] = set()
    for by_origin in index.votes.values():
        voters.update(*by_origin.values())
    voters.update(*index.ambiguous.values())
    if len(voters) > 0xFFFF:
        raise IndexFormatError(f"{len(voters)} peers; format {VERSION} numbers at most 65535")
    table = sorted(voters, key=_peer_key)
    number = {peer: at for at, peer in enumerate(table)}

    def peer_set(peers: set[Peer]) -> bytes:
        numbers = sorted(number[p] for p in peers)
        return _U16.pack(len(numbers)) + struct.pack(f">{len(numbers)}H", *numbers)

    out = bytearray(_text(index.collector) + _text(index.name))
    out += _INFO.pack(index.timestamp, index.routes, index.unreadable, index.peers)
    out += _U16.pack(len(table))
    for peer in table:
        version, packed, asn = _peer_key(peer)
        out += _U8.pack(version) + packed + _U32.pack(asn)
    out += _U32.pack(len(index.votes))
    for prefix in sorted(index.votes, key=_prefix_key):
        octets = (prefix.prefixlen + 7) // 8
        out += bytes([prefix.version, prefix.prefixlen]) + prefix.network_address.packed[:octets]
        out += peer_set(index.ambiguous.get(prefix, set()))
        by_origin = index.votes[prefix]
        out += _U32.pack(len(by_origin))
        for asn in sorted(by_origin):
            out += _U32.pack(asn) + peer_set(by_origin[asn])
    return bytes(out)


def write_index(path: pathlib.Path, index: DumpIndex, *, max_size: int = MAX_SIZE) -> str:
    """Write ``index`` to ``path`` and return the file's SHA-256 (the header's, in hex).

    The same content gives the same octets. The file is written beside ``path`` and renamed over
    it, so a reader never sees half of one. ``IndexFormatError`` when the content does not fit the
    format or the file would be larger than ``max_size``, which :func:`read_index` would refuse.
    """
    body = _encode_body(index)
    size = _HEADER_SIZE + len(body)
    if size > max_size:
        raise IndexFormatError(f"the index is {size} octets, over the limit of {max_size}")
    preamble = _PREAMBLE.pack(MAGIC, VERSION, 0, len(body))
    digest = hashlib.sha256(preamble + body)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(preamble + digest.digest() + body)
        retry_denied(lambda: os.replace(temporary, path))
    finally:
        pathlib.Path(temporary).unlink(missing_ok=True)
    return digest.hexdigest()


class _Reader:
    def __init__(self, body: bytes) -> None:
        self._body = body
        self._at = 0

    def take(self, count: int) -> bytes:
        end = self._at + count
        if end > len(self._body):
            raise IndexFormatError("the body ends inside a field")
        piece = self._body[self._at : end]
        self._at = end
        return piece

    def number(self, layout: struct.Struct) -> int:
        value: int = layout.unpack(self.take(layout.size))[0]
        return value

    def text(self) -> str:
        try:
            return self.take(self.number(_U16)).decode("utf-8")
        except UnicodeDecodeError as error:
            raise IndexFormatError("a name is not UTF-8") from error

    def peer_set(self, table: list[Peer]) -> set[Peer]:
        count = self.number(_U16)
        numbers = struct.unpack(f">{count}H", self.take(2 * count))
        if any(a >= b for a, b in itertools.pairwise(numbers)):
            raise IndexFormatError("peer numbers are not strictly ascending")
        if numbers and numbers[-1] >= len(table):
            raise IndexFormatError("a peer number is beyond the peer table")
        return {table[n] for n in numbers}

    def finished(self) -> bool:
        return self._at == len(self._body)


def _decode_prefix(reader: _Reader) -> Network:
    version, length = reader.take(2)
    if version not in _FAMILIES:
        raise IndexFormatError(f"unknown address family {version}")
    kind, width = _FAMILIES[version]
    if length > width * 8:
        raise IndexFormatError(f"prefix length {length} is too long for IPv{version}")
    packed = reader.take((length + 7) // 8).ljust(width, b"\x00")
    try:
        return kind((packed, length))
    except ValueError as error:  # bits set beyond the prefix length
        raise IndexFormatError("a prefix has host bits set") from error


def decode_body(body: bytes) -> DumpIndex:
    """Decode and check the body of an index file; ``IndexFormatError`` for anything off."""
    reader = _Reader(body)
    collector, name = reader.text(), reader.text()
    timestamp, routes, unreadable, peers = _INFO.unpack(reader.take(_INFO.size))

    table: list[Peer] = []
    previous_peer: tuple[int, bytes, int] | None = None
    for _ in range(reader.number(_U16)):
        version = reader.number(_U8)
        if version not in _FAMILIES:
            raise IndexFormatError(f"unknown address family {version}")
        packed = reader.take(_FAMILIES[version][1])
        key = version, packed, reader.number(_U32)
        if previous_peer is not None and key <= previous_peer:
            raise IndexFormatError("the peer table is not strictly ascending")
        previous_peer = key
        table.append((str(ipaddress.ip_address(packed)), key[2]))

    votes: dict[Network, dict[int, set[Peer]]] = {}
    ambiguous: dict[Network, set[Peer]] = {}
    previous_prefix: tuple[int, int, int] | None = None
    total = 0
    # A count is never trusted for an allocation: each turn reads octets or raises.
    for _ in range(reader.number(_U32)):
        prefix = _decode_prefix(reader)
        order = _prefix_key(prefix)
        if previous_prefix is not None and order <= previous_prefix:
            raise IndexFormatError("prefixes are not strictly ascending")
        previous_prefix = order
        unclear = reader.peer_set(table)
        by_origin: dict[int, set[Peer]] = {}
        previous_asn = -1
        for _ in range(reader.number(_U32)):
            asn = reader.number(_U32)
            if asn <= previous_asn:
                raise IndexFormatError("origins are not strictly ascending")
            previous_asn = asn
            by_origin[asn] = reader.peer_set(table)
            if not by_origin[asn]:
                raise IndexFormatError("an origin without a peer")
            total += len(by_origin[asn])
        if not by_origin and not unclear:
            raise IndexFormatError("a prefix without a route")
        votes[prefix] = by_origin
        if unclear:
            ambiguous[prefix] = unclear
            total += len(unclear)

    if not reader.finished():
        raise IndexFormatError("octets follow the last prefix")
    if total + unreadable > routes or len(table) > peers:
        raise IndexFormatError("the route or peer count is below what the index holds")
    return DumpIndex(collector, name, timestamp, routes, peers, unreadable, votes, ambiguous)


def read_index(
    path: pathlib.Path, *, max_size: int = MAX_SIZE, expected_sha256: str | None = None
) -> DumpIndex:
    """Read the index file at ``path``.

    ``IndexFormatError`` for a foreign magic, an unknown version, a length that disagrees with
    the file, a file over ``max_size`` (checked before the body is read), a hash that does not
    match, a hash other than ``expected_sha256`` when one is given, or a body that breaks any
    rule of the format. ``OSError`` when the file cannot be read.
    """
    with path.open("rb") as stream:
        header = stream.read(_HEADER_SIZE)
        if header[: len(MAGIC)] != MAGIC:
            raise IndexFormatError("not a bgpspy index file")
        if len(header) < _HEADER_SIZE:
            raise IndexFormatError("the header is truncated")
        _, version, reserved, length = _PREAMBLE.unpack_from(header)
        if version != VERSION:
            raise IndexFormatError(f"unsupported index version {version}; only {VERSION} is read")
        if reserved:
            raise IndexFormatError("the reserved field is not zero")
        size = os.fstat(stream.fileno()).st_size
        if size > max_size:
            raise IndexFormatError(f"the file is {size} octets, over the limit of {max_size}")
        if length != size - _HEADER_SIZE:
            raise IndexFormatError(
                "the body length disagrees with the file (truncated or extended)"
            )
        body = stream.read(length)
    digest = hashlib.sha256(header[: _PREAMBLE.size] + body)
    if digest.digest() != header[_PREAMBLE.size :]:
        raise IndexFormatError("SHA-256 mismatch: the file is corrupted")
    if expected_sha256 is not None and digest.hexdigest() != expected_sha256.lower():
        raise IndexFormatError("the file is not the one expected: its SHA-256 differs")
    return decode_body(body)
