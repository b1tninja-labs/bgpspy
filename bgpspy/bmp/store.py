"""the capture file a monitoring session is written to and replayed from.

No RFC defines this format; it is this library's own design (ROADMAP row ``store.capture-format``).
It carries BMP messages as they arrived, so a session can be re-read deterministically by
:func:`bgpspy.bmp.replay.from_capture` and by a test.

Layout, all integers big-endian::

    file    = magic record*
    magic   = "BMPCAP" 0x00 version        ; version is one octet, 1 is the only one
    record  = time:uint64 length:uint32 message
    message = exactly ``length`` octets: one complete BMP message, common header included

``time`` is microseconds since the Unix epoch when the collector read the message; it is the
collector's clock and not the per-peer timestamp of RFC 7854 section 4.2. ``length`` repeats the
length field of the message's common header (RFC 7854 section 4.1) so a reader can skip a record
without decoding it, and the two must agree. The message is not otherwise interpreted: an
unknown message type is stored and returned (section 4.1).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .header import BmpError, decode_common

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from typing import BinaryIO

__all__ = [
    "MAGIC",
    "CaptureError",
    "CaptureRecord",
    "read_capture",
    "write_capture",
]

FORMAT_VERSION = 1
MAGIC = b"BMPCAP\x00" + bytes([FORMAT_VERSION])
_PREFIX = struct.Struct(">QI")
_MAX_TIME = (1 << 64) - 1


class CaptureError(BmpError):
    """A capture file that cannot be read, or a record that cannot be written to one."""


@dataclass(frozen=True, slots=True)
class CaptureRecord:
    """One stored message: ``time`` in microseconds since the epoch, ``message`` with its header."""

    time: int
    message: bytes


def _checked(record: CaptureRecord) -> None:
    if not 0 <= record.time <= _MAX_TIME:
        raise CaptureError(f"timestamp {record.time} does not fit an unsigned 64-bit field")
    header = decode_common(record.message, max_length=None)
    if header.length != len(record.message):
        raise CaptureError(
            f"message has {len(record.message)} octets but its length field says {header.length}"
        )


def write_capture(out: BinaryIO, records: Iterable[CaptureRecord]) -> None:
    """Write the magic and each record to ``out``. Raises :class:`CaptureError` for a record that
    is not exactly one message (a bad header raises :class:`~bgpspy.bmp.header.BmpError`)."""
    out.write(MAGIC)
    for record in records:
        _checked(record)
        out.write(_PREFIX.pack(record.time, len(record.message)))
        out.write(record.message)


_READ_SIZE = 1 << 16


def _take(source: BinaryIO, count: int, what: str) -> bytes:
    # in pieces: the count comes from the file, and one read() of it would allocate that much before finding it short
    pieces = []
    remaining = count
    while remaining:
        piece = source.read(min(remaining, _READ_SIZE))
        if not piece:
            break
        pieces.append(piece)
        remaining -= len(piece)
    data = b"".join(pieces)
    if len(data) != count:
        raise CaptureError(f"capture truncated in a {what}: wanted {count} octets, got {len(data)}")
    return data


def read_capture(source: BinaryIO, *, max_length: int | None = None) -> Iterator[CaptureRecord]:
    """Yield the records of a capture in file order, lazily.

    Raises :class:`CaptureError` for a missing or foreign magic, an unknown version, a truncated
    record, and a record whose length disagrees with its message's own length field. A file that
    ends exactly between records is complete. ``max_length``, when given, refuses a longer record before reading it.
    """
    head = source.read(len(MAGIC))
    if len(head) != len(MAGIC):
        raise CaptureError("capture header is shorter than the magic")
    if head[:-1] != MAGIC[:-1]:
        raise CaptureError("not a bgpspy.bmp capture: bad magic")
    if head[-1] != FORMAT_VERSION:
        raise CaptureError(f"unsupported capture version {head[-1]}")
    while True:
        first = source.read(1)
        if not first:
            return
        time, length = _PREFIX.unpack(first + _take(source, _PREFIX.size - 1, "record prefix"))
        if max_length is not None and length > max_length:
            raise CaptureError(f"record of {length} octets is over the {max_length} limit")
        message = _take(source, length, "message")
        try:
            header = decode_common(message, max_length=None)
        except BmpError as error:
            raise CaptureError(f"record holds no BMP message: {error}") from error
        if header.length != length:
            raise CaptureError(f"record length {length} but the message says {header.length}")
        yield CaptureRecord(time, message)
