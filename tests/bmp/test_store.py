"""The capture file format (ROADMAP row ``store.capture-format``).

The format is this library's own design and no RFC defines it, so the expected bytes below are
written out by hand from the layout in ``bmpkit/store.py``: they are a specification of the file,
not a recording of anything a router sent. The messages inside are the six octet common header of
RFC 7854 section 4.1 (version 3, a length that counts the header, a type) with the body kept
verbatim.
"""

from __future__ import annotations

import io
import struct

import pytest

from bgpspy.bmp.header import BmpError
from bgpspy.bmp.store import CaptureError, CaptureRecord, read_capture, write_capture

INITIATION = struct.pack(">BIB", 3, 6, 4)  # type 4, no TLVs
TERMINATION = struct.pack(">BIB", 3, 6, 5)
UNKNOWN = struct.pack(">BIB", 3, 9, 99) + b"abc"  # RFC 7854 section 4.1: unknown types are kept


def capture(*records: CaptureRecord) -> bytes:
    sink = io.BytesIO()
    write_capture(sink, records)
    return sink.getvalue()


def test_capture_format():
    first = CaptureRecord(1_700_000_000_000_001, INITIATION)
    second = CaptureRecord(1_700_000_000_000_002, UNKNOWN)
    expected = (
        b"BMPCAP\x00\x01"  # magic and format version 1
        + struct.pack(">QI", 1_700_000_000_000_001, 6)
        + INITIATION
        + struct.pack(">QI", 1_700_000_000_000_002, 9)
        + UNKNOWN
    )
    assert capture(first, second) == expected
    assert list(read_capture(io.BytesIO(expected))) == [first, second]
    assert capture() == b"BMPCAP\x00\x01"  # an empty capture is a header and nothing else
    assert list(read_capture(io.BytesIO(b"BMPCAP\x00\x01"))) == []


def test_capture_refuses_what_it_cannot_read_back():
    good = capture(CaptureRecord(5, INITIATION), CaptureRecord(6, TERMINATION))
    bad_magic = b"NOTACAP\x01" + good[8:]
    bad_version = good[:7] + b"\x02" + good[8:]
    for blob, why in (
        (b"", "header"),
        (good[:5], "header"),
        (bad_magic, "magic"),
        (bad_version, "version"),
    ):
        with pytest.raises(CaptureError, match=why):
            list(read_capture(io.BytesIO(blob)))
    # a record cut short, in its prefix or in its message, is an error and never a shorter capture
    for cut in (len(good) - 1, 8 + 12 + 6 + 4):
        with pytest.raises(CaptureError, match="truncated"):
            list(read_capture(io.BytesIO(good[:cut])))
    # a length the file does not hold is never asked for in one read
    sizes: list[int] = []

    class Counting(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            sizes.append(-1 if size is None else size)
            return super().read(size)

    with pytest.raises(CaptureError, match="truncated"):
        list(read_capture(Counting(good[:8] + struct.pack(">QI", 5, 0xFFFFFFFF) + INITIATION)))
    assert max(sizes) <= 1 << 16
    # the record length must agree with the message's own length field (RFC 7854 section 4.1)
    skew = good[:8] + struct.pack(">QI", 5, 7) + INITIATION + b"x"
    with pytest.raises(CaptureError, match="length"):
        list(read_capture(io.BytesIO(skew)))
    # a message that is not BMP version 3 is refused on the way in and on the way out
    with pytest.raises(BmpError):
        capture(CaptureRecord(1, struct.pack(">BIB", 2, 6, 4)))
    with pytest.raises(CaptureError, match="timestamp"):
        capture(CaptureRecord(-1, INITIATION))
    # one message per record: trailing octets after the message are not a second message
    with pytest.raises(CaptureError, match="length"):
        capture(CaptureRecord(1, INITIATION + INITIATION))
