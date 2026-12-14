"""deterministic re-reading of a capture for tests and analysts.

A capture is the file format of :mod:`bgpspy.bmp.store`, a design of this library. Replay feeds its
messages through the same :class:`bgpspy.bmp.server.Connection` a live session uses, so the session
lifecycle of RFC 7854 section 3.3 (Initiation first, nothing after Termination) holds for a
replay exactly as it does on the wire.
"""

from __future__ import annotations

import pathlib
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .server import Connection, Limits
from .store import CaptureError, read_capture

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .header import CommonHeader

__all__ = [
    "Replayed",
    "from_capture",
]


@dataclass(frozen=True, slots=True)
class Replayed:
    """One replayed message: the collector's ``time`` (microseconds since the epoch), the common
    header and the body after it. An unrecognised message type is returned, not raised
    (RFC 7854 section 4.1)."""

    time: int
    header: CommonHeader
    body: bytes


def from_capture(path: pathlib.Path, *, limits: Limits | None = None) -> Iterator[Replayed]:
    """Yield the messages of the capture at ``path`` in file order, lazily (design; the format
    is in :mod:`bgpspy.bmp.store`).

    The same input yields the same output: nothing here reads a clock or a socket. Raises
    :class:`bgpspy.bmp.store.CaptureError` for a damaged file and :class:`bgpspy.bmp.server.LimitError`
    for a session that breaks the lifecycle of RFC 7854 section 3.3 or a limit in ``limits``.
    """
    connection = Connection(limits if limits is not None else Limits())
    with pathlib.Path(path).open("rb") as source:
        for record in read_capture(source):
            messages = connection.feed(record.message)
            if len(messages) != 1:  # read_capture guarantees one whole message per record
                raise CaptureError("a record did not hold exactly one message")
            header, body = messages[0]
            yield Replayed(record.time, header, body)
