"""Built UPDATE messages and vantages for the observation tests (documentation addresses and ASNs)."""

from __future__ import annotations

import datetime
import ipaddress

from bgpspy.validate.observe import Source, Vantage

T0 = datetime.datetime(2026, 1, 1, 12, 0, tzinfo=datetime.UTC)
PREFIX = "192.0.2.0/24"
NLRI = bytes([24, 192, 0, 2])


def at(minutes: float) -> datetime.datetime:
    return T0 + datetime.timedelta(minutes=minutes)


def vantage(number: int = 1, collector: str = "rrc00") -> Vantage:
    return Vantage(collector, ipaddress.ip_address(f"198.51.100.{number}"), 64496 + number)


def source(number: int = 1, collector: str = "rrc00") -> Source:
    return Source(vantage(number, collector))


def _attribute(flags: int, code: int, value: bytes) -> bytes:
    return bytes([flags, code, len(value)]) + value


def message(withdrawn: bytes = b"", attributes: bytes = b"", nlri: bytes = b"") -> bytes:
    """Frame an UPDATE (RFC 4271 sections 4.1 and 4.3)."""
    body = (
        len(withdrawn).to_bytes(2, "big")
        + withdrawn
        + len(attributes).to_bytes(2, "big")
        + attributes
        + nlri
    )
    return b"\xff" * 16 + (19 + len(body)).to_bytes(2, "big") + b"\x02" + body


def path_attributes(*asns: int, origin: int = 0) -> bytes:
    path = bytes([2, len(asns)]) + b"".join(a.to_bytes(4, "big") for a in asns)
    return (
        _attribute(0x40, 1, bytes([origin]))
        + _attribute(0x40, 2, path)
        + _attribute(0x40, 3, bytes([198, 51, 100, 1]))
    )


def announce(*asns: int, nlri: bytes = NLRI, origin: int = 0) -> bytes:
    return message(attributes=path_attributes(*asns, origin=origin), nlri=nlri)


def withdraw(nlri: bytes = NLRI) -> bytes:
    return message(withdrawn=nlri)
