"""``bgpspy bmp decode``: files built here from the RFC 7854 layouts, on documentation addresses."""

from __future__ import annotations

import io
import json
import pathlib
import struct
from typing import Any

import pytest

from bgpspy.bmp.store import MAGIC, CaptureRecord, write_capture
from bgpspy.cli import main

MARKER = b"\xff" * 16


def bgp(kind: int, body: bytes) -> bytes:
    return MARKER + struct.pack(">HB", 19 + len(body), kind) + body


def bgp_open(asn: int, *capabilities: tuple[int, bytes]) -> bytes:
    caps = b"".join(bytes([code, len(value)]) + value for code, value in capabilities)
    params = bytes([2, len(caps)]) + caps if caps else b""
    return bgp(1, struct.pack(">BHH4sB", 4, asn, 90, bytes([192, 0, 2, 9]), len(params)) + params)


def attr(flags: int, code: int, value: bytes) -> bytes:
    return bytes([flags, code, len(value)]) + value


ATTRIBUTES = (
    attr(0x40, 1, b"\x00")
    + attr(0x40, 2, bytes([2, 1]) + struct.pack(">I", 64497))
    + attr(0x40, 3, bytes([192, 0, 2, 1]))
)


def update(nlri: bytes, attributes: bytes = ATTRIBUTES, withdrawn: bytes = b"") -> bytes:
    body = struct.pack(">H", len(withdrawn)) + withdrawn + struct.pack(">H", len(attributes))
    return bgp(2, body + attributes + nlri)


def tlv(kind: int, value: bytes) -> bytes:
    return struct.pack(">HH", kind, len(value)) + value


def message(kind: int, body: bytes) -> bytes:
    return struct.pack(">BIB", 3, 6 + len(body), kind) + body


def per_peer() -> bytes:
    address = bytes(12) + bytes([192, 0, 2, 2])
    return struct.pack(
        ">BB8s16sI4sII", 0, 0, bytes(8), address, 64497, bytes([192, 0, 2, 9]), 1_700_000_000, 0
    )


INITIATION = message(4, tlv(1, b"Example OS") + tlv(2, b"router1"))


def peer_up(sent: bytes, received: bytes) -> bytes:
    local = bytes(12) + bytes([192, 0, 2, 1])
    return message(3, per_peer() + local + struct.pack(">HH", 179, 40000) + sent + received)


def monitoring(pdu: bytes) -> bytes:
    return message(0, per_peer() + pdu)


def run(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], data: bytes
) -> tuple[int, list[dict[str, Any]], str]:
    path = tmp_path / "session.bmp"
    path.write_bytes(data)
    status = main(["bmp", "decode", str(path)])
    out, err = capsys.readouterr()
    return status, [json.loads(line) for line in out.splitlines()], err


def test_decode_prints_one_line_for_each_message(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = b"".join(
        (
            INITIATION,
            peer_up(bgp_open(64496), bgp_open(64497)),
            monitoring(update(bytes([24, 198, 51, 100]))),
            message(1, per_peer() + struct.pack(">IHHI", 1, 0, 4, 7)),
            message(200, b"new"),
            message(2, per_peer() + bytes([4])),
            message(5, tlv(1, bytes(2))),
        )
    )
    status, lines, err = run(tmp_path, capsys, data)
    assert (status, err) == (0, "")
    assert [line["type"] for line in lines] == [
        "INITIATION",
        "PEER_UP",
        "ROUTE_MONITORING",
        "STATISTICS_REPORT",
        200,
        "PEER_DOWN",
        "TERMINATION",
    ]
    assert lines[0]["sys_name"] == ["router1"]
    assert lines[1]["peer"]["address"] == "192.0.2.2"
    assert lines[1]["local_port"] == 179
    (event,) = lines[2]["events"]
    assert (event["kind"], event["prefix"]) == ("announce", "198.51.100.0/24")
    assert event["view"] == "adj-rib-in-pre"
    assert lines[3]["statistics"][0]["value"] == 7
    assert lines[4]["ignored"] is True
    assert lines[5]["reason_name"] == "REMOTE_NO_DATA"
    assert lines[6]["reason"] == 0


def test_decode_reads_path_identifiers_the_peer_up_announced(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    receive = (69, struct.pack(">HBB", 1, 1, 1))
    send = (69, struct.pack(">HBB", 1, 1, 2))
    nlri = struct.pack(">I", 5) + bytes([24, 198, 51, 100])
    data = INITIATION + peer_up(bgp_open(64496, receive), bgp_open(64497, send))
    status, lines, _ = run(tmp_path, capsys, data + monitoring(update(nlri)))
    assert status == 0
    (event,) = lines[2]["events"]
    assert (event["prefix"], event["path_id"]) == ("198.51.100.0/24", 5)


def test_decode_reads_a_capture_file(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = io.BytesIO()
    write_capture(out, [CaptureRecord(12, INITIATION)])
    status, lines, _ = run(tmp_path, capsys, out.getvalue())
    assert status == 0
    assert lines[0]["collector_time_us"] == 12
    assert lines[0]["type"] == "INITIATION"


@pytest.mark.parametrize(
    ("tail", "reason"),
    [
        (b"\x03\x00", "common header"),
        (message(1, per_peer())[:-1], "ends inside a message"),
        (b"\x02" + bytes(5), "version"),
        (monitoring(b"\x00" * 19), "does not decode"),
        (message(3, b"short"), "per-peer header"),
        (message(5, tlv(1, bytes(2))) + INITIATION, "closed"),
    ],
)
def test_decode_stops_at_a_bad_message_with_an_error_and_no_traceback(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], tail: bytes, reason: str
) -> None:
    status, lines, err = run(tmp_path, capsys, INITIATION + tail)
    assert status == 1
    assert lines[0]["type"] == "INITIATION"
    assert err.startswith("bgpspy bmp: message ")
    assert reason in err
    assert "Traceback" not in err


def test_decode_refuses_a_session_that_does_not_begin_with_initiation(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    status, lines, err = run(tmp_path, capsys, message(5, tlv(1, bytes(2))))
    assert (status, lines) == (1, [])
    assert "Initiation" in err


def test_decode_refuses_a_capture_record_over_the_message_limit(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    status, lines, err = run(tmp_path, capsys, MAGIC + struct.pack(">QI", 0, 0xFFFFFFFF))
    assert (status, lines) == (1, [])
    assert "over the" in err


def test_decode_reports_a_file_it_cannot_open(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["bmp", "decode", str(tmp_path / "absent")]) == 1
    assert capsys.readouterr().err.startswith("bgpspy bmp: ")
