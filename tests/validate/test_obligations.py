"""Acceptance of the observe.record and visibility.announcers rows."""

from __future__ import annotations

import datetime
import ipaddress
import json

import pytest

from bgpspy.validate.observe import Observation, Source, Vantage, record
from bgpspy.validate.visibility import Consultation, CoverageState, announcers

from .observed import NLRI, PREFIX, announce, at, message, source, vantage, withdraw

WINDOW = datetime.timedelta(minutes=10)


def test_record():
    # An unknown optional non-transitive attribute and a bad ORIGIN value: neither would survive a
    # decode and re-encode unchanged, and both must come back as received.
    wire = announce(64497, 64500, origin=9)
    src = Source(
        Vantage("route-views2", ipaddress.ip_address("2001:db8::1"), 4200000000),
        four_octet_as=False,
        add_path=frozenset({(2, 1), (1, 1)}),
    )
    seen = record(bytearray(wire), src, at(0.5))
    stored = seen.to_bytes()
    loaded = Observation.from_bytes(stored)
    assert loaded == seen
    assert loaded.update == wire
    assert loaded.source == src
    assert loaded.at == at(0.5)
    assert loaded.to_bytes() == stored
    assert stored.endswith(b"\n")
    assert stored.count(b"\n") == 1


def test_record_refuses_what_is_not_one_update():
    wire = announce(64500)
    keepalive = b"\xff" * 16 + b"\x00\x13\x04"
    for bad in (b"", wire[:-1], wire + b"\x00", keepalive, b"\x00" + wire[1:]):
        with pytest.raises(ValueError, match=r"BGP message|UPDATE"):
            record(bad, source(), at(0))
    with pytest.raises(ValueError, match="UTC"):
        record(wire, source(), datetime.datetime(2026, 1, 1))
    with pytest.raises(TypeError):
        record("ff", source(), at(0))


def test_stored_form_is_accepted_only_as_written():
    stored = record(announce(64500), source(), at(0)).to_bytes()
    document = json.loads(stored)
    variants = [
        stored[:-1],
        stored + b"\n",
        stored.replace(b'"peer_asn":', b'"peer_asn": '),
        json.dumps(dict(document, extra=1), sort_keys=True, separators=(",", ":")).encode() + b"\n",
        stored.replace(b"observation/1", b"observation/2"),
        stored.replace(b"ffff", b"FFFF", 1),
        stored.replace(b"+00:00", b"Z"),
        b"[" * 100000,
        b"not json\n",
        b"\xff\n",
    ]
    for variant in variants:
        with pytest.raises(ValueError, match="stored observation"):
            Observation.from_bytes(variant)


def test_announcers():
    one, two, three = vantage(1), vantage(2), vantage(3, "route-views2")
    complete = [Consultation(v, at(-60), at(10)) for v in (one, two)]
    observations = [
        record(announce(64497, 64500), source(1), at(1)),
        record(announce(64498, 64511, nlri=bytes([24, 203, 0, 113])), source(2), at(2)),
        record(announce(64499, 64501), source(3, "route-views2"), at(3)),
    ]

    answer = announcers(PREFIX, WINDOW, observations=observations, consulted=complete, until=at(10))
    # who was asked travels with the answer
    assert answer.consulted == {one, two}
    assert answer.collectors == {"rrc00"}
    assert answer.peers == {(one.peer_address, one.peer_asn), (two.peer_address, two.peer_asn)}
    # "not seen" (asked) differs from "not asked", even though the latter did announce it
    assert answer.asked(two)
    assert answer.state_of(two) is CoverageState.NOT_SEEN
    assert not answer.asked(three)
    assert answer.state_of(three) is CoverageState.UNKNOWN
    assert answer.state_of(one) is CoverageState.SEEN
    assert answer.origins == {64500}

    everyone = [*complete, Consultation(three, at(-60), at(10))]
    answer = announcers(PREFIX, WINDOW, observations=observations, consulted=everyone, until=at(10))
    assert answer.collectors == {"rrc00", "route-views2"}
    assert answer.origins == {64500, 64501}


def test_a_route_announced_before_the_window_is_still_there():
    observations = [record(announce(64500), source(), at(-30))]

    def ask(consultation, extra=()):
        return announcers(
            PREFIX,
            WINDOW,
            observations=[*observations, *extra],
            consulted=[consultation],
            until=at(10),
        ).coverage_state

    assert ask(Consultation(vantage(), at(-60), at(10))) is CoverageState.SEEN
    # withdrawn before the window
    gone = [record(withdraw(), source(), at(-20))]
    assert ask(Consultation(vantage(), at(-60), at(10)), gone) is CoverageState.NOT_SEEN
    # withdrawn inside the window: it was there when the window opened
    late = [record(withdraw(), source(), at(5))]
    assert ask(Consultation(vantage(), at(-60), at(10)), late) is CoverageState.SEEN
    # a gap between the announcement and the window: it cannot be carried over
    assert ask(Consultation(vantage(), at(-60), at(-10))) is CoverageState.UNKNOWN
    assert ask(Consultation(vantage(), at(5), at(10))) is CoverageState.UNKNOWN
    assert ask(Consultation(vantage())) is CoverageState.UNKNOWN


def test_what_counts_as_an_announcement():
    consulted = [Consultation(vantage(), at(-60), at(10))]

    def ask(prefix, *updates, src=None):
        return announcers(
            prefix,
            WINDOW,
            observations=[record(u, src or source(), at(i)) for i, u in enumerate(updates, 1)],
            consulted=consulted,
            until=at(10),
        )

    # the exact prefix only
    assert ask("192.0.2.0/25", announce(64500)).coverage_state is CoverageState.NOT_SEEN
    # an ORIGIN value outside 0..2 is treat-as-withdraw (RFC 7606 section 7.1)
    assert ask(PREFIX, announce(64500, origin=9)).coverage_state is CoverageState.NOT_SEEN
    # an UPDATE that cannot be read at all rules out "not seen"
    broken = message(nlri=bytes([33, 0, 0, 0, 0, 0]))
    answer = ask(PREFIX, broken)
    assert answer.coverage_state is CoverageState.UNKNOWN
    assert answer.vantages[0].unreadable == 1
    # IPv6 in MP_REACH_NLRI (RFC 4760 section 3)
    value = (
        b"\x00\x02\x01\x10"
        + ipaddress.ip_address("2001:db8::1").packed
        + b"\x00\x20\x20\x01\x0d\xb8"
    )
    path = b"\x40\x01\x01\x00\x40\x02\x06\x02\x01\x00\x00\xfb\xf4"
    reach = message(attributes=bytes([0x80, 14, len(value)]) + value + path)
    answer = ask("2001:db8::/32", reach)
    assert (answer.coverage_state, answer.origins) == (CoverageState.SEEN, {64500})
    # ADD-PATH: withdrawing one path leaves the other (RFC 7911 section 3)
    add_path = Source(vantage(), add_path=frozenset({(1, 1)}))
    first, second = b"\x00\x00\x00\x01" + NLRI, b"\x00\x00\x00\x02" + NLRI
    answer = announcers(
        PREFIX,
        WINDOW,
        observations=[
            record(announce(64500, nlri=first), add_path, at(-30)),
            record(announce(64501, nlri=second), add_path, at(-29)),
            record(withdraw(first), add_path, at(-28)),
        ],
        consulted=consulted,
        until=at(10),
    )
    assert answer.origins == {64501}


def test_announcers_refuses_an_ambiguous_question():
    consulted = [Consultation(vantage()), Consultation(vantage())]
    with pytest.raises(ValueError, match="twice"):
        announcers(PREFIX, WINDOW, observations=[], consulted=consulted, until=at(0))
    with pytest.raises(ValueError, match="host bits"):
        announcers("192.0.2.1/24", WINDOW, observations=[], consulted=[], until=at(0))
    with pytest.raises(ValueError, match="negative"):
        announcers(PREFIX, -WINDOW, observations=[], consulted=[], until=at(0))
    with pytest.raises(ValueError, match="together"):
        Consultation(vantage(), at(0))
