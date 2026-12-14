"""Session outputs as bgpfeed events. Addresses and AS numbers are documentation values."""

from __future__ import annotations

import datetime
import ipaddress
import os
import subprocess
import sys
from collections.abc import Sequence

from bgpfeed.model import Event, EventKind, Peer, SessionState
from pathattr import message as wire
from pathattr.aspath import parse_as_path
from pathattr.attribute import Action, RawAttribute
from pathattr.nlri import MpReach, MpUnreach, Nlri, encode_mp_reach, encode_mp_unreach
from pathattr.roles import Role
from peer import (
    AS4_PATH,
    PEER_AS,
    PEER_ID,
    PREFIX,
    config,
    families_open,
    keepalive_octets,
    open_octets,
    two_octet_update,
    update_octets,
)
from test_session import BOTH, connected_from, established, multiprotocol, two_octet_peer

from bgpspy import Received, Session
from bgpspy.events import EventMapper
from bgpspy.session import Output

WHEN = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.UTC)
PEER = Peer(PEER_ID, PEER_AS)
PREFIX6 = ipaddress.IPv6Network("2001:db8:1::/48")
OTHER6 = ipaddress.IPv6Network("2001:db8:2::/48")
OTHER = ipaddress.IPv4Network("203.0.113.0/24")
AS_PATH = bytes([2, 1]) + PEER_AS.to_bytes(4, "big")


def mapped(outputs: Sequence[Output], mapper: EventMapper | None = None) -> list[Event]:
    mapper = mapper or EventMapper(PEER)
    return [event for output in outputs for event in mapper.events(output, WHEN)]


def received(update: wire.Update, session: Session | None = None) -> list[Output]:
    return (session or multiprotocol(*BOTH)).received(wire.encode(update), 0.0)


def routes(events: Sequence[Event]) -> list[tuple[str, object, str]]:
    return [(str(e.kind), e.prefix, e.reason) for e in events]


def common(origin: int = 0) -> tuple[RawAttribute, RawAttribute]:
    return RawAttribute(0x40, 1, bytes([origin])), RawAttribute(0x40, 2, AS_PATH)


def mp_reach(*prefixes: ipaddress.IPv6Network, safi: int = 1) -> RawAttribute:
    next_hop = ipaddress.IPv6Address("2001:db8::2").packed
    entries = tuple(Nlri(p) for p in prefixes)
    return RawAttribute(0x80, 14, encode_mp_reach(MpReach(2, safi, next_hop, entries, b"")))


def mp_unreach(*prefixes: ipaddress.IPv6Network, safi: int = 1) -> RawAttribute:
    entries = tuple(Nlri(p) for p in prefixes)
    return RawAttribute(0x80, 15, encode_mp_unreach(MpUnreach(2, safi, entries, b"")))


def test_bgpfeed_events() -> None:
    update = wire.Update(
        withdrawn=(OTHER,),
        attributes=(*common(), RawAttribute(0x40, 3, PEER_ID.packed)),
        nlri=(PREFIX,),
    )
    events = mapped(received(update), EventMapper(PEER, source="lab"))
    assert events == [
        Event(WHEN, "lab", PEER, EventKind.WITHDRAW, prefix=OTHER),
        Event(WHEN, "lab", PEER, EventKind.ANNOUNCE, prefix=PREFIX, as_path=AS_PATH),
    ]


def test_multiprotocol_routes_become_events() -> None:
    update = wire.Update(attributes=(*common(), mp_reach(PREFIX6), mp_unreach(OTHER6)))
    events = mapped(received(update))
    assert routes(events) == [("withdraw", OTHER6, ""), ("announce", PREFIX6, "")]
    assert events[1].as_path == AS_PATH


def test_a_family_not_in_use_is_counted() -> None:
    # AFI 1 SAFI 4 (labelled unicast) is never negotiated.
    attribute = RawAttribute(0x80, 15, bytes([0, 1, 4, 24, 198, 51, 100]))
    mapper = EventMapper(PEER)
    assert mapped(received(wire.Update(attributes=(attribute,))), mapper) == []
    reach = RawAttribute(0x80, 14, bytes([0, 1, 4, 4]) + PEER_ID.packed + bytes([0, 0]))
    assert mapped(received(wire.Update(attributes=(*common(), reach))), mapper) == []
    assert mapper.ignored == {(1, 4): 2}


def test_treat_as_withdraw_announces_nothing() -> None:
    update = wire.Update(
        attributes=(
            *common(origin=9),
            RawAttribute(0x40, 3, PEER_ID.packed),
            mp_reach(PREFIX6),
        ),
        nlri=(PREFIX,),
    )
    outputs = received(update)
    (delivered,) = [o for o in outputs if isinstance(o, Received)]
    assert delivered.update.action is Action.TREAT_AS_WITHDRAW
    events = mapped(outputs)
    assert routes(events) == [
        ("withdraw", PREFIX, "treat-as-withdraw"),
        ("withdraw", PREFIX6, "treat-as-withdraw"),
    ]
    assert [e.as_path for e in events] == [None, None]


def test_an_attribute_discard_leaves_the_announcement() -> None:
    bad_atomic = RawAttribute(0x40, 6, b"x")
    update = wire.Update(
        attributes=(*common(), RawAttribute(0x40, 3, PEER_ID.packed), bad_atomic),
        nlri=(PREFIX,),
    )
    assert routes(mapped(received(update))) == [("announce", PREFIX, "")]


def test_an_announced_prefix_is_not_also_withdrawn() -> None:
    update = wire.Update(
        withdrawn=(PREFIX,),
        attributes=(*common(), RawAttribute(0x40, 3, PEER_ID.packed), mp_reach(PREFIX6)),
        nlri=(PREFIX,),
    )
    assert routes(mapped(received(update))) == [
        ("announce", PREFIX, ""),
        ("announce", PREFIX6, ""),
    ]
    same = wire.Update(attributes=(*common(), mp_reach(PREFIX6), mp_unreach(PREFIX6)))
    assert routes(mapped(received(same))) == [("announce", PREFIX6, "")]


def test_a_two_octet_peer_gets_the_rebuilt_as_path() -> None:
    (event,) = mapped(received(two_octet_update(AS4_PATH), two_octet_peer()))
    assert event.four_octet_as
    assert event.as_path is not None
    assert [s.asns for s in parse_as_path(event.as_path, True)] == [(PEER_AS, 65536)]


def test_without_as4_path_the_two_octet_path_is_kept_as_received() -> None:
    update = two_octet_update()
    (event,) = mapped(received(update, two_octet_peer()))
    assert not event.four_octet_as
    assert event.as_path == update.attributes[1].value


def test_as4_path_is_ignored_when_an_old_speaker_aggregated() -> None:
    aggregator = RawAttribute(0xC0, 7, (64500).to_bytes(2, "big") + PEER_ID.packed)
    as4_aggregator = RawAttribute(0xC0, 18, (65537).to_bytes(4, "big") + PEER_ID.packed)
    update = two_octet_update(AS4_PATH, aggregator, as4_aggregator)
    (event,) = mapped(received(update, two_octet_peer()))
    assert not event.four_octet_as
    assert event.as_path == update.attributes[1].value


def test_a_route_ignored_for_its_next_hop_is_a_withdrawal() -> None:
    attributes = (*common(), RawAttribute(0x40, 3, ipaddress.IPv4Address("192.0.2.1").packed))
    update = wire.Update(withdrawn=(OTHER,), attributes=attributes, nlri=(PREFIX,))
    events = mapped(received(update, connected_from()))
    assert routes(events) == [
        ("withdraw", OTHER, ""),
        ("withdraw", PREFIX, "next-hop-ignored"),
    ]


def test_a_route_ignored_for_its_mp_next_hop_is_a_withdrawal() -> None:
    # The next hop of mp_reach() is this interface's address; the NLRI field is a route leak.
    ours = (ipaddress.IPv6Interface("2001:db8::2/64"),)
    session = Session(config(role=Role.PROVIDER, interfaces=ours))
    session.start()
    session.connected(0.0)
    session.received(families_open((1, 1), (2, 1)) + keepalive_octets(), 0.0)
    otc = RawAttribute(0xC0, 35, PEER_AS.to_bytes(4, "big"))
    next_hop = RawAttribute(0x40, 3, PEER_ID.packed)
    attributes = (mp_reach(PREFIX6), mp_unreach(OTHER6), *common(), next_hop, otc)
    events = mapped(received(wire.Update(attributes=attributes, nlri=(PREFIX,)), session))
    assert routes(events) == [
        ("withdraw", OTHER6, ""),
        ("withdraw", PREFIX6, "next-hop-ignored"),
        ("withdraw", PREFIX, "route-leak"),
    ]


def test_session_up_and_down() -> None:
    mapper = EventMapper(PEER)
    session = Session(established().config)
    outputs = session.start() + session.connected(0.0)
    outputs += session.received(open_octets() + keepalive_octets(), 0.0)
    up = mapped(outputs, mapper)
    assert [(e.old_state, e.new_state) for e in up] == [(1, 3), (3, 4), (4, 5), (5, 6)]
    assert [e.session for e in up] == [None, None, None, SessionState.UP]
    assert {e.kind for e in up} == {EventKind.PEER_STATE}

    (down,) = mapped(session.received(wire.encode(wire.Notification(6, 2)), 0.0), mapper)
    assert (down.old_state, down.new_state, down.session) == (6, 1, SessionState.DOWN)
    assert down.reason == "NOTIFICATION received (received code 6, subcode 2)"


def test_a_down_reason_is_used_once_and_names_who_sent_it() -> None:
    mapper = EventMapper(PEER)
    session = established()
    (stopped,) = mapped(session.stop(), mapper)
    assert stopped.reason == "stopped (sent code 6, subcode 2)"
    (restarted,) = mapped(session.start(), mapper)
    assert restarted.reason == ""
    (lost,) = mapped(established().connection_lost(), mapper)
    assert (lost.reason, lost.session) == ("connection closed", SessionState.DOWN)


def test_a_reset_during_an_update_reports_the_session_down_and_no_route() -> None:
    events = mapped(established().received(update_octets()[:-5] + b"\x21abcd", 0.0))
    assert [(e.kind, e.session) for e in events] == [(EventKind.PEER_STATE, SessionState.DOWN)]


def test_bgpspy_imports_without_bgpfeed() -> None:
    code = """
import sys
sys.modules["bgpfeed"] = None  # any import of it now raises ImportError
import bgpspy, bgpspy.cli
try:
    import bgpspy.events
except ImportError:
    sys.exit(0)
sys.exit("bgpspy.events imported without bgpfeed")
"""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))
    done = subprocess.run(  # noqa: S603 - this interpreter on a literal program
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr


def test_a_route_leak_is_a_withdrawal_and_never_an_announcement() -> None:
    update = wire.Update(
        withdrawn=(OTHER, PREFIX),
        attributes=(
            *common(),
            RawAttribute(0x40, 3, PEER_ID.packed),
            RawAttribute(0xC0, 35, PEER_AS.to_bytes(4, "big")),
        ),
        nlri=(PREFIX,),
    )
    events = mapped(received(update, established(role=Role.PROVIDER)))
    assert routes(events) == [("withdraw", OTHER, ""), ("withdraw", PREFIX, "route-leak")]


def test_the_count_of_unused_families_is_bounded() -> None:
    mapper = EventMapper(PEER)
    for afi in range(3, 200):
        value = afi.to_bytes(2, "big") + bytes([1])
        update = wire.Update(attributes=(RawAttribute(0x80, 15, value),))
        mapped(received(update), mapper)
    assert len(mapper.ignored) == 65
    assert mapper.ignored[0, 0] == 197 - 64
