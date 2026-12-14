"""The state machine, without a socket or a clock."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Network

import pytest
from bgpspy.codec import message as wire
from bgpspy.codec.attribute import Action, RawAttribute
from bgpspy.codec.nlri import encode_prefix_list
from bgpspy.codec.roles import Role
from peer import (
    AS4_PATH,
    LOCAL_AS,
    LOCAL_ID,
    PEER_AS,
    PEER_ID,
    PREFIX,
    announce,
    capability,
    config,
    downs,
    families_open,
    keepalive_octets,
    mp_reach,
    mp_unreach,
    mp_update,
    mp_v6,
    open_octets,
    sent,
    states,
    two_octet_as_path,
    two_octet_update,
    update_octets,
)

from bgpspy.speaker import IPV4_UNICAST, IPV6_UNICAST, Close, Received, Send, Session, State
from bgpspy.speaker.session import prefix_key


def open_sent(**overrides: object) -> Session:
    session = Session(config(**overrides), jitter=lambda: 1.0)
    session.start()
    session.connected(0.0)
    return session


def open_confirm(**overrides: object) -> Session:
    session = open_sent(**overrides)
    session.received(open_octets(), 0.0)
    return session


def established(**overrides: object) -> Session:
    session = open_confirm(**overrides)
    session.received(keepalive_octets(), 0.0)
    return session


def only_notification(outputs: Sequence[object]) -> tuple[int, int]:
    (down,) = downs(outputs)
    assert down.sent
    assert down.notification is not None
    assert sent(outputs)[-1] == down.notification
    assert any(isinstance(o, Close) for o in outputs)
    return down.notification.code, down.notification.subcode


def test_passive_start_then_open_is_sent_with_the_four_octet_as_capability() -> None:
    session = Session(config())
    assert states(session.start()) == ["active"]
    outputs = session.connected(0.0)
    (opened,) = sent(outputs)
    assert isinstance(opened, wire.Open)
    assert opened.my_as == LOCAL_AS
    assert wire.four_octet_as_capability(opened) == LOCAL_AS
    assert states(outputs) == ["open-sent"]
    assert session.next_deadline() == 240.0


def test_a_four_octet_local_as_is_sent_as_as_trans() -> None:
    session = Session(config(local_as=4_200_000_000))
    session.start()
    (opened,) = sent(session.connected(0.0))
    assert isinstance(opened, wire.Open)
    assert opened.my_as == 23456
    assert wire.four_octet_as_capability(opened) == 4_200_000_000


def test_open_then_keepalive_establishes() -> None:
    session = open_sent()
    outputs = session.received(open_octets(hold_time=30), 1.0)
    assert sent(outputs) == [wire.Keepalive()]
    assert states(outputs) == ["open-confirm"]
    assert session.hold_time == 30
    assert session.peer_as == PEER_AS
    assert states(session.received(keepalive_octets(), 2.0)) == ["established"]
    assert session.next_deadline() == 11.0  # keepalive every 30 / 3 from t=1


def test_octets_may_arrive_one_at_a_time() -> None:
    session = open_sent()
    found: list[object] = []
    for octet in open_octets() + keepalive_octets():
        found += session.received(bytes([octet]), 0.0)
    assert states(found) == ["open-confirm", "established"]


def test_an_update_is_delivered_and_restarts_the_hold_timer() -> None:
    session = established(hold_time=9)
    outputs = session.received(update_octets(), 5.0)
    (received,) = [o for o in outputs if isinstance(o, Received)]
    assert received.update.nlri == (PREFIX,)
    assert received.update.action is Action.NONE
    assert sent(session.tick(13.9)) == [wire.Keepalive()]
    assert session.state is State.ESTABLISHED
    assert only_notification(session.tick(14.0)) == (4, 0)


def test_a_treat_as_withdraw_update_is_delivered_with_its_verdict() -> None:
    session = established()
    (received,) = session.received(update_octets(origin=9), 0.0)
    assert isinstance(received, Received)
    assert received.update.action is Action.TREAT_AS_WITHDRAW
    assert session.state is State.ESTABLISHED


def test_an_unframeable_update_resets_the_session() -> None:
    session = established()
    bad = wire.MARKER + (23).to_bytes(2, "big") + bytes([2]) + bytes([0, 9, 0, 0])
    assert only_notification(session.received(bad, 0.0)) == (3, 1)
    assert session.state is State.IDLE


def test_keepalives_are_sent_on_the_timer() -> None:
    session = established(hold_time=9)
    assert session.tick(2.9) == []
    assert sent(session.tick(3.0)) == [wire.Keepalive()]
    assert session.next_deadline() == 6.0


def test_a_hold_time_of_zero_runs_no_timers() -> None:
    session = open_sent()
    session.received(open_octets(hold_time=0), 0.0)
    session.received(keepalive_octets(), 0.0)
    assert session.state is State.ESTABLISHED
    assert session.next_deadline() is None


def test_no_open_in_time_expires_the_large_hold_timer() -> None:
    assert only_notification(open_sent().tick(240.0)) == (4, 0)


@pytest.mark.parametrize(
    ("octets", "expected"),
    [
        (open_octets(my_as=64511), (2, 2)),
        (open_octets(hold_time=2), (2, 6)),
        (open_octets(version=5), (2, 1)),
        (b"\x00" * 19, (1, 1)),
        (keepalive_octets(), (5, 1)),
        (update_octets(), (5, 1)),
    ],
)
def test_faults_while_waiting_for_open(octets: bytes, expected: tuple[int, int]) -> None:
    session = open_sent()
    assert only_notification(session.received(octets, 0.0)) == expected
    assert session.state is State.IDLE


@pytest.mark.parametrize(("octets", "subcode"), [(open_octets(), 2), (update_octets(), 2)])
def test_unexpected_messages_in_open_confirm(octets: bytes, subcode: int) -> None:
    assert only_notification(open_confirm().received(octets, 0.0)) == (5, subcode)


def test_a_second_open_when_established_is_an_fsm_error() -> None:
    assert only_notification(established().received(open_octets(), 0.0)) == (5, 3)


def test_route_refresh_is_ignored_when_established_only() -> None:
    refresh = wire.encode(wire.RouteRefresh(1, 1))
    session = established()
    assert session.received(refresh, 0.0) == []
    assert session.state is State.ESTABLISHED
    assert only_notification(open_confirm().received(refresh, 0.0)) == (5, 2)


def test_a_notification_from_the_peer_is_not_answered() -> None:
    session = established()
    outputs = session.received(wire.encode(wire.Notification(6, 2)), 0.0)
    (down,) = downs(outputs)
    assert not down.sent
    assert sent(outputs) == []
    assert session.state is State.IDLE


def test_a_notification_in_open_sent_is_an_fsm_error_unless_it_names_the_version() -> None:
    cease = wire.encode(wire.Notification(6, 2))
    assert only_notification(open_sent().received(cease, 0.0)) == (5, 1)
    outputs = open_sent().received(wire.encode(wire.Notification(2, 1)), 0.0)
    assert sent(outputs) == []


def test_octets_after_the_session_ended_are_not_processed() -> None:
    session = established()
    outputs = session.received(wire.encode(wire.Notification(6, 2)) + update_octets(), 0.0)
    assert not any(isinstance(o, Received) for o in outputs)
    assert session.received(keepalive_octets(), 0.0) == []


def test_a_lost_connection_returns_to_listening_only_from_open_sent() -> None:
    session = open_sent()
    assert states(session.connection_lost()) == ["active"]
    assert session.next_deadline() is None
    session = established()
    assert states(session.connection_lost()) == ["idle"]
    assert session.connection_lost() == []


def test_stop_sends_cease_administrative_shutdown() -> None:
    assert only_notification(established().stop()) == (6, 2)
    session = Session(config())
    session.start()
    assert states(session.stop()) == ["idle"]
    assert session.stop() == []


def test_without_the_capability_the_as_path_is_read_as_two_octet() -> None:
    session = open_sent()
    session.received(open_octets(four_octet=False), 0.0)
    session.received(keepalive_octets(), 0.0)
    (received,) = session.received(update_octets(), 0.0)
    assert isinstance(received, Received)
    assert received.update.action is not Action.NONE


@pytest.mark.parametrize("overrides", [{"local_as": 0}, {"peer_as": 2**32}, {"hold_time": 2}])
def test_config_refuses_values_the_protocol_forbids(overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="must be"):
        config(**overrides)


V6 = ipaddress.IPv6Network("2001:db8:1::/48")
V6_GONE = ipaddress.IPv6Network("2001:db8:2::/48")
BOTH = (IPV4_UNICAST, IPV6_UNICAST)


def multiprotocol(*families: tuple[int, int], **overrides: object) -> Session:
    session = open_sent(**overrides)
    session.received(families_open(*families) + keepalive_octets(), 0.0)
    assert session.state is State.ESTABLISHED
    return session


def one_update(session: Session, octets: bytes) -> Received:
    (received,) = session.received(octets, 0.0)
    assert isinstance(received, Received)
    return received


def test_the_open_advertises_both_unicast_families() -> None:
    session = Session(config())
    session.start()
    (opened,) = sent(session.connected(0.0))
    assert isinstance(opened, wire.Open)
    found = [(c.code, c.value) for c in opened.capabilities if c.code == 1]
    assert found == [(1, bytes([0, 1, 0, 1])), (1, bytes([0, 2, 0, 1]))]


def test_multiprotocol_ipv6() -> None:
    session = multiprotocol(*BOTH)
    assert session.families == frozenset(BOTH)
    received = one_update(session, mp_update(mp_reach()))
    assert received.announced == (V6,)
    assert received.withdrawn == ()
    assert received.mp_reach is not None
    assert [str(a) for a in received.mp_reach.next_hops] == ["2001:db8::2"]
    received = one_update(session, mp_update(mp_unreach()))
    assert received.withdrawn == (V6_GONE,)
    assert received.announced == ()


def test_treat_as_withdraw_covers_the_mp_routes() -> None:
    received = one_update(multiprotocol(*BOTH), mp_update(mp_reach(), nlri=(PREFIX,), origin=9))
    assert received.announced == ()
    assert received.withdrawn == (PREFIX, V6)


def test_a_family_the_peer_did_not_advertise_is_not_reported() -> None:
    session = multiprotocol(IPV4_UNICAST, (2, 2))
    assert session.families == {IPV4_UNICAST}
    received = one_update(session, mp_update(mp_reach(), nlri=(PREFIX,)))
    assert received.announced == (PREFIX,)
    assert received.ignored == (IPV6_UNICAST,)
    assert received.mp_reach is None


def test_the_ipv4_fields_need_no_multiprotocol_capability() -> None:
    session = multiprotocol()
    assert session.families == frozenset()
    assert one_update(session, update_octets()).announced == (PREFIX,)


def test_the_reserved_octet_of_the_capability_is_ignored() -> None:
    session = open_sent()
    session.received(families_open(extra=capability(1, bytes([0, 2, 7, 1]))), 0.0)
    assert session.families == {IPV6_UNICAST}


def test_a_malformed_multiprotocol_capability_is_refused() -> None:
    octets = families_open(extra=capability(1, b"\x00\x02\x01"))
    assert only_notification(open_sent().received(octets, 0.0)) == (2, 0)


@pytest.mark.parametrize(
    "bad",
    [
        # An IPv6 prefix length over 128 (RFC 7606 section 5.3).
        mp_reach(nlri=bytes([129])),
        # A next hop that is not 16 or 32 octets (RFC 7606 section 7.11).
        mp_reach(next_hop="192.0.2.2"),
        # Flags that conflict with the type: transitive (RFC 7606 section 5.3).
        RawAttribute(0xC0, 14, mp_reach().value),
        # Shorter than 5 octets (RFC 7606 section 5.3), here ending before the next hop length.
        RawAttribute(0x80, 14, b"\x00\x02\x01"),
    ],
)
def test_a_bad_mp_attribute_disables_its_family_and_keeps_the_session(bad: RawAttribute) -> None:
    session = multiprotocol(*BOTH)
    received = one_update(session, mp_update(bad, nlri=(PREFIX,)))
    assert received.disabled == (IPV6_UNICAST,)
    assert received.announced == (PREFIX,)
    assert received.action is Action.NONE
    later = one_update(session, mp_update(mp_reach(), nlri=(PREFIX,)))
    assert later.announced == (PREFIX,)
    assert later.ignored == (IPV6_UNICAST,)
    assert later.disabled == ()
    assert session.state is State.ESTABLISHED


def test_a_truncated_ipv4_mp_reach_disables_ipv4() -> None:
    bad = RawAttribute(0x80, 14, b"\x00\x01\x01")
    received = one_update(multiprotocol(*BOTH), mp_update(bad))
    assert received.disabled == (IPV4_UNICAST,)


def test_an_ipv6_next_hop_for_ipv4_disables_ipv4_without_rfc_8950() -> None:
    session = multiprotocol(*BOTH)
    bad = mp_reach(prefix="203.0.113.0/24", afi=1)
    received = one_update(session, mp_update(bad, nlri=(PREFIX,)))
    assert received.disabled == (IPV4_UNICAST,)
    assert received.announced == ()
    assert one_update(session, update_octets()).announced == ()
    assert one_update(session, mp_update(mp_reach())).announced == (V6,)


def test_a_disabled_family_is_forgotten_with_the_session() -> None:
    session = multiprotocol(*BOTH)
    session.received(mp_update(mp_reach(nlri=bytes([129]))), 0.0)
    session.connection_lost()
    session.start()
    session.connected(0.0)
    session.received(families_open(*BOTH) + keepalive_octets(), 0.0)
    assert one_update(session, mp_update(mp_reach())).announced == (V6,)


@pytest.mark.parametrize(
    ("attributes", "subcode"),
    [
        # Twice the same MP attribute: Malformed Attribute List (RFC 7606 section 3 (g)).
        ((mp_reach(), mp_reach()), 1),
        # Too short to say which family: Optional Attribute Error (RFC 4760 section 7).
        ((RawAttribute(0x80, 15, b"\x00\x02"),), 9),
    ],
)
def test_mp_faults_that_reset_the_session(
    attributes: tuple[RawAttribute, ...], subcode: int
) -> None:
    session = multiprotocol(*BOTH)
    octets = mp_update(*attributes, nlri=(PREFIX,))
    assert only_notification(session.received(octets, 0.0)) == (3, subcode)


def test_an_overrunning_mp_attribute_resets_the_session_even_beside_ipv4_nlri() -> None:
    # ORIGIN, AS_PATH and NEXT_HOP, then an MP_REACH_NLRI that claims 200 octets and has 3.
    attributes = bytes.fromhex("40010100 4002060201 0000fbf1 400304c0000202")
    attributes += bytes([0x80, 14, 200, 0, 2, 1])
    body = bytes(2) + len(attributes).to_bytes(2, "big") + attributes + bytes([24, 198, 51, 100])
    octets = wire.MARKER + (19 + len(body)).to_bytes(2, "big") + bytes([2]) + body
    assert only_notification(multiprotocol(*BOTH).received(octets, 0.0)) == (3, 9)


def big_update(count: int = 800) -> bytes:
    """An UPDATE over 4096 octets: ``count`` /48 prefixes of seven octets each."""
    nlri = b"".join(
        bytes([48, 0x20, 0x01, 0x0D, 0xB8]) + n.to_bytes(2, "big") for n in range(count)
    )
    return mp_update(mp_reach(nlri=nlri))


def test_extended_message() -> None:
    session = Session(config())
    session.start()
    (opened,) = sent(session.connected(0.0))
    assert isinstance(opened, wire.Open)
    assert (6, b"") in [(c.code, c.value) for c in opened.capabilities]
    # The peer need not advertise it to be accepted (RFC 8654 sections 4 and 6).
    session.received(families_open(*BOTH) + keepalive_octets(), 0.0)
    octets = big_update()
    assert len(octets) > 4096
    assert len(one_update(session, octets).announced) == 800


def test_extended_message_not_advertised_is_refused() -> None:
    session = open_sent(extended_message=False)
    session.received(families_open(*BOTH) + keepalive_octets(), 0.0)
    octets = big_update()
    outputs = session.received(octets, 0.0)
    assert only_notification(outputs) == (1, 2)
    assert downs(outputs)[0].notification == wire.Notification(1, 2, octets[16:18])


def test_extended_message_is_not_advertised_when_configured_off() -> None:
    session = Session(config(extended_message=False))
    session.start()
    (opened,) = sent(session.connected(0.0))
    assert isinstance(opened, wire.Open)
    assert 6 not in [c.code for c in opened.capabilities]


@pytest.mark.parametrize("kind", [1, 4])
def test_extended_message_never_covers_open_or_keepalive(kind: int) -> None:
    session = open_sent()
    header = wire.MARKER + (4097).to_bytes(2, "big") + bytes([kind])
    assert only_notification(session.received(header, 0.0)) == (1, 2)


@pytest.mark.parametrize("identifier", ["224.0.0.1", "255.255.255.255", "0.0.0.1"])
def test_identifier_rfc_6286(identifier: str) -> None:
    # RFC 4271 wanted a host address; RFC 6286 takes any non-zero value.
    session = open_sent()
    session.received(open_octets(bgp_id=IPv4Address(identifier)), 0.0)
    assert session.state is State.OPEN_CONFIRM
    assert session.peer_open is not None
    assert session.peer_open.bgp_id == IPv4Address(identifier)


def test_a_zero_identifier_is_refused_from_the_peer_and_locally() -> None:
    octets = open_octets(bgp_id=IPv4Address(0))
    assert only_notification(open_sent().received(octets, 0.0)) == (2, 3)
    with pytest.raises(ValueError, match="bgp_id must be"):
        config(bgp_id=IPv4Address(0))


def test_the_local_identifier_is_refused_only_from_an_internal_peer() -> None:
    internal = open_sent(peer_as=LOCAL_AS)
    octets = open_octets(my_as=LOCAL_AS, bgp_id=LOCAL_ID)
    assert only_notification(internal.received(octets, 0.0)) == (2, 3)
    external = open_sent()
    external.received(open_octets(bgp_id=LOCAL_ID), 0.0)
    assert external.state is State.OPEN_CONFIRM


def cease(subcode: int, data: bytes) -> bytes:
    return wire.encode(wire.Notification(6, subcode, data))


@pytest.mark.parametrize("subcode", [2, 4])
def test_shutdown_communication(subcode: int) -> None:
    text = "[TICKET-1] back in 2 hours \u00e9"
    octets = cease(subcode, bytes([len(text.encode())]) + text.encode())
    (down,) = downs(established().received(octets, 0.0))
    assert down.communication == text
    assert down.communication_error is None


def test_a_received_shutdown_communication_may_be_255_octets() -> None:
    (down,) = downs(established().received(cease(2, bytes([255]) + b"a" * 255), 0.0))
    assert down.communication == "a" * 255


@pytest.mark.parametrize(
    ("data", "error"),
    [
        (b"\x02\xc0\xaf", "invalid UTF-8"),  # an overlong "/", not the shortest form
        (b"\x03\xed\xa0\x80", "invalid UTF-8"),  # a surrogate
        (b"\x05ab", "does not match"),
        (b"\x01ab", "does not match"),
    ],
)
def test_a_bad_shutdown_communication_is_reported_and_not_interpreted(
    data: bytes, error: str
) -> None:
    (down,) = downs(established().received(cease(2, data), 0.0))
    assert down.communication is None
    assert down.communication_error is not None
    assert error in down.communication_error
    assert down.peer_data == data


@pytest.mark.parametrize(("subcode", "data"), [(2, b""), (2, b"\x00"), (1, b"\x01a")])
def test_no_shutdown_communication_to_read(subcode: int, data: bytes) -> None:
    (down,) = downs(established().received(cease(subcode, data), 0.0))
    assert down.communication is None
    assert down.communication_error is None


def test_a_cease_in_open_sent_still_says_why() -> None:
    outputs = open_sent().received(cease(2, b"\x03why"), 0.0)
    assert only_notification(outputs) == (5, 1)
    assert downs(outputs)[0].communication == "why"


def test_stop_sends_the_shutdown_communication() -> None:
    (notification,) = sent(established(shutdown_communication="bye \u00e9").stop())
    assert notification == wire.Notification(6, 2, b"\x06bye \xc3\xa9")
    (notification,) = sent(established(shutdown_communication="bye").stop("x" * 128))
    assert notification == wire.Notification(6, 2, b"\x80" + b"x" * 128)
    (notification,) = sent(established(shutdown_communication="bye").stop(""))
    assert notification == wire.Notification(6, 2)


def test_a_shutdown_communication_over_128_octets_is_not_sent() -> None:
    session = established()
    with pytest.raises(ValueError, match="128"):
        session.stop("\u00e9" * 65)
    assert session.state is State.ESTABLISHED
    with pytest.raises(ValueError, match="128"):
        config(shutdown_communication="x" * 129)


def test_role_capability() -> None:
    session = Session(config(role=Role.PROVIDER))
    session.start()
    (opened,) = sent(session.connected(0.0))
    assert isinstance(opened, wire.Open)
    assert wire.Capability(9, b"\x00") in opened.capabilities
    assert wire.four_octet_as_capability(opened) == LOCAL_AS
    session.received(open_octets(roles=[b"\x03", b"\x03"]), 0.0)
    assert session.state is State.OPEN_CONFIRM


def test_no_role_is_advertised_unless_configured() -> None:
    session = Session(config())
    session.start()
    (opened,) = sent(session.connected(0.0))
    assert isinstance(opened, wire.Open)
    assert 9 not in [c.code for c in opened.capabilities]


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ([b"\x00"], (2, 11)),  # Provider to Provider
        ([b"\x63"], (2, 11)),  # unassigned
        ([b"\x03", b"\x04"], (2, 11)),
        ([b"\x03\x00"], (2, 0)),
    ],
)
def test_a_role_that_does_not_correspond_is_rejected(
    values: list[bytes], expected: tuple[int, int]
) -> None:
    session = open_sent(role=Role.PROVIDER)
    assert only_notification(session.received(open_octets(roles=values), 0.0)) == expected


def test_a_peer_without_a_role_is_refused_only_in_strict_mode() -> None:
    relaxed = open_sent(role=Role.PEER)
    relaxed.received(open_octets(), 0.0)
    assert relaxed.state is State.OPEN_CONFIRM
    strict = open_sent(role=Role.PEER, strict_role=True)
    assert only_notification(strict.received(open_octets(), 0.0)) == (2, 11)


def test_without_a_local_role_only_differing_roles_are_refused() -> None:
    accepted = open_sent()
    accepted.received(open_octets(roles=[b"\x00", b"\x00"]), 0.0)
    assert accepted.state is State.OPEN_CONFIRM
    differing = open_octets(roles=[b"\x00", b"\x03"])
    assert only_notification(open_sent().received(differing, 0.0)) == (2, 11)
    internal = open_sent(peer_as=LOCAL_AS)
    internal.received(open_octets(my_as=LOCAL_AS, roles=[b"\x00", b"\x03"]), 0.0)
    assert internal.state is State.OPEN_CONFIRM


@pytest.mark.parametrize(
    "overrides",
    [
        {"role": Role.PEER, "peer_as": None},
        {"role": Role.PEER, "peer_as": LOCAL_AS},
        {"strict_role": True},
        {"max_prefixes": 0},
        {"max_prefixes": 2**32},
    ],
)
def test_config_refuses_policy_that_cannot_apply(overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="must be"):
        config(**overrides)


FIRST = IPv4Network("198.51.100.0/25")
SECOND = IPv4Network("198.51.100.128/25")
THIRD = IPv4Network("203.0.113.0/24")


def test_maximum_prefixes() -> None:
    session = established(max_prefixes=2)
    assert downs(session.received(announce(FIRST, SECOND), 0.0)) == []
    # A repeat is not a new prefix.
    assert downs(session.received(announce(SECOND, FIRST), 0.0)) == []
    outputs = session.received(announce(THIRD), 0.0)
    assert only_notification(outputs) == (6, 1)
    (notification,) = sent(outputs)
    assert isinstance(notification, wire.Notification)
    assert notification.data == b"\x00\x01\x01\x00\x00\x00\x02"
    assert not any(isinstance(o, Received) for o in outputs)
    assert session.state is State.IDLE


def test_withdrawn_prefixes_no_longer_count() -> None:
    session = established(max_prefixes=2)
    session.received(announce(FIRST, SECOND), 0.0)
    session.received(wire.encode(wire.Update(withdrawn=(FIRST,))), 0.0)
    assert downs(session.received(announce(THIRD), 0.0)) == []
    # RFC 7606 treat-as-withdraw removes what it names.
    session.received(announce(THIRD, origin=9), 0.0)
    assert downs(session.received(announce(FIRST), 0.0)) == []
    assert only_notification(session.received(announce(THIRD), 0.0)) == (6, 1)


def test_multiprotocol_prefixes_are_counted_by_family() -> None:
    session = multiprotocol(*BOTH, max_prefixes=1)
    assert downs(session.received(announce(FIRST), 0.0)) == []
    assert downs(session.received(mp_v6(14, 32), 0.0)) == []
    assert downs(session.received(mp_v6(15, 32), 0.0)) == []
    assert downs(session.received(mp_v6(14, 33), 0.0)) == []
    outputs = session.received(mp_v6(14, 34), 0.0)
    assert only_notification(outputs) == (6, 1)
    (notification,) = sent(outputs)
    assert isinstance(notification, wire.Notification)
    assert notification.data == b"\x00\x02\x01\x00\x00\x00\x01"


def test_the_count_starts_again_with_the_next_connection() -> None:
    session = established(max_prefixes=1)
    session.received(announce(FIRST), 0.0)
    session.connection_lost()
    session.start()
    session.connected(0.0)
    session.received(open_octets() + keepalive_octets(), 0.0)
    assert downs(session.received(announce(SECOND), 0.0)) == []


@pytest.mark.parametrize("kind", [1, 2])
def test_as_sets_are_treated_as_withdrawn(kind: int) -> None:
    # RFC 9774 section 3: AS_SET (1) and AS_CONFED_SET (4).
    segment = 1 if kind == 1 else 4
    path = bytes([segment, 1]) + PEER_AS.to_bytes(4, "big")
    attributes = (
        RawAttribute(0x40, 1, b"\x00"),
        RawAttribute(0x40, 2, path),
        RawAttribute(0x40, 3, PEER_ID.packed),
    )
    octets = wire.encode(wire.Update(attributes=attributes, nlri=(PREFIX,)))
    received = one_update(established(), octets)
    assert received.action is Action.TREAT_AS_WITHDRAW
    assert received.announced == ()
    assert received.withdrawn == (PREFIX,)


@pytest.mark.parametrize(("flags", "length"), [(0x40, b"\x01"), (0x50, b"\x00\x01")])
def test_an_unrecognized_well_known_attribute_resets(flags: int, length: bytes) -> None:
    octets = mp_update(RawAttribute(flags, 99, b"x"), nlri=(PREFIX,))
    outputs = established().received(octets, 0.0)
    assert only_notification(outputs) == (3, 2)
    assert downs(outputs)[0].notification == wire.Notification(
        3, 2, bytes([flags, 99]) + length + b"x"
    )


@pytest.mark.parametrize("confirm", [False, True])
def test_a_bad_open_reports_its_own_error(confirm: bool) -> None:
    session = open_confirm() if confirm else open_sent()
    assert only_notification(session.received(open_octets(version=5), 0.0)) == (2, 1)


@pytest.mark.parametrize(("confirm", "subcode"), [(False, 1), (True, 2)])
def test_an_update_before_established_is_an_fsm_error(confirm: bool, subcode: int) -> None:
    for octets in (update_octets(), update_octets()[:-5] + b"\x21abcd"):
        session = open_confirm() if confirm else open_sent()
        assert only_notification(session.received(octets, 0.0)) == (5, subcode)


def test_a_prefix_both_withdrawn_and_announced_is_announced() -> None:
    attributes = (
        RawAttribute(0x40, 1, b"\x00"),
        RawAttribute(0x40, 2, bytes([2, 1]) + PEER_AS.to_bytes(4, "big")),
        RawAttribute(0x40, 3, PEER_ID.packed),
    )
    update = wire.Update(withdrawn=(PREFIX,), attributes=attributes, nlri=(PREFIX,))
    received = one_update(established(), wire.encode(update))
    assert received.announced == (PREFIX,)
    assert received.withdrawn == ()


def test_a_multicast_prefix_is_ignored() -> None:
    group = IPv4Network("233.252.0.0/24")
    received = one_update(established(), announce(group, PREFIX))
    assert received.announced == (PREFIX,)
    assert received.unexpected == (group,)


def test_keepalive_jitter() -> None:
    # RFC 4271 section 10: the timer times a factor from 0.75 to 1.0.
    session = Session(config(hold_time=90), jitter=lambda: 0.75)
    session.start()
    session.connected(0.0)
    session.received(open_octets(), 0.0)
    assert session.next_deadline() == 22.5
    for _ in range(20):
        session = Session(config(hold_time=90))
        session.start()
        session.connected(0.0)
        session.received(open_octets(), 0.0)
        deadline = session.next_deadline()
        assert deadline is not None
        assert 22.5 <= deadline <= 30.0


def otc(asn: int, flags: int = 0xC0) -> RawAttribute:
    return RawAttribute(flags, 35, asn.to_bytes(4, "big"))


OTHER_AS = 64500


# The local Role, the OTC received, then whether it is a leak and the OTC the route ends with.
@pytest.mark.parametrize(
    ("role", "value", "leak", "result"),
    [
        (Role.PROVIDER, None, False, None),
        (Role.PROVIDER, PEER_AS, True, PEER_AS),
        (Role.RS, None, False, None),
        (Role.RS, OTHER_AS, True, OTHER_AS),
        (Role.PEER, None, False, PEER_AS),
        (Role.PEER, PEER_AS, False, PEER_AS),
        (Role.PEER, OTHER_AS, True, OTHER_AS),
        (Role.CUSTOMER, None, False, PEER_AS),
        (Role.CUSTOMER, OTHER_AS, False, OTHER_AS),
        (Role.RS_CLIENT, None, False, PEER_AS),
        (Role.RS_CLIENT, OTHER_AS, False, OTHER_AS),
    ],
)
def test_otc_ingress(role: Role, value: int | None, leak: bool, result: int | None) -> None:
    attributes = () if value is None else (otc(value),)
    received = one_update(established(role=role), mp_update(*attributes, nlri=(PREFIX,)))
    assert received.announced == (() if leak else (PREFIX,))
    assert received.withdrawn == ((PREFIX,) if leak else ())
    assert received.leaked == ((PREFIX,) if leak else ())
    assert bool(received.leak) is leak
    assert received.otc == result
    assert received.treated_as_withdrawn == ()


def test_otc_ingress_covers_ipv6_unicast() -> None:
    session = multiprotocol(IPV6_UNICAST, role=Role.PROVIDER)
    received = one_update(session, mp_update(mp_reach(), otc(PEER_AS)))
    assert received.announced == ()
    assert [str(p) for p in received.leaked] == ["2001:db8:1::/48"]
    assert received.withdrawn == received.leaked


def test_otc_ingress_uses_the_local_role_when_the_peer_sent_one_too() -> None:
    session = open_sent(role=Role.PROVIDER)
    session.received(open_octets(roles=[bytes([Role.CUSTOMER])]) + keepalive_octets(), 0.0)
    received = one_update(session, mp_update(otc(PEER_AS), nlri=(PREFIX,)))
    assert received.leaked == (PREFIX,)


def test_without_a_local_role_otc_is_only_reported() -> None:
    received = one_update(established(), mp_update(otc(OTHER_AS), nlri=(PREFIX,)))
    assert (received.announced, received.leaked, received.otc) == ((PREFIX,), (), OTHER_AS)
    received = one_update(established(), update_octets())
    assert received.otc is None


@pytest.mark.parametrize(
    "bad",
    [RawAttribute(0xC0, 35, b"\x00\x01\x02"), otc(PEER_AS, flags=0x80)],
    ids=["length", "flags"],
)
def test_a_malformed_otc_is_treat_as_withdraw(bad: RawAttribute) -> None:
    received = one_update(established(role=Role.PROVIDER), mp_update(bad, nlri=(PREFIX,)))
    assert received.action is Action.TREAT_AS_WITHDRAW
    assert received.treated_as_withdrawn == (PREFIX,)
    assert (received.leaked, received.otc) == ((), None)


def test_the_first_of_two_otc_attributes_counts() -> None:
    session = established(role=Role.PEER)
    received = one_update(session, mp_update(otc(PEER_AS), otc(OTHER_AS), nlri=(PREFIX,)))
    assert (received.leaked, received.otc) == ((), PEER_AS)


def test_an_update_that_announces_nothing_is_given_no_otc() -> None:
    session = established(role=Role.CUSTOMER)
    received = one_update(session, wire.encode(wire.Update(withdrawn=(PREFIX,))))
    assert (received.withdrawn, received.otc, received.leak) == ((PREFIX,), None, "")


def test_route_leaks_count_against_maximum_prefixes() -> None:
    session = established(role=Role.PROVIDER, max_prefixes=1)
    leaked = mp_update(otc(PEER_AS), nlri=(FIRST,))
    assert one_update(session, leaked).leaked == (FIRST,)
    # The same prefix again is still one.
    assert one_update(session, leaked).leaked == (FIRST,)
    outputs = session.received(mp_update(otc(PEER_AS), nlri=(SECOND,)), 0.0)
    assert only_notification(outputs) == (6, 1)


def connected_from(
    peer_address: str | None = "192.0.2.2",
    interfaces: tuple[str, ...] = ("192.0.2.1/24",),
    local_address: str | None = "192.0.2.1",
    peer_as: int = PEER_AS,
) -> Session:
    """An established session told the connection's addresses and our interfaces."""
    ours = tuple(ipaddress.ip_interface(i) for i in interfaces)
    session = Session(config(peer_as=peer_as, interfaces=ours))
    session.start()
    session.connected(
        0.0,
        local_address=None if local_address is None else ipaddress.ip_address(local_address),
        peer_address=None if peer_address is None else ipaddress.ip_address(peer_address),
    )
    session.received(families_open(*BOTH, asn=peer_as) + keepalive_octets(), 0.0)
    assert session.state is State.ESTABLISHED
    return session


def via(next_hop: str, *attributes: RawAttribute) -> bytes:
    """PREFIX with this NEXT_HOP, after any ``attributes``."""
    base = (
        RawAttribute(0x40, 1, b"\x00"),
        RawAttribute(0x40, 2, bytes([2, 1]) + PEER_AS.to_bytes(4, "big")),
        RawAttribute(0x40, 3, IPv4Address(next_hop).packed),
    )
    return wire.encode(wire.Update(attributes=attributes + base, nlri=(PREFIX,)))


@pytest.mark.parametrize(
    ("session", "next_hop", "why"),
    [
        # a) our own address: the connection's, or one of an interface.
        (lambda: connected_from(interfaces=()), "192.0.2.1", "receiving speaker"),
        (lambda: connected_from(local_address=None), "192.0.2.1", "receiving speaker"),
        (
            lambda: connected_from(local_address="::ffff:192.0.2.1", interfaces=()),
            "192.0.2.1",
            "receiving",
        ),
        (lambda: connected_from(peer_as=LOCAL_AS), "192.0.2.1", "receiving speaker"),
        # b) one hop away: neither the sender's address nor on a shared subnet.
        (connected_from, "198.51.100.9", "shared subnet"),
    ],
)
def test_next_hop_semantics(session: Callable[[], Session], next_hop: str, why: str) -> None:
    speaker = session()
    received = one_update(speaker, via(next_hop))
    assert received.announced == ()
    assert received.next_hop_ignored == (PREFIX,)
    assert received.withdrawn == (PREFIX,)  # it replaced whatever was there
    assert why in (received.next_hop_fault or "")
    assert received.faults == (received.next_hop_fault,)
    assert speaker.state is State.ESTABLISHED


@pytest.mark.parametrize(
    ("session", "next_hop"),
    [
        (connected_from, "192.0.2.2"),  # the sender
        (connected_from, "192.0.2.3"),  # a third party on the subnet
        (lambda: connected_from(peer_address="203.0.113.1"), "203.0.113.1"),  # sender, off it
        # What is not known is not checked: no interfaces, no peer address, an internal peer.
        (lambda: connected_from(interfaces=()), "198.51.100.9"),
        (lambda: connected_from(peer_address=None), "198.51.100.9"),
        (lambda: connected_from(peer_as=LOCAL_AS), "198.51.100.9"),
        (established, "198.51.100.9"),
    ],
)
def test_a_next_hop_not_shown_to_be_wrong_is_announced(
    session: Callable[[], Session], next_hop: str
) -> None:
    received = one_update(session(), via(next_hop))
    assert received.announced == (PREFIX,)
    assert received.withdrawn == ()
    assert received.faults == ()


def reach_via(*next_hops: str, prefix: str = "2001:db8:1::/48") -> RawAttribute:
    """MP_REACH_NLRI of ``prefix``; two next hops are the RFC 2545 section 3 form."""
    network = ipaddress.ip_network(prefix)
    hops = b"".join(ipaddress.ip_address(hop).packed for hop in next_hops)
    afi = 1 if network.version == 4 else 2
    value = afi.to_bytes(2, "big") + bytes([1, len(hops)]) + hops + b"\x00"
    value += encode_prefix_list([network])
    return RawAttribute.build(14, value, optional=True, transitive=False)


def over_v4(*interfaces: str) -> Session:
    """IPv6 routes on a session over IPv4, with these interfaces."""
    return connected_from(interfaces=interfaces or ("192.0.2.1/24", "2001:db8::1/64"))


def over_v6(
    *interfaces: str,
    peer: str = "2001:db8::2",
    local: str = "2001:db8::1",
    peer_as: int = PEER_AS,
) -> Session:
    return connected_from(peer, interfaces, local, peer_as)


def over_link_local(*interfaces: str) -> Session:
    # A socket writes the zone; a next hop cannot.
    return over_v6(*interfaces, peer="fe80::2%3", local="fe80::1%3")


@pytest.mark.parametrize(
    ("session", "next_hops", "why"),
    [
        # a) our own address: the connection's, an interface's, or the link-local second one.
        (over_v6, ("2001:db8::1",), "receiving speaker"),
        (over_v4, ("2001:db8::1",), "receiving speaker"),
        (over_link_local, ("fe80::1",), "receiving speaker"),
        (over_link_local, ("2001:db8::2", "fe80::1"), "receiving speaker"),
        (
            lambda: over_v4("2001:db8::1/64", "fe80::1%3/64"),
            ("2001:db8::2", "fe80::1"),
            "receiving",
        ),
        (lambda: over_v6(peer_as=LOCAL_AS), ("2001:db8::1",), "receiving speaker"),
        # b) neither the peer's address nor on a shared subnet.
        (over_v4, ("2001:db8:ffff::9",), "shared subnet"),
        (over_v4, ("2001:db8:ffff::9", "fe80::9"), "shared subnet"),
        (lambda: over_v6("2001:db8::1/64"), ("2001:db8:ffff::9",), "shared subnet"),
        (lambda: over_link_local("2001:db8::1/64"), ("2001:db8:ffff::9",), "shared subnet"),
    ],
)
def test_mp_next_hop_semantics(
    session: Callable[[], Session], next_hops: tuple[str, ...], why: str
) -> None:
    speaker = session()
    received = one_update(speaker, mp_update(reach_via(*next_hops)))
    assert received.announced == ()
    assert received.next_hop_ignored == (V6,)
    assert received.withdrawn == (V6,)
    assert why in (received.mp_next_hop_fault or "")
    assert received.next_hop_fault is None
    assert received.faults == (received.mp_next_hop_fault,)
    assert speaker.state is State.ESTABLISHED


@pytest.mark.parametrize(
    ("session", "next_hops"),
    [
        (over_v6, ("2001:db8::2",)),  # the sender
        (over_v4, ("2001:db8::3",)),  # a third party on the subnet
        (lambda: over_v6("2001:db8:ffff::1/64"), ("2001:db8::2",)),  # the sender, off it
        # The sender's link-local address, whatever the global one is.
        (lambda: over_link_local("2001:db8::1/64"), ("2001:db8:ffff::9", "fe80::2")),
        # A link-local address names no subnet.
        (over_v4, ("fe80::9",)),
        (over_v4, ("fe80::9", "fe80::a")),
        # No subnet of the next hop's family: none, only IPv4, only link-local.
        (over_v6, ("2001:db8:ffff::9",)),
        (lambda: over_v4("192.0.2.1/24"), ("2001:db8:ffff::9",)),
        (lambda: over_link_local("fe80::1/64"), ("2001:db8:ffff::9",)),
        (lambda: over_v6("2001:db8::1/64", peer_as=LOCAL_AS), ("2001:db8:ffff::9",)),
    ],
)
def test_an_mp_next_hop_not_shown_to_be_wrong_is_announced(
    session: Callable[[], Session], next_hops: tuple[str, ...]
) -> None:
    received = one_update(session(), mp_update(reach_via(*next_hops)))
    assert received.announced == (V6,)
    assert received.withdrawn == ()
    assert received.faults == ()


@pytest.mark.parametrize(
    ("next_hop", "why"), [("192.0.2.1", "receiving speaker"), ("198.51.100.9", "shared subnet")]
)
def test_an_ipv4_mp_next_hop_is_judged_like_next_hop(next_hop: str, why: str) -> None:
    reach = reach_via(next_hop, prefix="203.0.113.0/24")
    received = one_update(connected_from(), mp_update(reach))
    assert received.announced == ()
    assert received.next_hop_ignored == (IPv4Network("203.0.113.0/24"),)
    assert why in (received.mp_next_hop_fault or "")
    # NEXT_HOP means nothing without the NLRI field (RFC 4760 section 3).
    assert received.next_hop_fault is None


def test_ipv6_interfaces_say_nothing_about_an_ipv4_next_hop() -> None:
    session = connected_from(interfaces=("2001:db8::1/64",))
    reach = reach_via("203.0.113.9", prefix="203.0.113.0/24")
    received = one_update(session, via("198.51.100.9", reach))
    assert received.announced == (PREFIX, IPv4Network("203.0.113.0/24"))
    assert received.faults == ()


def test_each_next_hop_rules_its_own_routes() -> None:
    bad, good = reach_via("2001:db8:ffff::9"), reach_via("2001:db8::2")
    received = one_update(over_v4(), via("198.51.100.9", good))
    assert received.announced == (V6,)
    assert received.next_hop_ignored == (PREFIX,)
    received = one_update(over_v4(), via("192.0.2.2", bad))
    assert received.announced == (PREFIX,)
    assert received.next_hop_ignored == (V6,)
    received = one_update(over_v4(), via("198.51.100.9", bad, mp_unreach()))
    assert received.announced == ()
    assert received.next_hop_ignored == (PREFIX, V6)
    assert received.withdrawn == (V6_GONE, PREFIX, V6)
    assert received.faults == (received.next_hop_fault, received.mp_next_hop_fault)


def test_a_prefix_with_one_next_hop_that_stands_is_not_ignored() -> None:
    reach = reach_via("198.51.100.9", prefix=str(PREFIX))
    received = one_update(connected_from(), via("192.0.2.2", reach))
    assert received.announced == (PREFIX,)
    assert received.next_hop_ignored == ()
    assert received.withdrawn == ()


def test_treat_as_withdraw_takes_mp_routes_with_a_bad_next_hop_once() -> None:
    octets = mp_update(reach_via("2001:db8:ffff::9"), origin=9)
    received = one_update(over_v4(), octets)
    assert received.next_hop_ignored == ()
    assert received.withdrawn == (V6,)


def unframeable() -> bytes:
    return update_octets()[:-5] + b"\x21abcd"  # a prefix length of 33


@pytest.mark.parametrize(
    ("octets", "nlri"),
    [
        # An MP attribute twice.
        (mp_update(mp_reach(), mp_reach(), nlri=(PREFIX,)), (PREFIX, V6)),
        # An unrecognized well-known attribute.
        (mp_update(RawAttribute(0x40, 99, b"x"), nlri=(PREFIX,)), (PREFIX,)),
        # An MP attribute whose family cannot be read.
        (mp_update(RawAttribute(0x80, 14, b"\x00"), nlri=(PREFIX,)), (PREFIX,)),
        # A faulty attribute and nothing announced (RFC 7606 section 5.2).
        (mp_update(origin=9), ()),
        # NLRI that cannot be read at all.
        (unframeable(), ()),
    ],
)
def test_a_malformed_update_that_resets_the_session_is_kept(
    octets: bytes, nlri: tuple[object, ...]
) -> None:
    (down,) = downs(multiprotocol(*BOTH).received(octets, 0.0))
    assert down.notification is not None
    assert down.notification.code == 3
    assert down.update_raw == octets
    assert down.nlri == nlri


def test_other_resets_keep_no_update() -> None:
    (down,) = downs(established().received(open_octets(), 0.0))
    assert down.update_raw == b""
    (down,) = downs(established(max_prefixes=1).received(announce(FIRST, SECOND), 0.0))
    assert down.update_raw == b""


def test_a_malformed_update_over_the_prefix_limit_is_kept() -> None:
    session = established(max_prefixes=1)
    octets = mp_update(RawAttribute(0x40, 6, b"x"), nlri=(FIRST, SECOND))
    (down,) = downs(session.received(octets, 0.0))
    assert down.update_raw == octets
    assert down.nlri == (FIRST, SECOND)
    assert "ATOMIC_AGGREGATE" in down.reason


def test_the_nlri_of_a_disabled_family_are_still_listed() -> None:
    # An IPv6 next hop for IPv4 NLRI disables IPv4, and RFC 7606 section 6 still wants the NLRI.
    reach = mp_reach(prefix="203.0.113.0/24", next_hop="2001:db8::2", afi=1)
    received = one_update(multiprotocol(*BOTH), mp_update(reach, nlri=(PREFIX,)))
    assert received.disabled == (IPV4_UNICAST,)
    assert received.announced == ()
    assert received.nlri == (PREFIX, IPv4Network("203.0.113.0/24"))
    assert "next hop" in received.faults[0]


def two_octet_peer() -> Session:
    session = open_sent()
    session.received(open_octets(four_octet=False), 0.0)
    session.received(keepalive_octets(), 0.0)
    return session


def aggregated(asn: int, as4: int) -> tuple[RawAttribute, RawAttribute]:
    """AGGREGATOR (two-octet) and AS4_AGGREGATOR."""
    return (
        RawAttribute(0xC0, 7, asn.to_bytes(2, "big") + PEER_ID.packed),
        RawAttribute(0xC0, 18, as4.to_bytes(4, "big") + PEER_ID.packed),
    )


def rebuilt(*extra: RawAttribute) -> tuple[bytes | None, bool, int | None]:
    received = one_update(two_octet_peer(), wire.encode(two_octet_update(*extra)))
    path, four_octet_as, aggregator = received.as_information
    return path, four_octet_as, None if aggregator is None else aggregator.asn


def four_octet_path(*asns: int) -> bytes:
    return bytes([2, len(asns)]) + b"".join(asn.to_bytes(4, "big") for asn in asns)


def test_as4_reconstruction() -> None:
    as_received = two_octet_as_path(PEER_AS, 23456)
    merged = four_octet_path(PEER_AS, 65536)
    assert rebuilt() == (as_received, False, None)
    assert rebuilt(AS4_PATH) == (merged, True, None)
    # An AGGREGATOR with AS_TRANS gives way to AS4_AGGREGATOR ...
    assert rebuilt(AS4_PATH, *aggregated(23456, 65537)) == (merged, True, 65537)
    assert rebuilt(*aggregated(23456, 65537)) == (as_received, False, 65537)
    # ... and any other AS means AS4_AGGREGATOR and AS4_PATH are ignored.
    assert rebuilt(AS4_PATH, *aggregated(64500, 65537)) == (as_received, False, 64500)
    # AS4_PATH naming more AS numbers than AS_PATH is ignored.
    longer = RawAttribute(0xC0, 17, four_octet_path(65536, 65537, 65538))
    received = one_update(two_octet_peer(), wire.encode(two_octet_update(longer)))
    assert received.as_information.as_path == four_octet_path(PEER_AS, 23456)


def test_confederation_segments_in_as4_path_are_discarded_and_logged() -> None:
    confed = bytes([3, 1]) + (64500).to_bytes(4, "big")
    value = confed + four_octet_path(65536)
    update = two_octet_update(RawAttribute(0xC0, 17, value))
    received = one_update(two_octet_peer(), wire.encode(update))
    assert received.as_information.as_path == four_octet_path(PEER_AS, 65536)
    assert received.announced == (PREFIX,)
    (fault,) = received.faults
    assert "confederation" in fault


def test_a_four_octet_peer_has_nothing_to_rebuild() -> None:
    received = one_update(established(), mp_update(AS4_PATH, nlri=(PREFIX,)))
    assert received.as_information == (four_octet_path(PEER_AS), True, None)


def test_a_leak_with_an_ignored_next_hop_is_withdrawn_once() -> None:
    ours = (ipaddress.IPv4Interface("192.0.2.1/24"),)
    session = Session(config(role=Role.PROVIDER, interfaces=ours))
    session.start()
    session.connected(0.0, peer_address=ipaddress.ip_address("192.0.2.2"))
    session.received(open_octets() + keepalive_octets(), 0.0)
    received = one_update(session, via("198.51.100.9", otc(PEER_AS)))
    assert received.announced == ()
    assert received.withdrawn == (PREFIX,)
    assert received.next_hop_ignored == (PREFIX,)
    assert received.leaked == ()


REJECTS_CAPABILITIES = wire.encode(wire.Notification(2, 4))  # Unsupported Optional Parameter


@pytest.mark.parametrize("state", [State.OPEN_SENT, State.OPEN_CONFIRM])
def test_capability_fallback(state: State) -> None:
    session = open_sent() if state is State.OPEN_SENT else open_confirm()
    (down,) = downs(session.received(REJECTS_CAPABILITIES, 0.0))
    # In OpenSent the answer is an FSM Error (RFC 4271 section 8.2.2), so the reason names it.
    assert ("rejected the Capabilities" in down.reason) == (state is State.OPEN_SENT)
    assert session.state is State.IDLE
    assert session.omit_capabilities
    session.start()
    (opened,) = sent(session.connected(1.0))
    assert isinstance(opened, wire.Open)
    assert opened.parameters == ()
    # A peer's capabilities are not in use unless we advertised them too.
    session.received(families_open((1, 1), (2, 1)) + keepalive_octets(), 1.0)
    assert session.state is State.ESTABLISHED
    assert session.families == frozenset()
    (received,) = session.received(mp_update(mp_reach()), 1.0)
    assert isinstance(received, Received)
    assert not received.four_octet_as
    assert received.ignored == (IPV6_UNICAST,)


def test_capability_fallback_lasts_one_connection_and_can_be_handed_on() -> None:
    session = Session(config(local_as=4_200_000_000), omit_capabilities=True)
    session.start()
    (opened,) = sent(session.connected(0.0))
    assert isinstance(opened, wire.Open)
    assert (opened.my_as, opened.parameters) == (23456, ())  # AS_TRANS, RFC 6793 section 4.2.1
    assert not session.omit_capabilities
    session.connection_lost()
    (again,) = sent(session.connected(1.0))
    assert isinstance(again, wire.Open)
    assert again.parameters


def test_without_capabilities_an_extended_message_is_refused() -> None:
    session = Session(config(), omit_capabilities=True)
    session.start()
    session.connected(0.0)
    session.received(open_octets() + keepalive_octets(), 0.0)
    too_long = wire.MARKER + (4097).to_bytes(2, "big") + bytes([2])
    assert only_notification(session.received(too_long, 0.0)) == (1, 2)


@pytest.mark.parametrize(
    ("session", "notification"),
    [
        (established(), wire.Notification(2, 4)),  # no longer an answer to our OPEN
        (open_sent(), wire.Notification(2, 7)),
        (open_confirm(), wire.Notification(6, 4)),
        (open_sent(role=Role.CUSTOMER), wire.Notification(2, 4)),  # RFC 9234 section 4.1
    ],
)
def test_capabilities_stay_after_anything_else(
    session: Session, notification: wire.Notification
) -> None:
    session.received(wire.encode(notification), 0.0)
    assert not session.omit_capabilities


def keep_hearing(session: Session, until: int) -> None:
    """A KEEPALIVE from the peer every second, so that only our sending can fail."""
    for now in range(1, until):
        session.received(keepalive_octets(), float(now))
        assert not downs(session.tick(float(now)))


def test_send_hold_timer() -> None:
    session = established(hold_time=9, send_hold_time=20)
    keep_hearing(session, 20)  # KEEPALIVEs are handed out, and none is reported gone
    session.received(keepalive_octets(), 19.0)
    assert session.next_deadline() is not None
    outputs = session.tick(20.0)
    assert only_notification(outputs) == (8, 0)
    assert downs(outputs)[0].reason == "send hold timer expired"
    assert downs(outputs)[0].notification == wire.Notification(8, 0)
    assert session.state is State.IDLE
    assert session.next_deadline() is None


def test_what_has_gone_restarts_the_send_hold_timer() -> None:
    session = established(hold_time=9, send_hold_time=20)
    session.transmitted(15.0)
    keep_hearing(session, 35)
    session.received(keepalive_octets(), 34.0)
    assert only_notification(session.tick(35.0)) == (8, 0)


@pytest.mark.parametrize(("hold_time", "expected"), [(90, 480), (300, 600)])
def test_the_default_send_hold_time(hold_time: int, expected: int) -> None:
    session = open_sent(hold_time=hold_time)
    session.received(open_octets(hold_time=hold_time) + keepalive_octets(), 0.0)
    for now in range(60, expected, 60):
        session.received(keepalive_octets(), float(now))
        assert not downs(session.tick(float(now)))
    session.received(keepalive_octets(), expected - 1.0)
    assert not downs(session.tick(expected - 0.1))
    assert only_notification(session.tick(float(expected))) == (8, 0)


@pytest.mark.parametrize(("hold_time", "send_hold_time"), [(9, 0), (0, None)])
def test_no_send_hold_timer(hold_time: int, send_hold_time: int | None) -> None:
    session = open_sent(send_hold_time=send_hold_time)
    session.received(open_octets(hold_time=hold_time) + keepalive_octets(), 0.0)
    for now in range(5, 2000, 5):
        session.received(keepalive_octets(), float(now))
        session.transmitted(float(now))
        session.tick(float(now))
    session.tick(2000.0)
    assert session.state is State.ESTABLISHED


@pytest.mark.parametrize("send_hold_time", [-1, 9, 90])
def test_a_send_hold_time_no_longer_than_the_hold_time_is_refused(send_hold_time: int) -> None:
    with pytest.raises(ValueError, match="send_hold_time"):
        config(hold_time=90, send_hold_time=send_hold_time)


@pytest.mark.parametrize("flags", [0x40, 0x80])
def test_an_as4_path_with_wrong_flags_is_treated_as_withdrawn(flags: int) -> None:
    # RFC 7606 section 3 (c); RFC 6793 section 6 gives no other handling for flags.
    path = bytes([2, 1]) + (65536).to_bytes(4, "big")
    update = two_octet_update(RawAttribute(flags, 17, path))
    received = one_update(two_octet_peer(), wire.encode(update))
    assert received.action is Action.TREAT_AS_WITHDRAW
    assert received.announced == ()
    assert any("flag conflicts" in fault for fault in received.faults)


def test_an_as_set_in_as4_path_is_treated_as_withdrawn() -> None:
    path = bytes([1, 1]) + (65536).to_bytes(4, "big")
    update = two_octet_update(RawAttribute(0xC0, 17, path))
    received = one_update(two_octet_peer(), wire.encode(update))
    assert received.action is Action.TREAT_AS_WITHDRAW
    assert received.announced == ()


def test_a_notification_is_cut_to_4096_octets() -> None:
    # RFC 8654 section 5: the peer may not take extended messages.
    big = RawAttribute(0x50, 99, bytes(5000))
    octets = mp_update(big, nlri=(PREFIX,))
    outputs = established().received(octets, 0.0)
    (data,) = [o.data for o in outputs if isinstance(o, Send)]
    assert len(data) == 4096


def test_the_default_jitter_is_random(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[tuple[float, float]] = []

    def uniform(low: float, high: float) -> float:
        asked.append((low, high))
        return 0.8

    monkeypatch.setattr("random.uniform", uniform)
    session = Session(config(hold_time=90))
    session.start()
    session.connected(0.0)
    session.received(open_octets(), 0.0)
    assert asked == [(0.75, 1.0)]
    assert session.next_deadline() == pytest.approx(24.0)


def test_keepalives_are_never_under_a_second_apart() -> None:
    session = Session(config(hold_time=3), jitter=lambda: 0.75)
    session.start()
    session.connected(0.0)
    session.received(open_octets(hold_time=3), 0.0)
    assert session.next_deadline() == 1.0


def test_a_large_update_is_not_compared_pairwise(monkeypatch: pytest.MonkeyPatch) -> None:
    # One UPDATE with thousands of ignored routes took 26 seconds to report.
    prefixes = tuple(IPv4Network((0x0A000000 + (n << 8), 24)) for n in range(900))
    ours = (ipaddress.IPv4Interface(f"{PEER_ID}/24"),)
    session = established(interfaces=ours)
    octets = announce(*prefixes)
    compared = 0
    equal = IPv4Network.__eq__

    def counting(self: IPv4Network, other: object) -> bool:
        nonlocal compared
        compared += 1
        return equal(self, other)

    monkeypatch.setattr(IPv4Network, "__eq__", counting)
    received = one_update(session, octets)
    assert len(received.withdrawn) == 900
    assert compared < 900


def test_prefixes_are_kept_by_keys_a_peer_cannot_collide() -> None:
    # hash() of these is the same: an int hashes modulo 2**61 - 1.
    alike = [IPv6Network((k * (2**61 - 1) + 5, 128)) for k in range(1, 4)]
    assert len({hash(p) for p in alike}) == 1
    assert len({hash(prefix_key(p)) for p in alike}) == 3
    session = multiprotocol(*BOTH, max_prefixes=10)
    session.received(mp_update(mp_reach(nlri=encode_prefix_list(tuple(alike)))), 0.0)
    assert [type(k) for k in next(iter(session._accepted.values()))] == [bytes] * 3


def test_listing_the_nlri_never_hashes_the_networks(monkeypatch: pytest.MonkeyPatch) -> None:
    # A peer can choose any number of IPv6 networks that hash alike, so that a set or a dict of
    # them takes quadratic time.
    attribute = mp_reach(nlri=encode_prefix_list([IPv6Network("2001:db8:1::/48")] * 2))
    session = established()
    (received,) = [
        o for o in session.received(mp_update(attribute), 0.0) if isinstance(o, Received)
    ]

    def refuse(_network: object) -> int:
        raise AssertionError("a network was hashed")

    monkeypatch.setattr(IPv6Network, "__hash__", refuse)
    assert received.nlri == (IPv6Network("2001:db8:1::/48"),)


def two_octet_session() -> Session:
    session = open_sent()
    session.received(open_octets(four_octet=False) + keepalive_octets(), 0.0)
    assert session.state is State.ESTABLISHED
    return session


# AS4_PATH and AS4_AGGREGATOR, both optional transitive (RFC 6793 section 3), sent as neither.
MISFLAGGED = [
    RawAttribute(0x40, 17, AS4_PATH.value),
    RawAttribute(0x80, 18, (65536).to_bytes(4, "big") + PEER_ID.packed),
]


@pytest.mark.parametrize("attribute", MISFLAGGED, ids=["as4-path", "as4-aggregator"])
def test_wrong_as4_flags_withdraw_the_routes(attribute: RawAttribute) -> None:
    # RFC 7606 section 3 (c): RFC 6793 section 6 gives no other handling for the flags.
    session = two_octet_session()
    octets = wire.encode(two_octet_update(attribute))
    (received,) = [o for o in session.received(octets, 0.0) if isinstance(o, Received)]
    assert received.action is Action.TREAT_AS_WITHDRAW
    assert received.announced == ()
    assert received.withdrawn == (PREFIX,)
    assert session.state is State.ESTABLISHED


@pytest.mark.parametrize("attribute", MISFLAGGED, ids=["as4-path", "as4-aggregator"])
def test_wrong_as4_flags_without_reachable_routes_reset(attribute: RawAttribute) -> None:
    # RFC 7606 section 5.2: beyond attribute discard, and nothing announced to vouch for the parse.
    update = wire.Update(withdrawn=(PREFIX,), attributes=(attribute,))
    outputs = two_octet_session().received(wire.encode(update), 0.0)
    assert only_notification(outputs) == (3, 0)


@pytest.mark.parametrize("origin", [0, 9], ids=["alone", "with-a-bad-origin"])
def test_an_unexpected_next_hop_length_keeps_the_session_without_nlri(origin: int) -> None:
    # RFC 7606 section 7.11: the NLRI cannot be located, so AFI/SAFI disable is allowed, and
    # section 5.2 cannot say that the UPDATE announces nothing.
    session = established()
    octets = mp_update(mp_reach(afi=1, nlri=b""), origin=origin)
    outputs = session.received(octets, 0.0)
    (received,) = [o for o in outputs if isinstance(o, Received)]
    assert received.disabled == (IPV4_UNICAST,)
    assert received.announced == ()
    assert not downs(outputs)
    assert session.state is State.ESTABLISHED


def test_the_open_advertises_these_capabilities_and_no_other() -> None:
    # Above all not Route Refresh (code 2): every ROUTE-REFRESH is ignored (RFC 2918 section 4).
    session = Session(config())
    session.start()
    (opened,) = sent(session.connected(0.0))
    assert isinstance(opened, wire.Open)
    assert [c.code for c in opened.capabilities] == [1, 1, 6, 65]


def test_keepalive_jitter_is_drawn_each_time_the_timer_is_set() -> None:
    factors = iter((0.75, 1.0, 0.8))
    session = Session(config(hold_time=90), jitter=lambda: next(factors))
    session.start()
    session.connected(0.0)
    session.received(open_octets() + keepalive_octets(), 0.0)
    found = []
    for _ in range(3):
        deadline = session.next_deadline()
        assert deadline is not None
        found.append(deadline)
        if len(found) < 3:
            session.tick(deadline)
    assert found == [22.5, 52.5, 76.5]


def test_a_hold_time_below_the_configured_minimum_is_refused() -> None:
    outputs = open_sent(min_hold_time=30).received(open_octets(hold_time=20), 0.0)
    assert only_notification(outputs) == (2, 6)
    accepted = open_sent(min_hold_time=30)
    accepted.received(open_octets(hold_time=30), 0.0)
    assert accepted.state is State.OPEN_CONFIRM
