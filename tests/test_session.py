"""The state machine, without a socket or a clock."""

from __future__ import annotations

from collections.abc import Sequence

import pytest
from pathattr import message as wire
from pathattr.attribute import Action
from peer import (
    LOCAL_AS,
    PEER_AS,
    PREFIX,
    config,
    downs,
    keepalive_octets,
    open_octets,
    sent,
    states,
    update_octets,
)

from bgppeer import Close, Received, Session, State


def open_sent(**overrides: object) -> Session:
    session = Session(config(**overrides))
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
