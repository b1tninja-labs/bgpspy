"""The receive-only BGP session as a sans-IO state machine (RFC 4271 section 8).

:class:`Session` opens no socket and reads no clock. The caller tells it what happened (the TCP
connection came up, octets arrived, time passed, the connection went away) and passes the current
time in seconds from any monotonic source. Every call returns the list of things to do, in order:
:class:`Send` these octets, :class:`Close` the connection, or one of the facts :class:`StateChanged`,
:class:`Received` and :class:`Down`. Message encoding and decoding belong to ``pathattr``.

The speaker is passive and receive-only: it waits for the peer to connect, never dials, and never
sends an UPDATE. So the Connect state, the ConnectRetryTimer, DelayOpen, peer oscillation damping
and connection collision detection (section 6.8) are not here; ROADMAP.md says which are owed.

IPv4 and IPv6 unicast are advertised (RFC 4760 section 8), and so is the Extended Message
capability (RFC 8654), which raises the receive limit to 65,535 octets for everything but OPEN and
KEEPALIVE. A consumer reads the routes from :attr:`Received.announced` and
:attr:`Received.withdrawn`, not from the UPDATE, and drops every route of a family named in
:attr:`Received.disabled`.

Where the RFC leaves room, or this differs from it:

* the state after :meth:`Session.start` is Active (ManualStart with passive TCP establishment);
* one connection is tracked, so a second OPEN on it is answered as an unexpected message;
* an UPDATE whose RFC 7606 verdict is AFI/SAFI disable disables that family for the rest of the
  session and keeps the session up (RFC 4760 section 7 allows ending it instead); it ends the
  session, with Optional Attribute Error, only when the family cannot be read or an overrunning
  length leaves an MP attribute unframed (RFC 7606 section 3 (j));
* routes in an MP attribute for a family that both ends did not advertise are not reported
  (RFC 5492 section 3); the Withdrawn Routes and NLRI fields are IPv4 unicast whatever was
  advertised (RFC 4271 section 4.3);
* every ROUTE-REFRESH is ignored in Established: the capability is not advertised and there is
  nothing to re-advertise (RFC 2918 section 4).
"""

from __future__ import annotations

import enum
import ipaddress
from dataclasses import dataclass

from pathattr import message as wire
from pathattr.attribute import Action, AttrType
from pathattr.errors import BgpError, ErrorCode, OpenSubcode, UpdateSubcode
from pathattr.limits import EXTENDED_MESSAGE_LENGTH, MAX_MESSAGE_LENGTH
from pathattr.nlri import MpReach, MpUnreach, Prefix, parse_mp_reach, parse_mp_unreach

__all__ = [
    "IPV4_UNICAST",
    "IPV6_UNICAST",
    "LARGE_HOLD_TIME",
    "Close",
    "Down",
    "Family",
    "Output",
    "Received",
    "Send",
    "Session",
    "SessionConfig",
    "State",
    "StateChanged",
]

AS_TRANS = 23456  # RFC 6793 section 9
LARGE_HOLD_TIME = 240.0  # RFC 4271 section 8.2.2, the suggested value while waiting for OPEN
CEASE_ADMINISTRATIVE_SHUTDOWN = 2  # RFC 4486 section 3
MARKER_AND_LENGTH = 19

Family = tuple[int, int]  # <AFI, SAFI>
IPV4_UNICAST: Family = (1, 1)
IPV6_UNICAST: Family = (2, 1)
MULTIPROTOCOL_CAPABILITY = 1  # RFC 4760 section 8
EXTENDED_MESSAGE_CAPABILITY = 6  # RFC 8654 section 3
_MP_ATTRIBUTES = (AttrType.MP_REACH_NLRI, AttrType.MP_UNREACH_NLRI)


class State(enum.StrEnum):
    """The FSM states a passive speaker visits (RFC 4271 section 8.2.2; Connect is not used)."""

    IDLE = "idle"
    ACTIVE = "active"
    OPEN_SENT = "open-sent"
    OPEN_CONFIRM = "open-confirm"
    ESTABLISHED = "established"


# RFC 6608 section 3: the FSM Error subcode for an unexpected message, by state.
_FSM_SUBCODE = {State.OPEN_SENT: 1, State.OPEN_CONFIRM: 2, State.ESTABLISHED: 3}


@dataclass(frozen=True, slots=True)
class SessionConfig:
    """The local side of one peering.

    ``peer_as`` None accepts any AS. ``hold_time`` is what this speaker proposes: 0 or at least 3
    seconds (RFC 4271 section 4.2). With ``extended_message`` False the capability is not
    advertised and a message over 4096 octets is refused (RFC 8654 section 5).
    """

    local_as: int
    bgp_id: ipaddress.IPv4Address
    peer_as: int | None = None
    hold_time: int = 90
    min_hold_time: int = 3
    extended_message: bool = True

    def __post_init__(self) -> None:
        for name, value in (("local_as", self.local_as), ("peer_as", self.peer_as)):
            # AS 0 is refused (RFC 7607 section 2).
            if value is not None and not 0 < value <= 0xFFFFFFFF:
                raise ValueError(f"{name} must be from 1 to 4294967295")
        if self.hold_time != 0 and not 3 <= self.hold_time <= 0xFFFF:
            raise ValueError("hold_time must be 0 or from 3 to 65535 seconds")


@dataclass(frozen=True, slots=True)
class Send:
    """Write these octets to the connection."""

    data: bytes


@dataclass(frozen=True, slots=True)
class Close:
    """Drop the TCP connection, after any preceding :class:`Send` has been written."""


@dataclass(frozen=True, slots=True)
class StateChanged:
    old: State
    new: State


@dataclass(frozen=True, slots=True)
class Received:
    """An UPDATE from the peer, with what this session makes of it.

    Read routes from :attr:`announced` and :attr:`withdrawn`: they cover the MP attributes,
    apply treat-as-withdraw and leave out families that are disabled or were never negotiated.
    ``update`` is the message as ``pathattr`` decoded it and ``raw`` as it arrived, which RFC 7606
    section 6 wants logged when an attribute is malformed.
    """

    update: wire.Update
    mp_reach: MpReach | None = None
    mp_unreach: MpUnreach | None = None
    disabled: tuple[Family, ...] = ()
    """Families this UPDATE disabled: delete every route of theirs (RFC 4760 section 7)."""
    ignored: tuple[Family, ...] = ()
    """Families of MP attributes left out as not negotiated or disabled earlier."""
    ipv4_usable: bool = True
    """False once IPv4 unicast is disabled; the Withdrawn Routes and NLRI fields are then unused."""
    other_action: Action | None = None
    raw: bytes = b""

    @property
    def action(self) -> Action:
        """The RFC 7606 approach for the routes still in use, AFI/SAFI disable set aside."""
        return self.update.action if self.other_action is None else self.other_action

    @property
    def announced(self) -> tuple[Prefix, ...]:
        if self.action >= Action.TREAT_AS_WITHDRAW:
            return ()
        return self._reachable()

    @property
    def withdrawn(self) -> tuple[Prefix, ...]:
        found: list[Prefix] = list(self.update.withdrawn) if self.ipv4_usable else []
        if self.mp_unreach is not None:
            found += [entry.prefix for entry in self.mp_unreach.nlri or ()]
        # RFC 7606 section 2: treat-as-withdraw turns every route the UPDATE announces into one.
        if self.action >= Action.TREAT_AS_WITHDRAW:
            found += self._reachable()
        return tuple(found)

    def _reachable(self) -> tuple[Prefix, ...]:
        found: list[Prefix] = list(self.update.nlri) if self.ipv4_usable else []
        if self.mp_reach is not None:
            found += [entry.prefix for entry in self.mp_reach.nlri or ()]
        return tuple(found)


@dataclass(frozen=True, slots=True)
class Down:
    """Why a connection ended. ``sent`` is True when the NOTIFICATION was ours."""

    reason: str
    notification: wire.Notification | None = None
    sent: bool = False


Output = Send | Close | StateChanged | Received | Down


class Session:
    """One passive, receive-only BGP session. See the module docstring."""

    def __init__(self, config: SessionConfig) -> None:
        self.config = config
        self.state = State.IDLE
        self.peer_open: wire.Open | None = None
        self.peer_as: int | None = None
        self.hold_time: int | None = None
        """The negotiated Hold Time in seconds, None before the peer's OPEN was accepted."""
        self.families: frozenset[Family] = frozenset()
        """The families whose MP capability both ends advertised (RFC 4760 section 8)."""
        self._disabled: set[Family] = set()
        # RFC 8654 sections 4 and 6: what was advertised decides what is accepted, whatever
        # the peer advertises.
        self._max_length = (
            EXTENDED_MESSAGE_LENGTH if config.extended_message else MAX_MESSAGE_LENGTH
        )
        self._buffer = bytearray()
        self._hold_deadline: float | None = None
        self._keepalive_deadline: float | None = None
        self._four_octet_as = True

    def start(self) -> list[Output]:
        """ManualStart with passive TCP establishment: Idle to Active. Ignored elsewhere."""
        out: list[Output] = []
        if self.state is State.IDLE:
            self._to(State.ACTIVE, out)
        return out

    def connected(self, now: float) -> list[Output]:
        """The peer's TCP connection is up: send OPEN. Ignored outside Active."""
        out: list[Output] = []
        if self.state is not State.ACTIVE:
            return out
        out.append(Send(wire.encode(self._open())))
        self._hold_deadline = now + LARGE_HOLD_TIME
        self._to(State.OPEN_SENT, out)
        return out

    def received(self, data: bytes, now: float) -> list[Output]:
        """Octets from the peer, in any chunking."""
        out: list[Output] = []
        if self.state in (State.IDLE, State.ACTIVE):
            return out
        self._buffer += data
        while self.state is not State.IDLE and len(self._buffer) >= MARKER_AND_LENGTH:
            try:
                header = wire.decode_header(
                    bytes(self._buffer[:MARKER_AND_LENGTH]), max_length=self._max_length
                )
                if len(self._buffer) < header.length:
                    break
                raw = bytes(self._buffer[: header.length])
                del self._buffer[: header.length]
                message = wire.decode(
                    raw,
                    max_length=self._max_length,
                    four_octet_as=self._four_octet_as,
                    internal=self.peer_as == self.config.local_as,
                )
                self._handle(message, raw, now, out)
            except BgpError as error:
                self._fail(error.code, error.subcode, error.data, str(error), out)
        return out

    def tick(self, now: float) -> list[Output]:
        """Run whichever timers have expired at ``now``."""
        out: list[Output] = []
        if self._hold_deadline is not None and now >= self._hold_deadline:
            self._fail(ErrorCode.HOLD_TIMER_EXPIRED, 0, b"", "hold timer expired", out)
        elif self._keepalive_deadline is not None and now >= self._keepalive_deadline:
            self._keepalive(now, out)
        return out

    def next_deadline(self) -> float | None:
        """When :meth:`tick` next has something to do, or None while no timer runs."""
        running = [t for t in (self._hold_deadline, self._keepalive_deadline) if t is not None]
        return min(running, default=None)

    def connection_lost(self) -> list[Output]:
        """The TCP connection failed or the peer closed it (TcpConnectionFails)."""
        out: list[Output] = []
        if self.state in (State.IDLE, State.ACTIVE):
            return out
        out.append(Down("connection closed"))
        # RFC 4271 section 8.2.2: from OpenSent the speaker goes back to listening.
        self._reset(State.ACTIVE if self.state is State.OPEN_SENT else State.IDLE, out)
        return out

    def stop(self) -> list[Output]:
        """ManualStop: Cease (RFC 4486, Administrative Shutdown) if a connection is up, then Idle."""
        out: list[Output] = []
        if self.state in _FSM_SUBCODE:
            self._fail(ErrorCode.CEASE, CEASE_ADMINISTRATIVE_SHUTDOWN, b"", "stopped", out)
        elif self.state is State.ACTIVE:
            self._reset(State.IDLE, out)
        return out

    def _open(self) -> wire.Open:
        local_as = self.config.local_as
        capabilities = [
            # AFI, a Reserved octet of zero, SAFI: one capability per family (RFC 4760 section 8).
            wire.Capability(MULTIPROTOCOL_CAPABILITY, bytes([0, afi, 0, safi]))
            for afi, safi in (IPV4_UNICAST, IPV6_UNICAST)
        ]
        if self.config.extended_message:
            capabilities.append(wire.Capability(EXTENDED_MESSAGE_CAPABILITY, b""))
        capabilities.append(
            wire.Capability(wire.FOUR_OCTET_AS_CAPABILITY, local_as.to_bytes(4, "big"))
        )
        # All in one Capabilities parameter (RFC 5492 section 4).
        parameter = wire.OptionalParameter(
            wire.CAPABILITIES_PARAMETER,
            b"".join(bytes([c.code, len(c.value)]) + c.value for c in capabilities),
        )
        return wire.Open(
            version=4,
            my_as=local_as if local_as <= 0xFFFF else AS_TRANS,
            hold_time=self.config.hold_time,
            bgp_id=self.config.bgp_id,
            parameters=(parameter,),
        )

    def _handle(self, message: wire.Message, raw: bytes, now: float, out: list[Output]) -> None:
        state = self.state
        if isinstance(message, wire.Notification):
            version_error = (
                message.code == ErrorCode.OPEN_MESSAGE
                and message.subcode == OpenSubcode.UNSUPPORTED_VERSION_NUMBER
            )
            if state is State.OPEN_SENT and not version_error:
                # RFC 4271 section 8.2.2: event 25 in OpenSent is answered with an FSM Error.
                self._unexpected(message, out)
                return
            out.append(Down("NOTIFICATION received", message))
            self._reset(State.IDLE, out)
        elif isinstance(message, wire.Open) and state is State.OPEN_SENT:
            self._accept_open(message, now, out)
        elif isinstance(message, wire.Keepalive) and state is not State.OPEN_SENT:
            self._restart_hold(now)
            if state is State.OPEN_CONFIRM:
                self._to(State.ESTABLISHED, out)
        elif isinstance(message, wire.Update) and state is State.ESTABLISHED:
            self._accept_update(message, raw, now, out)
        elif isinstance(message, wire.RouteRefresh) and state is State.ESTABLISHED:
            return
        else:
            self._unexpected(message, out)

    def _accept_update(
        self, update: wire.Update, raw: bytes, now: float, out: list[Output]
    ) -> None:
        reasons = "; ".join(issue.reason for issue in update.issues)
        mp_faults = [i for i in update.issues if i.type_code in _MP_ATTRIBUTES]
        if update.action >= Action.SESSION_RESET:
            # RFC 7606 section 3 (g): a repeated MP attribute is Malformed Attribute List.
            repeated = any(i.action is Action.SESSION_RESET for i in mp_faults)
            subcode = (
                UpdateSubcode.MALFORMED_ATTRIBUTE_LIST if repeated else UpdateSubcode.UNSPECIFIC
            )
            self._fail(ErrorCode.UPDATE_MESSAGE, subcode, b"", reasons, out)
            return
        # An MP attribute that could not be framed leaves its NLRI unknown, so neither
        # treat-as-withdraw (RFC 7606 section 3 (j)) nor disabling a known family is possible.
        lost = any(i.attribute is None for i in mp_faults)
        broken: set[Family] = set()
        for issue in update.issues:
            if issue.action is Action.AFI_SAFI_DISABLE:
                if issue.attribute is None or len(issue.attribute.value) < 3:
                    lost = True
                else:
                    broken.add(_family(issue.attribute.value))
        if lost:
            # The subcode RFC 4760 section 7 names for ending the session over these attributes.
            self._fail(
                ErrorCode.UPDATE_MESSAGE,
                UpdateSubcode.OPTIONAL_ATTRIBUTE_ERROR,
                b"",
                reasons,
                out,
            )
            return
        values = {a.type_code: a.value for a in update.attributes if a.type_code in _MP_ATTRIBUTES}
        reach = values.get(AttrType.MP_REACH_NLRI)
        unreach = values.get(AttrType.MP_UNREACH_NLRI)
        # An IPv6 next hop for IPv4 NLRI needs the RFC 8950 capability, which is not advertised,
        # so for IPv4 only 4 octets are what is expected (RFC 7606 section 7.11).
        if (
            reach is not None
            and _family(reach) == IPV4_UNICAST
            and len(reach) > 3
            and reach[3] != 4
        ):
            broken.add(IPV4_UNICAST)
        # The Withdrawn Routes and NLRI fields make IPv4 unicast in use without the capability.
        newly = (broken & (self.families | {IPV4_UNICAST})) - self._disabled
        self._disabled |= newly
        usable = self.families - self._disabled
        left_out = {_family(value) for value in values.values()} - usable - newly
        self._restart_hold(now)
        out.append(
            Received(
                update,
                mp_reach=parse_mp_reach(reach)
                if reach is not None and _family(reach) in usable
                else None,
                mp_unreach=parse_mp_unreach(unreach)
                if unreach is not None and _family(unreach) in usable
                else None,
                disabled=tuple(sorted(newly)),
                ignored=tuple(sorted(left_out)),
                ipv4_usable=IPV4_UNICAST not in self._disabled,
                other_action=max(
                    (i.action for i in update.issues if i.action is not Action.AFI_SAFI_DISABLE),
                    default=Action.NONE,
                ),
                raw=raw,
            )
        )

    def _accept_open(self, opened: wire.Open, now: float, out: list[Output]) -> None:
        policy = wire.OpenPolicy(
            expected_peer_as=self.config.peer_as, min_hold_time=self.config.min_hold_time
        )
        self.peer_as = wire.validate_open(opened, policy)
        self.peer_open = opened
        self.families = frozenset({IPV4_UNICAST, IPV6_UNICAST} & _multiprotocol_families(opened))
        self._four_octet_as = wire.four_octet_as_capability(opened) is not None
        self.hold_time = min(self.config.hold_time, opened.hold_time)
        self._hold_deadline = None
        self._restart_hold(now)
        self._keepalive(now, out)
        self._to(State.OPEN_CONFIRM, out)

    def _restart_hold(self, now: float) -> None:
        # A negotiated Hold Time of zero runs no timers (RFC 4271 section 4.4).
        self._hold_deadline = now + self.hold_time if self.hold_time else None

    def _keepalive(self, now: float, out: list[Output]) -> None:
        out.append(Send(wire.encode(wire.Keepalive())))
        # One third of the Hold Time, never more often than once a second (RFC 4271 section 4.4).
        self._keepalive_deadline = now + max(1.0, self.hold_time / 3) if self.hold_time else None

    def _unexpected(self, message: wire.Message, out: list[Output]) -> None:
        self._fail(
            ErrorCode.FSM,
            _FSM_SUBCODE[self.state],
            b"",
            f"unexpected {type(message).__name__} in {self.state}",
            out,
        )

    def _fail(self, code: int, subcode: int, data: bytes, reason: str, out: list[Output]) -> None:
        notification = wire.Notification(code, subcode, data)
        # Data is cut so that the NOTIFICATION never exceeds 4096 octets, which a peer without
        # the Extended Message capability requires (RFC 8654 section 5).
        out.append(Send(wire.encode(wire.Notification(code, subcode, data[:4075]))))
        out.append(Down(reason, notification, sent=True))
        self._reset(State.IDLE, out)

    def _reset(self, new: State, out: list[Output]) -> None:
        out.append(Close())
        self._buffer.clear()
        self._hold_deadline = None
        self._keepalive_deadline = None
        self._four_octet_as = True
        self.peer_open = None
        self.peer_as = None
        self.hold_time = None
        self.families = frozenset()
        self._disabled.clear()
        if self.state is not new:
            self._to(new, out)

    def _to(self, new: State, out: list[Output]) -> None:
        out.append(StateChanged(self.state, new))
        self.state = new


def _family(value: bytes) -> Family:
    """The <AFI, SAFI> at the front of an MP attribute value of at least three octets."""
    return int.from_bytes(value[:2], "big"), value[2]


def _multiprotocol_families(opened: wire.Open) -> set[Family]:
    """The families the peer's Multiprotocol capabilities name (RFC 4760 section 8)."""
    found: set[Family] = set()
    for capability in opened.capabilities:
        if capability.code == MULTIPROTOCOL_CAPABILITY:
            if len(capability.value) != 4:
                # A recognized capability that is malformed (RFC 4271 section 6.2).
                raise BgpError(
                    ErrorCode.OPEN_MESSAGE,
                    OpenSubcode.UNSPECIFIC,
                    message="multiprotocol capability length is not 4",
                )
            # The third octet is Reserved and ignored by the receiver.
            found.add((int.from_bytes(capability.value[:2], "big"), capability.value[3]))
    return found
