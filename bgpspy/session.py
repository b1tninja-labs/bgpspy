"""The receive-only BGP session as a sans-IO state machine (RFC 4271 section 8).

:class:`Session` opens no socket and reads no clock. The caller tells it what happened (the TCP
connection came up, octets arrived, octets left, time passed, the connection went away) and passes
the current time in seconds from any monotonic source. Every call returns the list of things to do, in order:
:class:`Send` these octets, :class:`Close` the connection, or one of the facts :class:`StateChanged`,
:class:`Received` and :class:`Down`. Message encoding and decoding belong to ``pathattr``.

The speaker is passive and receive-only: it waits for the peer to connect, never dials, and never
sends an UPDATE. So the Connect state, the ConnectRetryTimer, DelayOpen, peer oscillation damping
and connection collision detection (section 6.8) are not here; ROADMAP.md says which are owed.

IPv4 and IPv6 unicast are advertised (RFC 4760 section 8), and so is the Extended Message
capability (RFC 8654), which raises the receive limit to 65,535 octets for everything but OPEN and
KEEPALIVE. A consumer reads the routes from :attr:`Received.announced` and
:attr:`Received.withdrawn`, not from the UPDATE, and drops every route of a family named in
:attr:`Received.disabled`. With a local Role configured, the OTC ingress procedure of RFC 9234
section 5 is applied: a route leak is not announced but withdrawn, and listed in
:attr:`Received.leaked`.

Where the RFC leaves room, or this differs from it:

* an AS_SET or AS_CONFED_SET makes the UPDATE treat-as-withdraw (RFC 9774 section 3);
* the state after :meth:`Session.start` is Active (ManualStart with passive TCP establishment);
* one connection is tracked, so a second OPEN on it is answered as an unexpected message;
* an UPDATE whose RFC 7606 verdict is AFI/SAFI disable disables that family for the rest of the
  session and keeps the session up (RFC 4760 section 7 allows ending it instead); it ends the
  session, with Optional Attribute Error, only when the family cannot be read or an overrunning
  length leaves an MP attribute unframed (RFC 7606 section 3 (j));
* routes in an MP attribute for a family that both ends did not advertise are not reported
  (RFC 5492 section 3); the Withdrawn Routes and NLRI fields are IPv4 unicast whatever was
  advertised (RFC 4271 section 4.3);
* the BGP Identifier follows RFC 6286: any non-zero value, unique only against an internal peer;
* a Shutdown Communication (RFC 9003) is sent with at most 128 octets, the peer's support for more
  being unknowable (section 3);
* without a local Role there is no OTC procedure (RFC 9234 section 4.2); the egress procedure of
  section 5 has nothing to act on, and confederations are not supported;
* routes with a semantically incorrect next hop (RFC 4271 section 6.3) are not announced, and are
  reported as withdrawn because they replaced any earlier route (section 9). The NLRI field is
  judged by NEXT_HOP and the MP_REACH_NLRI routes by its next hop, to which RFC 4760 section 3
  gives the rules of NEXT_HOP. The receiver's address is checked against what the session was
  told: the connection's local address and ``SessionConfig.interfaces``, for both addresses of a
  32-octet next hop (RFC 2545 section 3). The shared-subnet condition is checked only for an
  external peer whose address was given, when ``interfaces`` has a subnet of the next hop's
  address family, which says the peer is one IP hop away. It is met by either address being the
  peer's; else the first address is judged, unless it is IPv6 link-local, which no document here
  gives a test for, and a link-local subnet of ours says nothing about a global address. Whether
  a next hop has the form RFC 2545 asks for is not checked;
* every ROUTE-REFRESH is ignored in Established: the capability is not advertised and there is
  nothing to re-advertise (RFC 2918 section 4);
* after a NOTIFICATION Unsupported Optional Parameter the next connection's OPEN has no
  Capabilities parameter (RFC 5492 section 3). A passive speaker cannot make that connection: it
  waits for the peer's, and whoever builds the next Session hands on :attr:`Session.omit_capabilities`.
  With a Role configured the parameter stays, as RFC 9234 section 4.1 says it MUST;
* the Send Hold Timer (RFC 9687) restarts only when the caller reports, with
  :meth:`Session.transmitted`, that what it was given to send has gone. A caller that never does
  loses the session when the timer runs out.
"""

from __future__ import annotations

import contextlib
import enum
import ipaddress
import random
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import NamedTuple

from pathattr import message as wire
from pathattr import roles
from pathattr.aspath import SegmentType, encode_as_path, has_as_set, parse_as_path
from pathattr.attribute import Action, Aggregator, AttrType, RawAttribute, decode_attributes
from pathattr.errors import BgpError, ErrorCode, OpenSubcode, UpdateSubcode
from pathattr.limits import EXTENDED_MESSAGE_LENGTH, MAX_MESSAGE_LENGTH
from pathattr.nlri import MpReach, MpUnreach, Prefix, parse_mp_reach, parse_mp_unreach, parse_nlri

__all__ = [
    "IPV4_UNICAST",
    "IPV6_UNICAST",
    "LARGE_HOLD_TIME",
    "AsInformation",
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
CEASE_MAXIMUM_PREFIXES = 1  # RFC 4486 section 3
CEASE_ADMINISTRATIVE_SHUTDOWN = 2  # RFC 4486 section 3
CEASE_ADMINISTRATIVE_RESET = 4  # RFC 4486 section 3
SEND_HOLD_TIMER_EXPIRED = 8  # Error Code, RFC 9687 section 9; subcode 0, no data (section 6)
MIN_SEND_HOLD_TIME = 480.0  # RFC 9687 section 6, the default is this or twice the Hold Time
# RFC 9003 section 3: SHOULD NOT be longer unless the peer is known to support RFC 9003.
MAX_SENT_COMMUNICATION = 128
MARKER_AND_LENGTH = 19
UPDATE_TYPE = 2  # RFC 4271 section 4.1
# Stands in for the peer's BGP Identifier while pathattr applies the other OPEN checks.
_ANY_UNICAST = ipaddress.IPv4Address("192.0.2.1")

Family = tuple[int, int]  # <AFI, SAFI>
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPV4_UNICAST: Family = (1, 1)
IPV6_UNICAST: Family = (2, 1)
MULTIPROTOCOL_CAPABILITY = 1  # RFC 4760 section 8
EXTENDED_MESSAGE_CAPABILITY = 6  # RFC 8654 section 3
_MP_ATTRIBUTES = (AttrType.MP_REACH_NLRI, AttrType.MP_UNREACH_NLRI)
_AS_ATTRIBUTES = (
    AttrType.AS_PATH,
    AttrType.AS4_PATH,
    AttrType.AGGREGATOR,
    AttrType.AS4_AGGREGATOR,
)
_CONFED = (SegmentType.AS_CONFED_SEQUENCE, SegmentType.AS_CONFED_SET)
_RECOGNIZED = frozenset(int(code) for code in AttrType)
CEASE_CONNECTION_REJECTED = 5  # RFC 4486 section 3


def _jitter() -> float:
    # RFC 4271 section 10: spread the timers; nothing here needs to be unpredictable.
    return random.uniform(0.75, 1.0)  # noqa: S311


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
    seconds (RFC 4271 section 4.2). ``bgp_id`` is any non-zero value (RFC 6286 section 2.1).

    ``role`` is the local AS's BGP Role towards the peer (RFC 9234 section 4), None for no Role;
    it needs ``peer_as``, another AS than ``local_as``. ``strict_role`` refuses a peer that sends
    no Role (section 4.2). ``max_prefixes`` bounds the prefixes the peer may have announced at
    once in each address family, route leaks included (RFC 4271 section 6.7), None for no bound.
    ``shutdown_communication`` goes with the Cease that :meth:`Session.stop` sends (RFC 9003).
    ``send_hold_time`` is the SendHoldTime of RFC 9687: None for its default, the greater of 8
    minutes and twice the negotiated Hold Time; 0 for no Send Hold Timer; else more than
    ``hold_time`` (section 4.4).

    With ``extended_message`` False the capability is not
    advertised and a message over 4096 octets is refused (RFC 8654 section 5).

    ``interfaces`` are this speaker's IPv4 and IPv6 addresses, with prefix lengths, on the
    subnets it shares with a peer one IP hop away: give them only for such a peer. They are what
    the next hop checks of RFC 4271 section 6.3 know beside the addresses of the connection. Give
    every shared subnet of a family you give one of: a next hop outside them is ignored.
    """

    local_as: int
    bgp_id: ipaddress.IPv4Address
    peer_as: int | None = None
    hold_time: int = 90
    min_hold_time: int = 3
    extended_message: bool = True
    role: roles.Role | None = None
    strict_role: bool = False
    max_prefixes: int | None = None
    shutdown_communication: str = ""
    interfaces: tuple[ipaddress.IPv4Interface | ipaddress.IPv6Interface, ...] = ()
    send_hold_time: int | None = None

    def __post_init__(self) -> None:
        for name, value in (("local_as", self.local_as), ("peer_as", self.peer_as)):
            # AS 0 is refused (RFC 7607 section 2).
            if value is not None and not 0 < value <= 0xFFFFFFFF:
                raise ValueError(f"{name} must be from 1 to 4294967295")
        if self.hold_time != 0 and not 3 <= self.hold_time <= 0xFFFF:
            raise ValueError("hold_time must be 0 or from 3 to 65535 seconds")
        if int(self.bgp_id) == 0:
            raise ValueError("bgp_id must be non-zero")  # RFC 6286 section 2.1
        if self.role is not None and self.peer_as in (None, self.local_as):
            raise ValueError("a role must be for an external peer: set peer_as, unlike local_as")
        if self.strict_role and self.role is None:
            raise ValueError("strict_role must be used with a role")
        if self.max_prefixes is not None and not 0 < self.max_prefixes <= 0xFFFFFFFF:
            raise ValueError("max_prefixes must be from 1 to 4294967295")
        _encode_communication(self.shutdown_communication)
        # None and 0 are the two values that need not exceed the Hold Time.
        if self.send_hold_time and self.send_hold_time <= self.hold_time:
            raise ValueError("send_hold_time must be 0 or more than hold_time")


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


class AsInformation(NamedTuple):
    """The AS path information of an UPDATE (RFC 6793 section 4.2.3).

    ``as_path`` is an AS_PATH value, None without one, and ``four_octet_as`` the width of the AS
    numbers in it. ``aggregator`` is the aggregating node, None when the UPDATE names none.
    """

    as_path: bytes | None
    four_octet_as: bool
    aggregator: Aggregator | None


@dataclass(frozen=True, slots=True)
class Received:
    """An UPDATE from the peer, with what this session makes of it.

    Read routes from :attr:`announced` and :attr:`withdrawn`: they cover the MP attributes,
    apply treat-as-withdraw, leave out families that are disabled or were never negotiated and
    do not announce a route leak (:attr:`leaked`).
    ``update`` is the message as ``pathattr`` decoded it and ``raw`` as it arrived, which RFC 7606
    section 6 wants logged when an attribute is malformed. ``four_octet_as`` is the width of the AS
    numbers in its AS_PATH as received (RFC 6793 section 4); :attr:`as_information` is the path to
    use.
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
    four_octet_as: bool = True
    otc: int | None = None
    """The OTC of the routes this UPDATE announces, after the RFC 9234 section 5 ingress
    procedure: as received, or the peer's AS where step 3 adds it. A consumer that keeps the route
    keeps this with it. None when there is none, and when no route is left to carry it."""
    leak: str = ""
    """Why the routes this UPDATE announces are a route leak, empty when they are not."""
    faults: tuple[str, ...] = ()
    """What this session found wrong with the UPDATE, for the log."""
    next_hop_fault: str | None = None
    """Why the NEXT_HOP is semantically incorrect (RFC 4271 section 6.3), None when it is not."""
    mp_next_hop_fault: str | None = None
    """The same for the next hop of MP_REACH_NLRI, which covers the routes of that attribute."""

    @property
    def nlri(self) -> tuple[Prefix, ...]:
        """Every prefix of the UPDATE that can be read, used or not (RFC 7606 section 6)."""
        return _nlri_involved(self.update)

    @property
    def as_information(self) -> AsInformation:
        """AS_PATH and aggregator, rebuilt for a peer with two-octet AS numbers.

        ``as_path`` is the value as received unless AS4_PATH takes part (RFC 6793 section 4.2.3);
        the rebuilt path is written with four-octet numbers.
        """
        attributes = [a for a in self.update.attributes if a.type_code in _AS_ATTRIBUTES]
        raw = next((a.value for a in attributes if a.type_code == AttrType.AS_PATH), None)
        decoded = decode_attributes(attributes, four_octet_as=self.four_octet_as)
        if self.four_octet_as:
            return AsInformation(raw, True, decoded.aggregator)
        # An AGGREGATOR naming an AS other than AS_TRANS, beside AS4_AGGREGATOR, means an OLD
        # speaker aggregated: AS4_AGGREGATOR and AS4_PATH are ignored.
        if (
            decoded.aggregator is not None
            and decoded.as4_aggregator is not None
            and decoded.aggregator.asn != AS_TRANS
        ):
            return AsInformation(raw, False, decoded.aggregator)
        path = decoded.effective_as_path
        if decoded.as4_path is None or path is None:
            return AsInformation(raw, False, decoded.effective_aggregator)
        return AsInformation(encode_as_path(path, True), True, decoded.effective_aggregator)

    @property
    def action(self) -> Action:
        """The RFC 7606 approach for the routes still in use, AFI/SAFI disable set aside."""
        return self.update.action if self.other_action is None else self.other_action

    @property
    def announced(self) -> tuple[Prefix, ...]:
        if self.action >= Action.TREAT_AS_WITHDRAW or self.leak:
            return ()
        return self._reachable(checked=True)

    @property
    def next_hop_ignored(self) -> tuple[Prefix, ...]:
        """The prefixes left out of :attr:`announced` because of :attr:`next_hop_fault` or
        :attr:`mp_next_hop_fault`."""
        if self.action >= Action.TREAT_AS_WITHDRAW:
            return ()
        # A prefix also carried with a next hop that stands is not ignored.
        usable = prefix_keys(self._reachable(checked=True))
        return tuple(p for p in self._reachable() if prefix_key(p) not in usable)

    @property
    def unexpected(self) -> tuple[Prefix, ...]:
        """Multicast prefixes in the announcement, ignored (RFC 4271 section 6.3)."""
        return tuple(p for p in self._carried() if p.is_multicast)

    @property
    def withdrawn(self) -> tuple[Prefix, ...]:
        found: list[Prefix] = list(self.update.withdrawn) if self.ipv4_usable else []
        if self.mp_unreach is not None:
            found += [entry.prefix for entry in self.mp_unreach.nlri or ()]
        # A prefix in both is treated as announced only (RFC 4271 section 4.3).
        ignored = self.next_hop_ignored
        dropped = prefix_keys(self.announced) | prefix_keys(ignored)
        found = [p for p in found if prefix_key(p) not in dropped]
        # An ignored route still replaced the one before it (RFC 4271 section 9).
        found += ignored
        # RFC 7606 section 2: treat-as-withdraw turns every route the UPDATE announces into one.
        # A leaked route is ineligible (RFC 9234 section 5) and still replaces the one the peer
        # sent before for that prefix, so that one is withdrawn too.
        if self.action >= Action.TREAT_AS_WITHDRAW:
            found += self._reachable()
        found += self.leaked
        return tuple(found)

    @property
    def treated_as_withdrawn(self) -> tuple[Prefix, ...]:
        """The announced prefixes that :attr:`withdrawn` ends with under treat-as-withdraw."""
        return self._reachable() if self.action >= Action.TREAT_AS_WITHDRAW else ()

    @property
    def leaked(self) -> tuple[Prefix, ...]:
        """The announced prefixes that :attr:`withdrawn` ends with as route leaks, for
        :attr:`leak`. They are ineligible (RFC 9234 section 5): never use them as routes."""
        if not self.leak:
            return ()
        return self._reachable(checked=True)

    def _reachable(self, *, checked: bool = False) -> tuple[Prefix, ...]:
        return tuple(p for p in self._carried(checked=checked) if not p.is_multicast)

    def _carried(self, *, checked: bool = False) -> tuple[Prefix, ...]:
        """The prefixes of the announcement; ``checked`` leaves out those whose next hop fails."""
        found: list[Prefix] = []
        if self.ipv4_usable and not (checked and self.next_hop_fault is not None):
            found += self.update.nlri
        if self.mp_reach is not None and not (checked and self.mp_next_hop_fault is not None):
            found += [entry.prefix for entry in self.mp_reach.nlri or ()]
        return tuple(found)


@dataclass(frozen=True, slots=True)
class Down:
    """Why a connection ended. ``sent`` is True when the NOTIFICATION was ours.

    ``communication`` is the peer's Shutdown Communication (RFC 9003), untrusted text.
    ``communication_error`` says why one could not be read; ``peer_data`` then holds the Data
    field as received, none of it interpreted (sections 2 and 4).

    When a malformed UPDATE ended the session, ``update_raw`` is the whole message and ``nlri``
    the prefixes that could be read from it (RFC 7606 section 6).
    """

    reason: str
    notification: wire.Notification | None = None
    sent: bool = False
    communication: str | None = None
    communication_error: str | None = None
    peer_data: bytes = b""
    update_raw: bytes = b""
    nlri: tuple[Prefix, ...] = ()


Output = Send | Close | StateChanged | Received | Down


def _encode_communication(text: str) -> bytes:
    """The Data field that carries ``text`` (RFC 9003 section 2); empty for an empty string."""
    octets = text.encode("utf-8")  # a lone surrogate is a UnicodeEncodeError, a ValueError
    if len(octets) > MAX_SENT_COMMUNICATION:
        raise ValueError("shutdown communication must be at most 128 octets of UTF-8")
    return bytes([len(octets)]) + octets if octets else b""


def _read_communication(notification: wire.Notification) -> tuple[str | None, str | None]:
    """The peer's Shutdown Communication, or why it is unreadable; never both."""
    data = notification.data
    if (
        notification.code != ErrorCode.CEASE
        or notification.subcode not in (CEASE_ADMINISTRATIVE_SHUTDOWN, CEASE_ADMINISTRATIVE_RESET)
        or not data
    ):
        return None, None
    if data[0] != len(data) - 1:
        return None, f"length {data[0]} does not match the {len(data) - 1} octets that follow"
    try:
        return data[1:].decode("utf-8") or None, None
    except UnicodeDecodeError:
        return None, "invalid UTF-8"


def _peer_down(reason: str, notification: wire.Notification) -> Down:
    text, error = _read_communication(notification)
    return Down(
        reason,
        notification,
        communication=text,
        communication_error=error,
        peer_data=notification.data if error else b"",
    )


class Session:
    """One passive, receive-only BGP session. See the module docstring."""

    def __init__(
        self,
        config: SessionConfig,
        *,
        jitter: Callable[[], float] = _jitter,
        omit_capabilities: bool = False,
    ) -> None:
        self.config = config
        self.omit_capabilities = omit_capabilities
        """True when the next OPEN is to carry no Capabilities parameter (RFC 5492 section 3).

        The peer's rejection sets it and :meth:`connected` uses it up. It outlives the
        connection, so hand it to the Session that serves the peer's next one.
        """
        self._capable = True  # whether this connection's OPEN carried capabilities
        self._jitter = jitter
        self.state = State.IDLE
        self.peer_open: wire.Open | None = None
        self.peer_as: int | None = None
        self.hold_time: int | None = None
        """The negotiated Hold Time in seconds, None before the peer's OPEN was accepted."""
        self.families: frozenset[Family] = frozenset()
        """The families whose MP capability both ends advertised (RFC 4760 section 8)."""
        self._disabled: set[Family] = set()
        self._max_length = MAX_MESSAGE_LENGTH
        self._buffer = bytearray()
        self._hold_deadline: float | None = None
        self._keepalive_deadline: float | None = None
        self._send_hold_deadline: float | None = None
        self._four_octet_as = True
        # The addresses of the connection, where the caller gave them.
        self._local_address: IPAddress | None = None
        self._peer_address: IPAddress | None = None
        # The prefixes the peer has announced, per family; kept only under max_prefixes.
        self._accepted: dict[Family, set[bytes]] = {}

    def start(self) -> list[Output]:
        """ManualStart with passive TCP establishment: Idle to Active. Ignored elsewhere."""
        out: list[Output] = []
        if self.state is State.IDLE:
            self._to(State.ACTIVE, out)
        return out

    def connected(
        self,
        now: float,
        *,
        local_address: IPAddress | None = None,
        peer_address: IPAddress | None = None,
    ) -> list[Output]:
        """The peer's TCP connection is up: send OPEN. Ignored outside Active.

        The two addresses are those of the connection. Without them the NEXT_HOP checks of
        RFC 4271 section 6.3 that need them are not made. An IPv6 zone identifier is dropped.
        """
        out: list[Output] = []
        if self.state is not State.ACTIVE:
            return out
        self._local_address = _on_the_wire(local_address)
        self._peer_address = _on_the_wire(peer_address)
        self._capable = not self.omit_capabilities
        self.omit_capabilities = False
        # RFC 8654 sections 4 and 6: what was advertised decides what is accepted, whatever
        # the peer advertises.
        extended = self._capable and self.config.extended_message
        self._max_length = EXTENDED_MESSAGE_LENGTH if extended else MAX_MESSAGE_LENGTH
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
            raw = b""
            try:
                header = wire.decode_header(
                    bytes(self._buffer[:MARKER_AND_LENGTH]), max_length=self._max_length
                )
                if len(self._buffer) < header.length:
                    break
                raw = bytes(self._buffer[: header.length])
                del self._buffer[: header.length]
                # RFC 4271 section 8.2.2: before Established an UPDATE, well formed or not,
                # is an unexpected message.
                if header.type == UPDATE_TYPE and self.state is not State.ESTABLISHED:
                    self._unexpected(wire.Update(), out)
                    continue
                message = wire.decode(
                    raw,
                    max_length=self._max_length,
                    four_octet_as=self._four_octet_as,
                    internal=self.peer_as == self.config.local_as,
                )
                self._handle(message, raw, now, out)
            except BgpError as error:
                # An UPDATE that cannot be read is logged whole (RFC 7606 section 6).
                update = raw if raw[18:19] == bytes([UPDATE_TYPE]) else b""
                self._fail(error.code, error.subcode, error.data, str(error), out, raw=update)
        return out

    def transmitted(self, now: float) -> None:
        """Every :class:`Send` so far has left for the peer: restart the Send Hold Timer.

        Call it only when the octets are really on their way, not merely buffered: a peer that
        stops reading is found by their not leaving (RFC 9687 section 4.3).
        """
        if self.state is State.ESTABLISHED:
            self._restart_send_hold(now)

    def tick(self, now: float) -> list[Output]:
        """Run whichever timers have expired at ``now``."""
        out: list[Output] = []
        if self._hold_deadline is not None and now >= self._hold_deadline:
            self._fail(ErrorCode.HOLD_TIMER_EXPIRED, 0, b"", "hold timer expired", out)
        elif self._send_hold_deadline is not None and now >= self._send_hold_deadline:
            # The NOTIFICATION is optional and the close is not (RFC 9687 section 5).
            self._fail(SEND_HOLD_TIMER_EXPIRED, 0, b"", "send hold timer expired", out)
        elif self._keepalive_deadline is not None and now >= self._keepalive_deadline:
            self._keepalive(now, out)
        return out

    def next_deadline(self) -> float | None:
        """When :meth:`tick` next has something to do, or None while no timer runs."""
        timers = (self._hold_deadline, self._keepalive_deadline, self._send_hold_deadline)
        running = [t for t in timers if t is not None]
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

    def stop(self, communication: str | None = None) -> list[Output]:
        """ManualStop: Cease (RFC 4486, Administrative Shutdown) if a connection is up, then Idle.

        ``communication`` goes with the Cease (RFC 9003), by default the configured one. One
        over 128 octets of UTF-8 raises ``ValueError`` and nothing changes.
        """
        if communication is None:
            communication = self.config.shutdown_communication
        data = _encode_communication(communication)
        out: list[Output] = []
        if self.state in _FSM_SUBCODE:
            self._fail(ErrorCode.CEASE, CEASE_ADMINISTRATIVE_SHUTDOWN, data, "stopped", out)
        elif self.state is State.ACTIVE:
            self._reset(State.IDLE, out)
        return out

    def _open(self) -> wire.Open:
        local_as = self.config.local_as
        my_as = local_as if local_as <= 0xFFFF else AS_TRANS  # RFC 6793 section 4.2.1
        hold_time, bgp_id = self.config.hold_time, self.config.bgp_id
        if not self._capable:
            return wire.Open(version=4, my_as=my_as, hold_time=hold_time, bgp_id=bgp_id)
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
        if self.config.role is not None:
            capabilities.append(roles.role_capability(self.config.role))
        # All in one Capabilities parameter (RFC 5492 section 4).
        parameter = wire.OptionalParameter(
            wire.CAPABILITIES_PARAMETER,
            b"".join(bytes([c.code, len(c.value)]) + c.value for c in capabilities),
        )
        return wire.Open(
            version=4,
            my_as=my_as,
            hold_time=hold_time,
            bgp_id=bgp_id,
            parameters=(parameter,),
        )

    def _handle(self, message: wire.Message, raw: bytes, now: float, out: list[Output]) -> None:
        state = self.state
        if isinstance(message, wire.Notification):
            self._note_rejection(message)
            version_error = (
                message.code == ErrorCode.OPEN_MESSAGE
                and message.subcode == OpenSubcode.UNSUPPORTED_VERSION_NUMBER
            )
            if state is State.OPEN_SENT and not version_error:
                # RFC 4271 section 8.2.2: event 25 in OpenSent is answered with an FSM Error.
                self._unexpected(message, out)
                return
            out.append(_peer_down("NOTIFICATION received", message))
            self._reset(State.IDLE, out)
        elif isinstance(message, wire.Open) and state is State.OPEN_SENT:
            self._accept_open(message, now, out)
        elif isinstance(message, wire.Open) and state is State.OPEN_CONFIRM:
            # A fault in it is reported as itself (RFC 4271 section 8.2.2, events 21 and 22).
            self._check_open(message)
            self._unexpected(message, out)
        elif isinstance(message, wire.Keepalive) and state is not State.OPEN_SENT:
            self._restart_hold(now)
            if state is State.OPEN_CONFIRM:
                self._to(State.ESTABLISHED, out)
                self._restart_send_hold(now)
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
            self._fail(
                ErrorCode.UPDATE_MESSAGE,
                subcode,
                b"",
                reasons,
                out,
                raw=raw,
                nlri=_nlri_involved(update),
            )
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
                raw=raw,
                nlri=_nlri_involved(update),
            )
            return
        for attribute in update.attributes:
            # Not optional means well-known (RFC 4271 section 6.3).
            if not attribute.optional and attribute.type_code not in _RECOGNIZED:
                self._fail(
                    ErrorCode.UPDATE_MESSAGE,
                    UpdateSubcode.UNRECOGNIZED_WELL_KNOWN_ATTRIBUTE,
                    _attribute_octets(attribute),
                    f"unrecognized well-known attribute {attribute.type_code}",
                    out,
                    raw=raw,
                    nlri=_nlri_involved(update),
                )
                return
        values = {a.type_code: a.value for a in update.attributes if a.type_code in _MP_ATTRIBUTES}
        reach = values.get(AttrType.MP_REACH_NLRI)
        unreach = values.get(AttrType.MP_UNREACH_NLRI)
        # An IPv6 next hop for IPv4 NLRI needs the RFC 8950 capability, which is not advertised,
        # so for IPv4 only 4 octets are what is expected (RFC 7606 section 7.11).
        faults = [issue.reason for issue in update.issues]
        if (
            reach is not None
            and _family(reach) == IPV4_UNICAST
            and len(reach) > 3
            and reach[3] != 4
        ):
            broken.add(IPV4_UNICAST)
            faults.append("MP_REACH_NLRI next hop for IPv4 is not 4 octets")
        if not self._four_octet_as and _as4_flags_wrong(update):
            flags_wrong = True
            faults.append("AS4 attribute with wrong flags (RFC 7606 section 3 (c))")
        else:
            flags_wrong = False
        as_set = _has_set(update, self._four_octet_as)
        if as_set:
            faults.append("AS_SET or AS_CONFED_SET in the AS path (RFC 9774 section 3)")
        if not self._four_octet_as and _as4_path_has_confed(update):
            faults.append("confederation segments in AS4_PATH discarded (RFC 6793 section 6)")
        # The Withdrawn Routes and NLRI fields make IPv4 unicast in use without the capability.
        newly = (broken & (self.families | {IPV4_UNICAST})) - self._disabled
        self._disabled |= newly
        usable = self.families - self._disabled
        left_out = {_family(value) for value in values.values()} - usable - newly
        mp_reach = parse_mp_reach(reach) if reach is not None and _family(reach) in usable else None
        next_hop_fault = self._nlri_next_hop_fault(update)
        mp_next_hop_fault = None
        # Without NLRI there is no route for the next hop to be wrong for.
        if mp_reach is not None and mp_reach.nlri:
            mp_next_hop_fault = self._next_hop_fault("MP_REACH_NLRI next hop", mp_reach.next_hops)
        faults += [f for f in (next_hop_fault, mp_next_hop_fault) if f is not None]
        self._restart_hold(now)
        received = Received(
            update,
            mp_reach=mp_reach,
            mp_unreach=parse_mp_unreach(unreach)
            if unreach is not None and _family(unreach) in usable
            else None,
            disabled=tuple(sorted(newly)),
            ignored=tuple(sorted(left_out)),
            ipv4_usable=IPV4_UNICAST not in self._disabled,
            other_action=max(
                (i.action for i in update.issues if i.action is not Action.AFI_SAFI_DISABLE),
                default=Action.NONE,
            )
            if not (as_set or flags_wrong)
            else Action.TREAT_AS_WITHDRAW,
            raw=raw,
            four_octet_as=self._four_octet_as,
            faults=tuple(faults),
            next_hop_fault=next_hop_fault,
            mp_next_hop_fault=mp_next_hop_fault,
        )
        if received.announced:
            received = self._otc_ingress(received)
        for family in newly:
            self._accepted.pop(family, None)
        if self._within_limit(received, out):
            out.append(received)

    def _otc_ingress(self, received: Received) -> Received:
        """RFC 9234 section 5 on the routes announced; they are all IPv4 or IPv6 unicast."""
        # pathattr keeps the first of repeated attributes, and a length other than 4 has already
        # made the UPDATE treat-as-withdraw.
        attributes = received.update.attributes
        value = next((a.value for a in attributes if a.type_code == AttrType.OTC), None)
        otc = None if value is None else roles.decode_otc(value)
        if self.config.role is None or self.peer_as is None:
            return replace(received, otc=otc)
        # The local Role decides, whether or not the peer sent one (section 4.2).
        remote = roles.expected_remote_role(self.config.role)
        verdict = roles.otc_ingress(remote, self.peer_as, otc)
        if verdict.ineligible:
            return replace(received, otc=otc, leak=verdict.reason)
        return replace(received, otc=otc if verdict.add_otc is None else verdict.add_otc)

    def _nlri_next_hop_fault(self, update: wire.Update) -> str | None:
        """Why the NEXT_HOP for the NLRI field is semantically incorrect, None if it is not."""
        value = next((a.value for a in update.attributes if a.type_code == AttrType.NEXT_HOP), b"")
        # RFC 4760 section 3: NEXT_HOP means nothing without the NLRI field. A wrong length has
        # its own verdict (RFC 7606 section 7.3).
        if not update.nlri or len(value) != 4:
            return None
        return self._next_hop_fault("NEXT_HOP", (ipaddress.IPv4Address(value),))

    def _next_hop_fault(self, name: str, next_hops: tuple[IPAddress, ...]) -> str | None:
        """Why a next hop is semantically incorrect (RFC 4271 section 6.3).

        ``next_hops`` is one address, or the global and link-local ones of RFC 2545 section 3.
        None also when what the session knows does not show it to be incorrect.
        """
        interfaces = self.config.interfaces
        ours = {i.ip.packed for i in interfaces}
        if self._local_address is not None:
            ours.add(self._local_address.packed)
        for address in next_hops:
            if address.packed in ours:
                return f"{name} {address} is an address of the receiving speaker (RFC 4271 6.3)"
        # The second rule is for an external peer one IP hop away, which giving interfaces says.
        if (
            self.peer_as == self.config.local_as
            or self._peer_address is None
            or self._peer_address in next_hops
        ):
            return None
        next_hop = next_hops[0]
        # A link-local address names no subnet to compare.
        if isinstance(next_hop, ipaddress.IPv6Address) and next_hop.is_link_local:
            return None
        shared = [
            i.network
            for i in interfaces
            if i.version == next_hop.version and not (i.version == 6 and i.is_link_local)
        ]
        if not shared or any(next_hop in network for network in shared):
            return None
        return (
            f"{name} {next_hop} is neither the peer's address nor on a shared subnet (RFC 4271 6.3)"
        )

    def _check_open(self, opened: wire.Open) -> None:
        """Judge an OPEN, raising what is wrong with it, and note the peer's AS."""
        policy = wire.OpenPolicy(
            expected_peer_as=self.config.peer_as, min_hold_time=self.config.min_hold_time
        )
        # RFC 6286 section 2.2 replaces the host-address rule of RFC 4271 section 6.2, which
        # validate_open still applies, so the Identifier is judged here.
        self.peer_as = wire.validate_open(replace(opened, bgp_id=_ANY_UNICAST), policy)
        self._check_identifier(opened.bgp_id)
        self._check_role(opened)

    def _accept_open(self, opened: wire.Open, now: float, out: list[Output]) -> None:
        self._check_open(opened)
        families = _multiprotocol_families(opened)
        self.peer_open = opened
        # A capability is in use only when both ends advertised it (RFC 5492 section 3).
        ours = {IPV4_UNICAST, IPV6_UNICAST} if self._capable else set()
        self.families = frozenset(ours & families)
        self._four_octet_as = self._capable and wire.four_octet_as_capability(opened) is not None
        self.hold_time = min(self.config.hold_time, opened.hold_time)
        self._hold_deadline = None
        self._restart_hold(now)
        self._keepalive(now, out)
        self._to(State.OPEN_CONFIRM, out)

    def _check_identifier(self, bgp_id: ipaddress.IPv4Address) -> None:
        internal = self.peer_as == self.config.local_as
        if int(bgp_id) == 0 or (internal and bgp_id == self.config.bgp_id):
            raise BgpError(
                ErrorCode.OPEN_MESSAGE,
                OpenSubcode.BAD_BGP_IDENTIFIER,
                message=f"unacceptable BGP Identifier {bgp_id}",
            )

    def _check_role(self, opened: wire.Open) -> None:
        if self.peer_as == self.config.local_as:
            return  # Roles are for eBGP sessions (RFC 9234 section 4)
        if self.config.role is not None:
            remote = roles.role_from_open(opened)
            roles.check_roles(self.config.role, remote, strict=self.config.strict_role)
        elif len({c.value for c in opened.capabilities if c.code == roles.ROLE_CAPABILITY}) > 1:
            # RFC 9234 section 4.2: differing Roles are refused, with a local Role or without.
            raise BgpError(
                ErrorCode.OPEN_MESSAGE,
                OpenSubcode.ROLE_MISMATCH,
                message="multiple BGP Role capabilities with different values",
            )

    def _within_limit(self, received: Received, out: list[Output]) -> bool:
        """Count the peer's prefixes; end the session when a family passes max_prefixes."""
        limit = self.config.max_prefixes
        if limit is None:
            return True
        # Withdrawals first, so a prefix in both stays announced (RFC 4271 section 4.3).
        for prefix in received.withdrawn:
            self._accepted.get(_unicast(prefix), set()).discard(prefix_key(prefix))
        # A leaked route is ineligible but was received, so it counts against the bound.
        for prefix in received.announced + received.leaked:
            self._accepted.setdefault(_unicast(prefix), set()).add(prefix_key(prefix))
        for (afi, safi), prefixes in self._accepted.items():
            if len(prefixes) > limit:
                # RFC 4486 section 4: the Data field is AFI, SAFI and the upper bound.
                data = afi.to_bytes(2, "big") + bytes([safi]) + limit.to_bytes(4, "big")
                reason = "; ".join(
                    (f"more than {limit} prefixes of AFI {afi} SAFI {safi}", *received.faults)
                )
                # The UPDATE is not delivered, so a malformed one is logged from here.
                self._fail(
                    ErrorCode.CEASE,
                    CEASE_MAXIMUM_PREFIXES,
                    data,
                    reason,
                    out,
                    raw=received.raw if received.faults else b"",
                    nlri=received.nlri if received.faults else (),
                )
                return False
        return True

    def _note_rejection(self, notification: wire.Notification) -> None:
        """RFC 5492 section 3: remember that the peer refused our Capabilities parameter.

        Only an answer to our OPEN says so, which an Established session is past. A configured
        Role has to be advertised (RFC 9234 section 4.1), so then the parameter stays.
        """
        if (
            self.state in (State.OPEN_SENT, State.OPEN_CONFIRM)
            and notification.code == ErrorCode.OPEN_MESSAGE
            and notification.subcode == OpenSubcode.UNSUPPORTED_OPTIONAL_PARAMETER
            and self._capable
            and self.config.role is None
        ):
            self.omit_capabilities = True

    def _restart_send_hold(self, now: float) -> None:
        # Stopped when either time is zero (RFC 9687 section 4.3).
        send_hold: float | None = self.config.send_hold_time
        if send_hold is None:
            send_hold = max(MIN_SEND_HOLD_TIME, 2 * (self.hold_time or 0))
        self._send_hold_deadline = now + send_hold if send_hold and self.hold_time else None

    def _restart_hold(self, now: float) -> None:
        # A negotiated Hold Time of zero runs no timers (RFC 4271 section 4.4).
        self._hold_deadline = now + self.hold_time if self.hold_time else None

    def _keepalive(self, now: float, out: list[Output]) -> None:
        out.append(Send(wire.encode(wire.Keepalive())))
        # One third of the Hold Time, never more often than once a second (RFC 4271 section 4.4).
        self._keepalive_deadline = (
            now + max(1.0, self.hold_time / 3 * self._jitter()) if self.hold_time else None
        )

    def _unexpected(self, message: wire.Message, out: list[Output]) -> None:
        heard = None
        reason = f"unexpected {type(message).__name__} in {self.state}"
        if isinstance(message, wire.Notification):
            heard = _peer_down("", message)  # a Cease in OpenSent may still say why
            if self.omit_capabilities:  # the Down is ours, so say what the peer's was
                reason += "; the peer rejected the Capabilities parameter"
        self._fail(ErrorCode.FSM, _FSM_SUBCODE[self.state], b"", reason, out, heard)

    def _fail(
        self,
        code: int,
        subcode: int,
        data: bytes,
        reason: str,
        out: list[Output],
        heard: Down | None = None,
        *,
        raw: bytes = b"",
        nlri: tuple[Prefix, ...] = (),
    ) -> None:
        notification = wire.Notification(code, subcode, data)
        # Data is cut so that the NOTIFICATION never exceeds 4096 octets, which a peer without
        # the Extended Message capability requires (RFC 8654 section 5).
        out.append(Send(wire.encode(wire.Notification(code, subcode, data[:4075]))))
        down = Down(reason, notification, sent=True, update_raw=raw, nlri=nlri)
        if heard is not None:
            down = replace(
                down,
                communication=heard.communication,
                communication_error=heard.communication_error,
                peer_data=heard.peer_data,
            )
        out.append(down)
        self._reset(State.IDLE, out)

    def _reset(self, new: State, out: list[Output]) -> None:
        out.append(Close())
        self._buffer.clear()
        self._hold_deadline = None
        self._keepalive_deadline = None
        self._send_hold_deadline = None
        self._four_octet_as = True
        self._local_address = None
        self._peer_address = None
        self._accepted.clear()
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


def _attribute_octets(attribute: RawAttribute) -> bytes:
    """The attribute as type, length and value, which a NOTIFICATION's Data field carries."""
    width = 2 if attribute.flags & 0x10 else 1  # the Extended Length bit (RFC 4271 section 4.3)
    length = len(attribute.value).to_bytes(width, "big")
    return bytes([attribute.flags, attribute.type_code]) + length + attribute.value


def _has_set(update: wire.Update, four_octet_as: bool) -> bool:
    """An AS_SET or AS_CONFED_SET in AS_PATH or AS4_PATH (RFC 9774 section 3).

    AS4_PATH between four-octet speakers is discarded unread (RFC 6793 section 4.1).
    """
    for attribute in update.attributes:
        if attribute.type_code == AttrType.AS_PATH:
            width = four_octet_as
        elif attribute.type_code == AttrType.AS4_PATH and not four_octet_as:
            width = True
        else:
            continue
        # A path that cannot be read has its own RFC 7606 verdict already.
        with contextlib.suppress(BgpError):
            if has_as_set(parse_as_path(attribute.value, width)):
                return True
    return False


def prefix_key(prefix: Prefix) -> bytes:
    """``prefix`` as a set member a peer cannot make collide.

    An ``ipaddress`` network hashes to a value the sender of the prefix can predict, so a set of
    them can be made to take quadratic time; the hash of ``bytes`` is keyed per process.
    """
    return prefix.network_address.packed + bytes([prefix.prefixlen])


def prefix_keys(prefixes: tuple[Prefix, ...]) -> set[bytes]:
    return {prefix_key(p) for p in prefixes}


def _as4_flags_wrong(update: wire.Update) -> bool:
    """AS4_PATH and AS4_AGGREGATOR are optional transitive (RFC 6793 section 3)."""
    return any(
        a.type_code in (AttrType.AS4_PATH, AttrType.AS4_AGGREGATOR)
        and not (a.optional and a.transitive)
        for a in update.attributes
    )


def _as4_path_has_confed(update: wire.Update) -> bool:
    for attribute in update.attributes:
        if attribute.type_code == AttrType.AS4_PATH:
            with contextlib.suppress(BgpError):
                return any(s.type in _CONFED for s in parse_as_path(attribute.value, True))
    return False


def _nlri_involved(update: wire.Update) -> tuple[Prefix, ...]:
    """Every prefix of ``update`` that can be read, whatever is done with it.

    For the log of RFC 7606 section 6: discarded attributes and families not in use count too.
    """
    found: list[Prefix] = [*update.withdrawn, *update.nlri]
    attributes = [*update.attributes, *(i.attribute for i in update.issues if i.attribute)]
    for attribute in attributes:
        value = attribute.value
        if attribute.type_code not in _MP_ATTRIBUTES or len(value) < 4:
            continue
        # MP_REACH_NLRI has a next hop and a Reserved octet before its NLRI (RFC 4760 section 3).
        start = 5 + value[3] if attribute.type_code == AttrType.MP_REACH_NLRI else 3
        with contextlib.suppress(BgpError, ValueError):
            found += [e.prefix for e in parse_nlri(value[start:], *_family(value), False)]
    return tuple(dict.fromkeys(found))


def _on_the_wire(address: IPAddress | None) -> IPAddress | None:
    """A socket's address as a next hop would write it.

    The IPv4 address inside an IPv4-mapped IPv6 one, and an IPv6 address without its zone.
    """
    if isinstance(address, ipaddress.IPv6Address):
        return address.ipv4_mapped or ipaddress.IPv6Address(address.packed)
    return address


def _unicast(prefix: Prefix) -> Family:
    return IPV4_UNICAST if prefix.version == 4 else IPV6_UNICAST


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
