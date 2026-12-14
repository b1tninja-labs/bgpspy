"""The receive-only BGP session as a sans-IO state machine (RFC 4271 section 8).

:class:`Session` opens no socket and reads no clock. The caller tells it what happened (the TCP
connection came up, octets arrived, time passed, the connection went away) and passes the current
time in seconds from any monotonic source. Every call returns the list of things to do, in order:
:class:`Send` these octets, :class:`Close` the connection, or one of the facts :class:`StateChanged`,
:class:`Received` and :class:`Down`. Message encoding and decoding belong to ``pathattr``.

The speaker is passive and receive-only: it waits for the peer to connect, never dials, and never
sends an UPDATE. So the Connect state, the ConnectRetryTimer, DelayOpen, peer oscillation damping
and connection collision detection (section 6.8) are not here; ROADMAP.md says which are owed.

Where the RFC leaves room, or this differs from it:

* the state after :meth:`Session.start` is Active (ManualStart with passive TCP establishment);
* one connection is tracked, so a second OPEN on it is answered as an unexpected message;
* an UPDATE whose RFC 7606 verdict is AFI/SAFI disable ends the session, because disabling one
  family is not implemented; treat-as-withdraw and attribute discard are delivered to the caller;
* a ROUTE-REFRESH is ignored in Established, the capability not being advertised (RFC 2918
  section 4).
"""

from __future__ import annotations

import enum
import ipaddress
from dataclasses import dataclass

from pathattr import message as wire
from pathattr.attribute import Action
from pathattr.errors import BgpError, ErrorCode, OpenSubcode, UpdateSubcode

__all__ = [
    "LARGE_HOLD_TIME",
    "Close",
    "Down",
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
    seconds (RFC 4271 section 4.2).
    """

    local_as: int
    bgp_id: ipaddress.IPv4Address
    peer_as: int | None = None
    hold_time: int = 90
    min_hold_time: int = 3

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
    """An UPDATE from the peer. Check ``update.action`` before believing its announcements.

    ``four_octet_as`` is the width of the AS numbers in its AS_PATH (RFC 6793 section 4).
    """

    update: wire.Update
    four_octet_as: bool = True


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
                header = wire.decode_header(bytes(self._buffer[:MARKER_AND_LENGTH]))
                if len(self._buffer) < header.length:
                    break
                raw = bytes(self._buffer[: header.length])
                del self._buffer[: header.length]
                message = wire.decode(
                    raw,
                    four_octet_as=self._four_octet_as,
                    internal=self.peer_as == self.config.local_as,
                )
                self._handle(message, now, out)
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
        four_octet = wire.Capability(wire.FOUR_OCTET_AS_CAPABILITY, local_as.to_bytes(4, "big"))
        parameter = wire.OptionalParameter(
            wire.CAPABILITIES_PARAMETER,
            bytes([four_octet.code, len(four_octet.value)]) + four_octet.value,
        )
        return wire.Open(
            version=4,
            my_as=local_as if local_as <= 0xFFFF else AS_TRANS,
            hold_time=self.config.hold_time,
            bgp_id=self.config.bgp_id,
            parameters=(parameter,),
        )

    def _handle(self, message: wire.Message, now: float, out: list[Output]) -> None:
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
            if message.action >= Action.AFI_SAFI_DISABLE:
                self._fail(
                    ErrorCode.UPDATE_MESSAGE,
                    UpdateSubcode.UNSPECIFIC,
                    b"",
                    "; ".join(issue.reason for issue in message.issues),
                    out,
                )
                return
            self._restart_hold(now)
            out.append(Received(message, self._four_octet_as))
        elif isinstance(message, wire.RouteRefresh) and state is State.ESTABLISHED:
            return
        else:
            self._unexpected(message, out)

    def _accept_open(self, opened: wire.Open, now: float, out: list[Output]) -> None:
        policy = wire.OpenPolicy(
            expected_peer_as=self.config.peer_as, min_hold_time=self.config.min_hold_time
        )
        self.peer_as = wire.validate_open(opened, policy)
        self.peer_open = opened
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
        # A NOTIFICATION is itself limited to 4096 octets, so oversized Data is cut.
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
        if self.state is not new:
            self._to(new, out)

    def _to(self, new: State, out: list[Output]) -> None:
        out.append(StateChanged(self.state, new))
        self.state = new
