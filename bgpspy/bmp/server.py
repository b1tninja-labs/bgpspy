"""the asyncio collector with per connection state.

``serve`` is the listener: it accepts sessions as the passive party of RFC 7854 section 3.2 and
passes each framed message to a sink, under the limits below.

The per-connection rules that need no socket are here and are pure: :class:`Connection` frames
the byte stream under :class:`Limits` and keeps the session lifecycle of RFC 7854 section 3.3,
and :class:`Admission` is the per-address concurrency and rate policy a listener applies before
it creates a :class:`Connection`. Those limits are this library's policy: RFC 7854 section 3.2
states the shape of them for the router that accepts connections ("SHOULD restrict the number of
simultaneous connections ... from a given IP address", default 1, and "MUST also restrict the
rate", suggested 2 per minute), and the collector applies the same shape to its own listener.

RFC 7854 section 11 says implementations "SHOULD require manual configuration of the monitored and
monitoring devices" and that without a mutually authenticating transport an attacker "could
masquerade as the monitored router". :class:`Admission` therefore takes an optional ``allow`` list
of addresses and networks: an address outside it is refused before any state is kept for it. The
default, no list, admits any address within the rate limits, which is the unconfigured behaviour
and not a recommendation; a listener that is reachable from outside its operator's networks sets it.
"""

from __future__ import annotations

import asyncio
import collections
import inspect
import ipaddress
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .header import (
    COMMON_HEADER_LENGTH,
    MAX_MESSAGE_LENGTH,
    PER_PEER_HEADER_LENGTH,
    BmpError,
    CommonHeader,
    MsgType,
    decode_common,
)

if TYPE_CHECKING:
    from typing import Any

    Sink = Callable[[str, CommonHeader, bytes], Any]  # may return an awaitable

__all__ = [
    "Admission",
    "Connection",
    "LimitError",
    "Limits",
    "serve",
]

_PEER_SCOPED = (MsgType.ROUTE_MONITORING, MsgType.STATISTICS_REPORT, MsgType.ROUTE_MIRRORING)


class LimitError(BmpError):
    """A connection broke a limit or the session lifecycle. ``limit`` names which one."""

    def __init__(self, limit: str, message: str) -> None:
        super().__init__(message)
        self.limit = limit


@dataclass(frozen=True, slots=True)
class Limits:
    """The bounds one connection and one listener work within (library policy, see the module
    docstring). ``max_message_length`` caps the length field of a common header, ``max_peers`` the
    number of peers a connection holds Peer Up for at once, ``max_per_address`` the simultaneous
    connections from one address, ``max_connections`` per ``rate_window`` seconds the
    connection rate from one address, and ``max_tracked_addresses`` the number of addresses whose
    recent connections :class:`Admission` remembers (policy: when more are in the window the
    least recently admitted are forgotten, which costs an attacker who owns that many addresses
    nothing they did not already have, and never refuses a router; the default of 16,384 is
    about 14 MB at the measured 855 bytes per address with one admission recorded, 2026-11-14,
    and a deployment behind an allow-list needs far fewer)."""

    max_message_length: int = MAX_MESSAGE_LENGTH
    max_peers: int = 4096
    max_per_address: int = 1
    max_connections: int = 2
    rate_window: float = 60.0
    max_tracked_addresses: int = 16_384


@dataclass(slots=True)
class Connection:
    """One BMP session as seen by the monitoring station, with no socket (RFC 7854 section 3.3).

    :meth:`feed` takes the bytes read from the connection and returns the complete messages they
    finish, as ``(CommonHeader, body)``. Unrecognised message types are returned, not raised
    (section 4.1: an implementation MUST ignore them) but only after Initiation. The router "MUST
    begin by sending an Initiation message" (section 3.3), so a first message of any other type
    raises :class:`LimitError` with ``limit="initiation-first"``. A length field over
    ``max_message_length`` raises it with ``limit="message-length"`` before any body is
    buffered, and a Peer Up that would make more than ``max_peers`` peers raises
    ``limit="peers"``. After a Termination message (type 5) or any error the connection is closed
    and further bytes raise ``limit="closed"``; the caller drops the TCP session.
    """

    limits: Limits = field(default_factory=Limits)
    initiated: bool = False
    closed: bool = False
    peers: set[bytes] = field(default_factory=set)
    _buffer: bytearray = field(default_factory=bytearray)

    def feed(self, data: bytes) -> list[tuple[CommonHeader, bytes]]:
        if self.closed:
            raise LimitError("closed", "the connection is closed")
        self._buffer += data
        found: list[tuple[CommonHeader, bytes]] = []
        try:
            while len(self._buffer) >= COMMON_HEADER_LENGTH:
                try:
                    header = decode_common(
                        bytes(self._buffer[:COMMON_HEADER_LENGTH]),
                        max_length=self.limits.max_message_length,
                    )
                except BmpError as error:
                    if "exceeds the limit" in str(error):
                        raise LimitError("message-length", str(error)) from error
                    raise
                if len(self._buffer) < header.length:
                    break
                body = bytes(self._buffer[COMMON_HEADER_LENGTH : header.length])
                del self._buffer[: header.length]
                self._track(header, body)
                found.append((header, body))
                if self.closed:
                    break
        except BmpError:
            self.closed = True
            raise
        return found

    def _track(self, header: CommonHeader, body: bytes) -> None:
        kind = header.known_type
        if not self.initiated:
            if kind is not MsgType.INITIATION:
                raise LimitError("initiation-first", "the first message is not an Initiation")
            self.initiated = True
        if kind is MsgType.TERMINATION:
            self.closed = True
        elif kind in (MsgType.PEER_UP, MsgType.PEER_DOWN):
            if len(body) < PER_PEER_HEADER_LENGTH:
                raise BmpError("Peer Up or Peer Down shorter than a per-peer header")
            # identity: peer type, distinguisher and address; flags, AS, BGP ID and time vary
            key = body[0:1] + body[2:26]
            if kind is MsgType.PEER_DOWN:
                self.peers.discard(key)
            elif key not in self.peers:
                if len(self.peers) >= self.limits.max_peers:
                    raise LimitError("peers", f"more than {self.limits.max_peers} peers")
                self.peers.add(key)


@dataclass(slots=True)
class Admission:
    """Per-address admission for a listener, a pure function of the clock the caller reads.

    :meth:`admit` returns True and records the connection, or False when that address already
    holds ``max_per_address`` connections or has made ``max_connections`` in the last
    ``rate_window`` seconds (a refused attempt does not count). :meth:`release` ends one.

    ``allow``, when given, is a collection of addresses and networks in text form ("192.0.2.0/24",
    "2001:db8::1"); an address outside it, or one that is no address, is refused and nothing is
    remembered for it. An empty collection admits nobody. A malformed entry, or a network with
    host bits set, raises ``ValueError`` at construction. An IPv4 peer seen through a dual-stack
    socket as ``::ffff:a.b.c.d`` is matched as ``a.b.c.d``.

    Memory is bounded two ways: an address whose last admission is older than ``rate_window`` is
    forgotten, and at most ``limits.max_tracked_addresses`` addresses are remembered at once.
    Addresses are kept in the order of their last admission, so both are amortised constant time.
    The open-connection count is separate and is dropped by :meth:`release`.
    """

    limits: Limits = field(default_factory=Limits)
    allow: Iterable[str] | None = None
    _open: dict[str, int] = field(default_factory=dict)
    _recent: dict[str, collections.deque[float]] = field(default_factory=dict)
    _networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] | None = field(
        init=False, default=None, repr=False
    )

    def __post_init__(self) -> None:
        if self.allow is not None:
            self._networks = tuple(ipaddress.ip_network(entry) for entry in self.allow)

    def _permitted(self, address: str) -> bool:
        if self._networks is None:
            return True
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return any(ip in network for network in self._networks)

    def admit(self, address: str, now: float) -> bool:
        if not self._permitted(address):
            return False
        window = self.limits.rate_window
        while (
            self._recent
        ):  # oldest last admission first: stop at the first address still in the window
            oldest = next(iter(self._recent))
            if now - self._recent[oldest][-1] < window:
                break
            del self._recent[oldest]
        known = self._recent.get(address)
        recent = collections.deque() if known is None else known
        while recent and now - recent[0] >= window:
            recent.popleft()
        if self._open.get(address, 0) >= self.limits.max_per_address or (
            len(recent) >= self.limits.max_connections
        ):
            if known is not None and not recent:
                del self._recent[address]
            return False  # a refusal is not an admission: it keeps no state and moves nothing
        if known is not None:
            del self._recent[address]  # re-added below, at the end: the order is last admission
        recent.append(now)
        self._recent[address] = recent
        while len(self._recent) > self.limits.max_tracked_addresses:
            del self._recent[next(iter(self._recent))]
        self._open[address] = self._open.get(address, 0) + 1
        return True

    def release(self, address: str) -> None:
        count = self._open.get(address, 0)
        if count <= 1:
            self._open.pop(address, None)
        else:
            self._open[address] = count - 1


_READ_SIZE = 65536


async def serve(
    host: str,
    port: int,
    sink: Sink,
    *,
    limits: Limits | None = None,
    admission: Admission | None = None,
    on_listening: Callable[[int], object] | None = None,
    idle_timeout: float | None = None,
    on_timeout: Callable[[str], object] | None = None,
) -> None:
    """Listen for BMP sessions as the passive party and hand each message to ``sink`` (RFC 7854
    section 3.2). Runs until cancelled.

    ``sink(address, header, body)`` is called, and awaited if it returns an awaitable, for every
    message of every session in arrival order, where ``address`` is the text of the router's
    address. Nothing is ever written to a router ("No BMP message is ever sent from the monitoring
    station"). A connection is closed, and the sink hears nothing further from it, when
    ``admission`` refuses its address, when it breaks a limit or the session lifecycle of section
    3.3 (a :class:`LimitError`), when a message cannot be decoded, after a Termination message,
    and when the router closes it. The address is released from ``admission`` in every case. An
    exception from the sink propagates to that connection's handler, which closes it; the
    listener goes on. ``on_listening``, if given, is called with the bound port once the socket
    accepts connections, which is how a caller that passed port 0 learns the port.

    ``idle_timeout``, in seconds, is off by default (``None``): a session may stay silent for as
    long as it likes. RFC 7854 defines no keepalive and no idle limit, and a monitored router whose
    peers are not changing has nothing to send (section 3.3 leaves periodic Stats Reports to its
    configuration), so a quiet session is legitimate; set this only when you know how often your
    routers send, or accept that a healthy one may be dropped. When set, a connection from which no
    octet arrives for that long is closed and released from ``admission``, and ``on_timeout``, if
    given, is then called with the address (and awaited if it returns an awaitable). The clock runs
    only while waiting to read, so time spent in ``sink`` does not count, and any octet restarts it:
    it bounds silence, not how long a message or a session may take. A router that reconnects is
    subject to the rate limit of ``admission`` like any other. A value that is not greater than zero
    raises ``ValueError``.
    """
    if idle_timeout is not None and not idle_timeout > 0:
        raise ValueError("idle_timeout must be greater than zero, or None for no timeout")
    policy = limits if limits is not None else Limits()
    gate = admission if admission is not None else Admission(policy)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peername = writer.get_extra_info("peername")
        address = str(peername[0]) if peername else ""
        if not gate.admit(address, asyncio.get_running_loop().time()):
            writer.close()
            return
        connection = Connection(policy)
        idle = False
        try:
            while not connection.closed:
                try:
                    async with asyncio.timeout(idle_timeout) as deadline:
                        data = await reader.read(_READ_SIZE)
                except TimeoutError:
                    if not deadline.expired():
                        raise  # the socket's own timeout, not ours
                    idle = True
                    break
                if not data:
                    break
                for header, body in connection.feed(data):
                    outcome = sink(address, header, body)
                    if inspect.isawaitable(outcome):
                        await outcome
        except (BmpError, OSError):
            pass  # a refusal or a reset ends this session; the sink hears nothing more from it
        finally:
            gate.release(address)
            writer.close()
        if idle and on_timeout is not None:
            outcome = on_timeout(address)
            if inspect.isawaitable(outcome):
                await outcome

    server = await asyncio.start_server(handle, host, port)
    async with server:
        if on_listening is not None:
            on_listening(server.sockets[0].getsockname()[1])
        await server.serve_forever()
