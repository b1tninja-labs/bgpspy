"""WHOIS queries (RFC 3912) under a per-source politeness budget.

Protocol, from RFC 3912 section 2 read through rfclib: the client connects to TCP port 43, sends
a text request ended by ASCII CR then LF, and reads until the server closes the connection;
the close is the only end-of-response marker, since the text may itself hold CR and LF. The
protocol has no security and no character set (sections 4 and 5), so this module bounds what it
sends and what it accepts:

* a request is non-empty printable ASCII of at most :data:`MAX_NEEDLE` characters, so a caller
  cannot smuggle a second request in with a line break or a control character;
* the server must be allowed by the caller's :class:`SourcePolicy` before any connection: a host
  on its allow-list (empty by default), port 43 unless the caller lists others, and no IP
  literal unless the caller allows them, so a source string taken from a configuration or a
  registry record cannot aim the client at an internal address or another service;
* the response is read in chunks until the server closes, or ``max_bytes`` is exceeded
  (:class:`WhoisError`), or ``timeout`` seconds pass for connect and read together;
* the whole exchange runs inside one slot of a :class:`bgpspy.feeds.budget.Gate`, so the concurrency
  cap, spacing and jitter that the sibling project defines are the one implementation of
  politeness (owner decision, 2026-11-13). This project sets no default rate: the caller
  builds the gate from ``bgpspy.feeds.budget.policy``.

Policy: a response is decoded as UTF-8 and, when that fails, as Latin-1, which cannot fail; the
choice is recorded in :attr:`Response.encoding`. Lines that begin with ``%`` are the server's
own messages, not RPSL, and are returned in :attr:`Response.server_messages` instead of being
parsed. The remaining text goes through :func:`rpslkit.parser.parse_lenient`, so an object the
parser cannot read is an issue, never an exception, and the exact bytes stay in ``raw``.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .parser import ParseIssue, RpslObject, parse_lenient

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from bgpspy.feeds.budget import Gate

    OpenConnection = Callable[
        [str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]
    ]

__all__ = [
    "DEFAULT_PORT",
    "MAX_NEEDLE",
    "Response",
    "SourcePolicy",
    "SourceRefused",
    "WhoisError",
    "check_needle",
    "parse_source",
    "query",
    "whois_query",
]

DEFAULT_PORT = 43
MAX_NEEDLE = 1024
_CHUNK = 65_536


class WhoisError(OSError):
    """A WHOIS exchange failed: refused request, timeout, oversize response or I/O error."""


class SourceRefused(ValueError):  # noqa: N818 - a refusal, named for what the caller sees
    """The caller's :class:`SourcePolicy` does not allow this host or port; nothing was sent."""


@dataclass(frozen=True)
class SourcePolicy:
    """Which servers a query may reach: the caller's allow-list, checked before connecting.

    ``hosts`` are host names compared case-insensitively and without a trailing dot. The
    default is ``None``, no list: the project's documents name no server, and a policy that
    refused every host by default would break each caller, so naming the servers a caller
    trusts is the caller's choice and an empty set (``NO_HOSTS``) refuses all of them.
    ``ports`` defaults to 43, the WHOIS port (RFC 3912 section 2). An IP literal (an address,
    bracketed or not, or the shorthand numeric forms a resolver would still read as one) is
    refused unless ``allow_ip_literals`` is true; with a host list it must also be listed.
    """

    hosts: frozenset[str] | None = None
    ports: frozenset[int] = frozenset({DEFAULT_PORT})
    allow_ip_literals: bool = False

    def check(self, host: str, port: int) -> None:
        """Raise :class:`SourceRefused` unless ``host`` and ``port`` are allowed."""
        name = host.rstrip(".").lower()
        if not host.isascii() or not name:
            raise SourceRefused(f"not a host name: {host!r}")
        if _is_ip_literal(name) and not self.allow_ip_literals:
            raise SourceRefused(f"{host!r} is an IP literal and the policy refuses those")
        if self.hosts is not None and name not in {h.rstrip(".").lower() for h in self.hosts}:
            raise SourceRefused(f"{host!r} is not in the allow-list")
        if port not in self.ports:
            raise SourceRefused(f"port {port} is not allowed for {host!r}")


NO_HOSTS = SourcePolicy(
    hosts=frozenset()
)  # an allow-list with nothing in it: every host is refused
DEFAULT_SOURCES = (
    SourcePolicy()
)  # the default: any host name on port 43, no IP literal, no other port


def _is_ip_literal(name: str) -> bool:
    """True for an address, and for the numeric shorthands (``2130706433``, ``0x7f.1``,
    ``127.1``) that a resolver reads as one: a name whose last label is all digits or hex."""
    if ":" in name:
        return True
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        return True
    last = name.rsplit(".", 1)[-1]
    return last.isdigit() or last.startswith("0x")


@dataclass(frozen=True)
class Response:
    """What one server answered to one request.

    ``raw`` is every octet received. ``encoding`` is ``"utf-8"`` or ``"latin-1"``.
    ``server_messages`` are the ``%`` lines in order, without the ``%``. ``objects`` and
    ``issues`` come from the lenient RPSL parser over the remaining text.
    """

    source: str
    needle: str
    raw: bytes
    encoding: str
    text: str
    server_messages: tuple[str, ...]
    objects: tuple[RpslObject, ...]
    issues: tuple[ParseIssue, ...]


def parse_source(source: str) -> tuple[str, int]:
    """Split ``host`` or ``host:port`` into a host and a port; ``ValueError`` otherwise.

    A bare IPv6 literal must be bracketed, ``[2001:db8::1]:43``, as a port cannot follow it
    unambiguously otherwise.
    """
    if not source or not source.isascii() or any(c.isspace() or ord(c) < 0x20 for c in source):
        raise ValueError(f"not a WHOIS source: {source!r}")
    if source.startswith("["):
        host, bracket, rest = source[1:].partition("]")
        if not bracket or not host or (rest and not rest.startswith(":")):
            raise ValueError(f"not a WHOIS source: {source!r}")
        port_text = rest[1:]
    else:
        host, _, port_text = source.partition(":")
        if ":" in port_text or not host:
            raise ValueError(f"an IPv6 literal needs brackets: {source!r}")
    if not port_text:
        return host, DEFAULT_PORT
    if not port_text.isdigit() or not 0 < int(port_text) < 65_536:
        raise ValueError(f"not a TCP port: {port_text!r}")
    return host, int(port_text)


def check_needle(needle: str) -> str:
    """Return ``needle`` if it is a request this module will send (RFC 3912 section 2).

    Refuses an empty request, more than :data:`MAX_NEEDLE` characters, and anything but
    printable ASCII: a CR, an LF or a control character would end or split the request.
    """
    if not needle or len(needle) > MAX_NEEDLE:
        raise ValueError(f"a WHOIS request is 1 to {MAX_NEEDLE} characters")
    if not all(0x20 <= ord(c) <= 0x7E for c in needle):
        raise ValueError("a WHOIS request is printable ASCII: no line break, no control character")
    return needle


async def _exchange(
    host: str, port: int, request: bytes, max_bytes: int, open_connection: OpenConnection
) -> bytes:
    reader, writer = await open_connection(host, port)
    try:
        writer.write(request)
        await writer.drain()
        received = bytearray()
        while True:
            chunk = await reader.read(_CHUNK)
            if not chunk:
                return bytes(received)
            received += chunk
            if len(received) > max_bytes:
                raise WhoisError(f"response from {host}:{port} exceeds {max_bytes} octets")
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()


async def whois_query(
    host: str,
    port: int,
    needle: str,
    *,
    timeout: float = 30.0,
    max_bytes: int = 16 * 1024 * 1024,
    policy: SourcePolicy = DEFAULT_SOURCES,
    open_connection: OpenConnection = asyncio.open_connection,
) -> bytes:
    """Send one request and return the octets received until the server closes (RFC 3912 section 2).

    The request is ``needle`` plus CR LF. ``SourceRefused`` (a ``ValueError``) when ``policy``
    does not allow ``host`` and ``port``, before any connection; ``WhoisError`` for a
    connection error, a timeout, or a response over ``max_bytes``. No retry and no pacing
    happen here; :func:`query` adds the budget.
    """
    request = check_needle(needle).encode("ascii") + b"\r\n"
    if timeout <= 0 or max_bytes < 1:
        raise ValueError("timeout and max_bytes must be positive")
    policy.check(host, port)
    try:
        async with asyncio.timeout(timeout):
            return await _exchange(host, port, request, max_bytes, open_connection)
    except TimeoutError as error:
        raise WhoisError(f"no complete response from {host}:{port} within {timeout} s") from error
    except OSError as error:
        if isinstance(error, WhoisError):
            raise
        raise WhoisError(f"{host}:{port}: {error}") from error


def _decode(raw: bytes) -> tuple[str, str]:
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("latin-1"), "latin-1"


async def query(
    source: str,
    needle: str,
    gate: Gate,
    *,
    timeout: float = 30.0,
    max_bytes: int = 16 * 1024 * 1024,
    policy: SourcePolicy = DEFAULT_SOURCES,
    open_connection: OpenConnection = asyncio.open_connection,
) -> Response:
    """Ask the WHOIS server ``source`` (``host`` or ``host:port``) one question, politely.

    The exchange holds one slot of ``gate``, a :class:`bgpspy.feeds.budget.Gate`, so the caller's
    concurrency cap and spacing apply to every query through the same gate. The reply is
    returned with the server's ``%`` messages split off and the rest parsed as RPSL; see the
    module docstring for the policy. Behaviour defined by RFC 3912 section 2.
    """
    host, port = parse_source(source)
    policy.check(host, port)  # before the gate, so a refused source costs no slot
    async with gate.slot():
        raw = await whois_query(
            host,
            port,
            needle,
            timeout=timeout,
            max_bytes=max_bytes,
            policy=policy,
            open_connection=open_connection,
        )
    text, encoding = _decode(raw)
    messages: list[str] = []
    kept: list[str] = []
    for line in text.split("\n"):
        stripped = line.rstrip("\r")
        if stripped.startswith("%"):
            messages.append(stripped[1:].strip())
        else:
            kept.append(line)
    objects, issues = parse_lenient("\n".join(kept), source)
    return Response(
        source=source,
        needle=needle,
        raw=raw,
        encoding=encoding,
        text=text,
        server_messages=tuple(messages),
        objects=tuple(objects),
        issues=tuple(issues),
    )
