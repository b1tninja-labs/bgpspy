"""WHOIS client against a local TCP server (RFC 3912 section 2, read through rfclib 2026-11-13).

The server is an asyncio listener on 127.0.0.1 with an ephemeral port: it checks that the request
ends in CR LF and that the client sends nothing else, then answers and closes, which is the
only end-of-response marker RFC 3912 defines. The budget is ``bgpspy.feeds.budget`` from the sibling
project, driven with an injected clock and sleep so no test waits.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest

from bgpspy.feeds.budget import Gate, policy
from bgpspy.irr.client import (
    MAX_NEEDLE,
    NO_HOSTS,
    SourcePolicy,
    SourceRefused,
    WhoisError,
    check_needle,
    parse_source,
    query,
    whois_query,
)


def budget(max_concurrent: int = 4, interval: float = 0.0):
    return policy(
        max_concurrent,
        timedelta(0),
        min_interval=timedelta(seconds=interval),
        retry_base=timedelta(seconds=1),
        retry_max=timedelta(seconds=8),
    )


class Server:
    """A whois server stub: records requests, answers with ``reply`` and closes."""

    def __init__(self, reply: bytes = b"", *, hang: bool = False, delay: float = 0.0) -> None:
        self.reply = reply
        self.hang = hang
        self.delay = delay
        self.requests: list[bytes] = []
        self.active = 0
        self.peak = 0
        self._server: asyncio.Server | None = None
        self._release = asyncio.Event()
        self.port = 0

    async def __aenter__(self) -> Server:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc) -> None:
        assert self._server is not None
        self._release.set()
        self._server.close()
        await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            self.requests.append(await reader.readuntil(b"\r\n"))
            if self.hang:
                await self._release.wait()
                return
            if self.delay:
                await asyncio.sleep(self.delay)
            writer.write(self.reply)
            await writer.drain()
        finally:
            self.active -= 1
            writer.close()

    @property
    def source(self) -> str:
        return f"127.0.0.1:{self.port}"

    @property
    def policy(self) -> SourcePolicy:
        return local(self.port)


def local(port: int) -> SourcePolicy:
    """The caller's allowance for the loopback test server: that one host and that one port."""
    return SourcePolicy(
        hosts=frozenset({"127.0.0.1"}), ports=frozenset({port}), allow_ip_literals=True
    )


ROUTE = b"route:   192.0.2.0/24\norigin:  AS64500\nsource:  TEST\n"


async def test_request_is_the_needle_then_cr_lf_and_the_reply_is_read_to_close():
    async with Server(ROUTE) as server:
        raw = await whois_query(
            "127.0.0.1", server.port, "-r -T route 192.0.2.0/24", policy=server.policy
        )
    assert server.requests == [b"-r -T route 192.0.2.0/24\r\n"]
    assert raw == ROUTE


async def test_reply_holding_cr_and_lf_is_read_whole_not_to_the_first_line():
    reply = b"line one\r\nline two\r\n\r\nline three\r\n"
    async with Server(reply) as server:
        assert await whois_query("127.0.0.1", server.port, "x", policy=server.policy) == reply


async def test_query_splits_server_messages_and_parses_objects():
    reply = (
        b"% This is the TEST database\n% second line\n\n"
        + ROUTE
        + b"\nas-set: as-foo\nmembers: AS1, AS2\n"
    )
    async with Server(reply) as server:
        result = await query(server.source, "192.0.2.0/24", Gate(budget()), policy=server.policy)
    assert result.server_messages == ("This is the TEST database", "second line")
    assert [o.cls for o in result.objects] == ["route", "as-set"]
    assert result.objects[0].source == server.source
    assert result.raw == reply
    assert result.encoding == "utf-8"
    assert not result.issues


async def test_non_utf8_reply_falls_back_to_latin_1_and_is_reported():
    reply = b"person: Ren\xe9 Dupont\nnic-hdl: RD1-TEST\n"
    async with Server(reply) as server:
        result = await query(server.source, "RD1-TEST", Gate(budget()), policy=server.policy)
    assert result.encoding == "latin-1"
    assert "René" in result.text
    assert result.issues  # RPSL is ASCII only; the parser reports it, the raw octets stay


async def test_empty_reply_is_an_empty_response_not_an_error():
    async with Server(b"") as server:
        result = await query(server.source, "nothing", Gate(budget()), policy=server.policy)
    assert result.objects == ()
    assert result.raw == b""


async def test_oversize_reply_is_refused():
    async with Server(b"x" * 100_000) as server:
        with pytest.raises(WhoisError, match="exceeds"):
            await whois_query("127.0.0.1", server.port, "x", max_bytes=1000, policy=server.policy)


async def test_server_that_never_closes_times_out():
    async with Server(hang=True) as server:
        with pytest.raises(WhoisError, match="within"):
            await whois_query("127.0.0.1", server.port, "x", timeout=0.2, policy=server.policy)


async def test_refused_connection_is_a_whois_error():
    async with Server() as server:
        port = server.port
    with pytest.raises(WhoisError):
        await whois_query("127.0.0.1", port, "x", timeout=2, policy=local(port))


@pytest.mark.parametrize(
    "needle", ["", "a\r\nb", "a\nb", "a\x00b", "café", "x" * (MAX_NEEDLE + 1), "\t"]
)
async def test_needle_that_could_split_the_request_is_refused_before_connecting(needle):
    async def never(host, port):
        raise AssertionError("connected")

    with pytest.raises(ValueError, match=r"\w"):
        await whois_query("127.0.0.1", 1, needle, open_connection=never)
    with pytest.raises(ValueError, match=r"\w"):
        check_needle(needle)


def test_check_needle_accepts_printable_ascii_flags_and_all():
    assert check_needle("-i origin AS64500") == "-i origin AS64500"
    assert check_needle("x" * MAX_NEEDLE)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("whois.example.net", ("whois.example.net", 43)),
        ("whois.example.net:4343", ("whois.example.net", 4343)),
        ("[2001:db8::1]", ("2001:db8::1", 43)),
        ("[2001:db8::1]:43", ("2001:db8::1", 43)),
        ("127.0.0.1:1", ("127.0.0.1", 1)),
    ],
)
def test_parse_source(source, expected):
    assert parse_source(source) == expected


@pytest.mark.parametrize(
    "source",
    ["", "host:0", "host:65536", "host:abc", "2001:db8::1", "[2001:db8::1", "[]:43", "a b", ":43"],
)
def test_parse_source_refuses(source):
    with pytest.raises(ValueError, match=r"\w"):
        parse_source(source)


async def test_rate_policy_concurrency_cap_holds_across_queries():
    async with Server(ROUTE, delay=0.05) as server:
        gate = Gate(budget(max_concurrent=2))
        results = await asyncio.gather(
            *(query(server.source, f"q{i}", gate, policy=server.policy) for i in range(6))
        )
    assert len(results) == 6
    assert server.peak <= 2
    assert server.peak == 2  # and the cap is used, not merely respected


async def test_rate_policy_spacing_is_taken_from_the_gate_not_this_module():
    sleeps: list[float] = []
    now = [0.0]

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    gate = Gate(budget(max_concurrent=1, interval=5.0), clock=lambda: now[0], sleep=fake_sleep)
    async with Server(ROUTE) as server:
        await query(server.source, "a", gate, policy=server.policy)
        await query(server.source, "b", gate, policy=server.policy)
    assert sleeps == [5.0]


async def test_slot_is_released_when_the_query_fails():
    gate = Gate(budget(max_concurrent=1))
    async with Server(hang=True) as server:
        with pytest.raises(WhoisError):
            await query(server.source, "x", gate, timeout=0.1, policy=server.policy)
    async with Server(ROUTE) as server:
        result = await asyncio.wait_for(query(server.source, "x", gate, policy=server.policy), 5)
    assert result.objects


class FakeWriter:
    def __init__(self) -> None:
        self.sent = b""

    def write(self, data: bytes) -> None:
        self.sent += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        return None

    async def wait_closed(self) -> None:
        return None


class FakeSocket:
    """An ``open_connection`` that records where it was asked to connect and answers ``ok``."""

    def __init__(self) -> None:
        self.opened: list[tuple[str, int]] = []
        self.writer = FakeWriter()

    async def __call__(self, host: str, port: int):
        self.opened.append((host, port))
        reader = asyncio.StreamReader()
        reader.feed_data(b"ok\n")
        reader.feed_eof()
        return reader, self.writer


NAMED = SourcePolicy(hosts=frozenset({"whois.example.net"}))


async def test_the_default_policy_has_no_host_list_and_still_refuses_literals_and_other_ports():
    """No project document names a WHOIS server, so by default any host name on port 43 is reached (the behaviour
    before the policy existed); a caller who wants an allow-list passes one. An IP literal and another port are
    still refused unless the caller allows them, because a source taken from data must not aim a query at an address."""
    sock = FakeSocket()
    assert await whois_query("whois.example.net", 43, "x", open_connection=sock) == b"ok\n"
    assert sock.opened == [("whois.example.net", 43)]
    for host, port in (("192.0.2.1", 43), ("whois.example.net", 4343)):
        with pytest.raises(SourceRefused):
            await whois_query(host, port, "x", open_connection=sock)
    assert sock.opened == [("whois.example.net", 43)]


async def test_an_empty_host_list_refuses_every_host_before_connecting():
    sock = FakeSocket()
    with pytest.raises(SourceRefused, match="not in the allow-list"):
        await whois_query("whois.example.net", 43, "x", policy=NO_HOSTS, open_connection=sock)
    assert sock.opened == []


async def test_a_listed_host_on_port_43_is_reached_case_and_trailing_dot_aside():
    sock = FakeSocket()
    raw = await whois_query("WHOIS.Example.NET.", 43, "x", policy=NAMED, open_connection=sock)
    assert raw == b"ok\n"
    assert sock.opened == [("WHOIS.Example.NET.", 43)]
    assert sock.writer.sent == b"x\r\n"


@pytest.mark.parametrize("host", ["evil.example.org", "whois.example.net.evil.org", "example.net"])
async def test_an_unlisted_host_is_refused_before_connecting(host):
    sock = FakeSocket()
    with pytest.raises(SourceRefused):
        await whois_query(host, 43, "x", policy=NAMED, open_connection=sock)
    assert sock.opened == []


@pytest.mark.parametrize("port", [22, 80, 4343, 65535])
async def test_a_port_other_than_43_is_refused_unless_the_caller_allows_it(port):
    sock = FakeSocket()
    with pytest.raises(SourceRefused, match="port"):
        await whois_query("whois.example.net", port, "x", policy=NAMED, open_connection=sock)
    assert sock.opened == []
    allowed = SourcePolicy(hosts=NAMED.hosts, ports=frozenset({43, port}))
    await whois_query("whois.example.net", port, "x", policy=allowed, open_connection=sock)
    assert sock.opened == [("whois.example.net", port)]


@pytest.mark.parametrize(
    "host",
    ["192.0.2.1", "2001:db8::1", "::1", "2130706433", "0x7f.1", "127.1", "192.0.2.1."],
)
async def test_an_ip_literal_is_refused_even_when_listed_unless_the_caller_allows_literals(host):
    sock = FakeSocket()
    listed = SourcePolicy(hosts=frozenset({host.rstrip(".")}))
    with pytest.raises(SourceRefused, match="IP literal"):
        await whois_query(host, 43, "x", policy=listed, open_connection=sock)
    assert sock.opened == []
    permissive = SourcePolicy(hosts=listed.hosts, allow_ip_literals=True)
    await whois_query(host, 43, "x", policy=permissive, open_connection=sock)
    assert len(sock.opened) == 1


async def test_query_applies_the_policy_to_the_parsed_source():
    sock = FakeSocket()
    gate = Gate(budget())
    with pytest.raises(SourceRefused):
        await query("whois.example.net:4343", "x", gate, policy=NAMED, open_connection=sock)
    with pytest.raises(SourceRefused):
        await query("[2001:db8::1]", "x", gate, policy=NAMED, open_connection=sock)
    assert sock.opened == []
    result = await query("whois.example.net", "x", gate, policy=NAMED, open_connection=sock)
    assert result.raw == b"ok\n"
