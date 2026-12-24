"""Route object matching and origin resolution against RFC 2622 sections 4 and 5.3 and RFC 4012 section 3.

Vectors: the Figure 8 route objects and the RFC 4012 section 3 ``route6`` example, read through
rfclib on 2026-12-23. No test opens a socket.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Iterable

import pytest

from bgpspy.irr.client import SourceRefused, WhoisError
from bgpspy.irr.objects import matches_prefix, route_view
from bgpspy.irr.parser import RpslObject, parse
from bgpspy.irr.resolve import ObjectSource, Origins, RouteSource, origins

FIGURE_8 = """route: 128.9.0.0/16
origin: AS226

route: 128.99.0.0/16
origin: AS226

route: 128.8.0.0/16
origin: AS1

route: 128.8.0.0/16
origin: AS2
"""
ROUTE6 = "route6:   2001:0DB8::/32\norigin:   AS65001\n"


def read(text: str) -> list[RpslObject]:
    return parse(text, "test")


def one(text: str) -> RpslObject:
    (obj,) = read(text)
    return obj


def resolve(prefix: str, *sources: RouteSource) -> Origins:
    return asyncio.run(origins(prefix, list(sources)))


class Failing:
    def __init__(self, name: str, error: Exception) -> None:
        self.name = name
        self.error = error

    async def route_objects(
        self, prefix: ipaddress.IPv4Network | ipaddress.IPv6Network
    ) -> Iterable[RpslObject]:
        raise self.error


def test_matches_prefix():
    obj = read(FIGURE_8)[0]
    assert matches_prefix(obj, "128.9.0.0/16") is True
    assert matches_prefix(route_view(obj), "128.9.0.0/16") is True
    assert matches_prefix(obj, "128.99.0.0/16") is False


@pytest.mark.parametrize("other", ["128.9.1.0/24", "128.0.0.0/8", "128.9.0.0/17", "2001:db8::/32"])
def test_matches_prefix_only_the_prefix_itself(other):
    assert matches_prefix(read(FIGURE_8)[0], other) is False


def test_matches_prefix_route6():
    obj = one(ROUTE6)
    assert matches_prefix(obj, "2001:db8::/32") is True
    assert matches_prefix(obj, "2001:db8::/48") is False
    assert matches_prefix(obj, "32.1.13.184/32") is False


@pytest.mark.parametrize("bad", ["128.9.0.0", "128.9.0.1/16", "128.9.0.0/16^+", ""])
def test_matches_prefix_refuses_a_bad_prefix(bad):
    with pytest.raises(ValueError, match="prefix"):
        matches_prefix(read(FIGURE_8)[0], bad)


@pytest.mark.parametrize(
    "text",
    [
        "as-set: AS-FOO\nmembers: AS1\n",
        "route: 128.9.0.0/16\n",
        "route: 128.9.0.0/16^+\norigin: AS226\n",
        "route: 2001:db8::/32\norigin: AS226\n",
    ],
)
def test_matches_prefix_refuses_an_unreadable_object(text):
    with pytest.raises(ValueError, match=r"route|prefix"):
        matches_prefix(one(text), "128.9.0.0/16")


def test_origins():
    found = resolve("128.8.0.0/16", ObjectSource("dump", parse(FIGURE_8, "file")))
    assert found.asns == {1, 2}
    assert [(c.asn, c.source, c.registry) for c in found.claims] == [
        (1, "dump", None),
        (2, "dump", None),
    ]
    assert found.claims[1].obj.raw == "route: 128.8.0.0/16\norigin: AS2"
    assert found.prefix == ipaddress.ip_network("128.8.0.0/16")
    assert found.answered == ("dump",)
    assert found.complete


def test_origins_keeps_each_source_and_registry():
    first = ObjectSource("a", read("route: 128.8.0.0/16\norigin: AS1\nsource: ripe\n"))
    second = ObjectSource("b", read("route: 128.8.0.0/16\norigin: AS1\nsource: RADB\n"))
    found = resolve("128.8.0.0/16", first, second)
    assert [(c.source, c.registry) for c in found.claims] == [("a", "RIPE"), ("b", "RADB")]
    assert found.asns == {1}


def test_origins_ipv6():
    found = resolve("2001:db8::/32", ObjectSource("a", read(ROUTE6)))
    assert found.asns == {65001}
    assert found.complete


def test_origins_not_registered_ignores_covering_and_more_specific():
    found = resolve("128.8.0.0/17", ObjectSource("a", read(FIGURE_8)))
    assert found.claims == ()
    assert found.answered == ("a",)
    assert found.complete


@pytest.mark.parametrize(
    "error", [WhoisError("timed out"), SourceRefused("not listed"), TimeoutError()]
)
def test_origins_reports_a_failed_source_and_keeps_the_others(error):
    found = resolve("128.8.0.0/16", Failing("down", error), ObjectSource("up", read(FIGURE_8)))
    assert found.asns == {1, 2}
    assert found.answered == ("up",)
    assert [(i.kind, i.subject) for i in found.issues] == [("failed", "down")]
    assert not found.complete


def test_origins_all_sources_failed_is_not_a_complete_empty_answer():
    found = resolve("128.8.0.0/16", Failing("down", WhoisError("refused")))
    assert found.claims == ()
    assert found.answered == ()
    assert not found.complete


def test_origins_lets_a_programming_error_through():
    with pytest.raises(RuntimeError):
        resolve("128.8.0.0/16", Failing("broken", RuntimeError("bug")))


@pytest.mark.parametrize(
    "text",
    [
        "route: 128.8.0.0/16\norigin: ASX\n",
        "route: 128.8.0.0/16\n",
        "route: 128.8.0.0/16\norigin: AS1\norigin: AS2\n",
        "route: 128.8.0.0/16^+\norigin: AS1\n",
        "route: garbage\norigin: AS1\n",
        "route6: 128.8.0.0/16\norigin: AS1\n",
    ],
)
def test_origins_reports_an_unreadable_object_that_may_be_for_the_prefix(text):
    found = resolve("128.8.0.0/16", ObjectSource("a", read(text)))
    assert found.claims == ()
    assert [(i.kind, i.subject) for i in found.issues] == [("unreadable", "a")]


@pytest.mark.parametrize(
    "text",
    [
        "route: 10.0.0.0/8\norigin: ASX\n",
        "route6: garbage\norigin: AS1\n",
    ],
)
def test_origins_ignores_an_unreadable_object_for_another_route(text):
    found = resolve("128.8.0.0/16", ObjectSource("a", read(text)))
    assert found.issues == ()


def test_origins_asks_the_sources_concurrently():
    async def run() -> Origins:
        both = asyncio.Barrier(2)

        class Waiting:
            def __init__(self, name: str) -> None:
                self.name = name

            async def route_objects(
                self, prefix: ipaddress.IPv4Network | ipaddress.IPv6Network
            ) -> Iterable[RpslObject]:
                await both.wait()
                return ()

        async with asyncio.timeout(5):
            return await origins("128.8.0.0/16", [Waiting("a"), Waiting("b")])

    assert asyncio.run(run()).answered == ("a", "b")


def test_origins_refuses_bad_arguments():
    source = ObjectSource("a", [])
    with pytest.raises(ValueError, match="prefix"):
        resolve("128.8.0.0", source)
    with pytest.raises(ValueError, match="at least one source"):
        resolve("128.8.0.0/16")
    with pytest.raises(ValueError, match="distinct"):
        resolve("128.8.0.0/16", source, ObjectSource("a", []))
