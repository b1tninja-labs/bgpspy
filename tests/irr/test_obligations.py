"""Route object matching and origin resolution against RFC 2622 sections 4 and 5.3 and RFC 4012 section 3.

Vectors: the Figure 8 route objects and the RFC 4012 section 3 ``route6`` example, read through
rfclib on 2026-12-23. The conflict kinds are this library's design; their RPKI half is checked against
``bgpspy.validate.origin.rov_state``. No test opens a socket.
"""

from __future__ import annotations

import asyncio
import ipaddress
import itertools
from collections.abc import Iterable
from types import SimpleNamespace

import pytest

from bgpspy.irr.client import SourceRefused, WhoisError
from bgpspy.irr.compare import ObservedRoute, conflicts
from bgpspy.irr.objects import matches_prefix, route_view
from bgpspy.irr.parser import RpslObject, parse
from bgpspy.irr.resolve import ObjectSource, Origins, RouteSource, origins
from bgpspy.validate.origin import RovState, Vrp, rov_state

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


def observed(prefix: str, origin: int | None, source: str = "rrc00") -> ObservedRoute:
    return ObservedRoute(ipaddress.ip_network(prefix), origin, source)


def vrp(prefix: str, max_length: int, asn: int) -> Vrp:
    return Vrp(ipaddress.ip_network(prefix), max_length, asn)


def summary(found) -> list[tuple[str, str, int | None]]:
    return [(c.kind, str(c.prefix), c.origin) for c in found]


def test_conflicts():
    irr = read(FIGURE_8)  # 128.8.0.0/16 is registered to AS1 and to AS2
    roas = [vrp("128.8.0.0/16", 16, 1)]
    seen = [observed("128.8.0.0/16", 3), observed("128.9.0.0/16", 226)]
    found = conflicts(irr, roas, seen)
    assert summary(found) == [
        ("irr-rpki-invalid", "128.8.0.0/16", 2),
        ("observed-irr-origin", "128.8.0.0/16", 3),
        ("observed-rpki-invalid", "128.8.0.0/16", 3),
    ]
    registry, origin, rpki = found
    assert [v.origin for v in registry.irr] == [2]
    assert registry.roas == tuple(roas)
    assert [v.origin for v in origin.irr] == [1, 2]
    assert origin.observed == (seen[0],)
    assert rpki.roas == tuple(roas)
    assert rpki.irr == ()
    assert summary(conflicts(reversed(irr), iter(roas), reversed(seen))) == summary(found)


def test_conflicts_absence_is_not_a_contradiction():
    # no VRP, no route object for the exact prefix, and a registration nobody observed
    irr = read(FIGURE_8)
    assert conflicts(irr, [], [observed("128.9.1.0/24", 9), observed("10.0.0.0/8", 9)]) == []
    assert conflicts([], [], []) == []


def test_conflicts_max_length_none_origin_and_as0():
    roas = [vrp("10.0.0.0/8", 16, 64500), vrp("192.0.2.0/24", 24, 0), vrp("2001:db8::/32", 32, 1)]
    seen = [
        observed("10.1.0.0/16", 64500),
        observed("10.1.1.0/24", 64500),
        observed("10.2.0.0/16", None),
        observed("192.0.2.0/24", 0),
        observed("2001:db8::/32", 1),
    ]
    assert summary(conflicts([], roas, seen)) == [
        ("observed-rpki-invalid", "10.1.1.0/24", 64500),
        ("observed-rpki-invalid", "10.2.0.0/16", None),
        ("observed-rpki-invalid", "192.0.2.0/24", 0),
    ]


def test_conflicts_rpki_states_agree_with_rov_state():
    prefixes = ["10.0.0.0/8", "10.0.0.0/16", "10.0.0.0/24", "10.0.1.0/24", "11.0.0.0/8"]
    vrps = [vrp("10.0.0.0/8", 16, 1), vrp("10.0.0.0/16", 24, 2), vrp("10.0.1.0/24", 24, 0)]
    for prefix, origin in itertools.product(prefixes, [None, 0, 1, 2, 3]):
        for subset in range(2 ** len(vrps)):
            roas = [v for i, v in enumerate(vrps) if subset & (1 << i)]
            route = observed(prefix, origin)
            invalid = rov_state(route.prefix, origin, roas).state is RovState.INVALID
            assert bool(conflicts([], roas, [route])) is invalid, (prefix, origin, roas)


def test_conflicts_refuses_what_it_cannot_read():
    with pytest.raises(ValueError, match="AS number"):
        conflicts(read("route: 10.0.0.0/8\norigin: ASX\n"), [], [])
    with pytest.raises(ValueError, match="max length"):
        conflicts(
            [],
            [SimpleNamespace(prefix=ipaddress.ip_network("10.0.0.0/8"), max_length=4, asn=1)],
            [],
        )
    with pytest.raises(TypeError, match="ipaddress"):
        ObservedRoute("10.0.0.0/8", 1)
