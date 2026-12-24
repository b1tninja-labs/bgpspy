"""Origin resolution for a prefix, with ambiguity preserved (RFC 2622 sections 4 and 5.3).

"A route p is said to be originated by ASx if there is a route object for p with ASx as the
value of the origin attribute" (RFC 2622 section 5.3). ``route`` and ``origin`` together are the
class key (section 4), so several objects for one prefix that name different ASes are different
objects, all of them registered: :func:`origins` returns every one and chooses none. RFC 4012
section 3 gives route6 the same key for IPv6.

Only an object for the prefix itself counts (:func:`bgpspy.irr.objects.matches_prefix`): an object
for a covering or a more specific prefix is a different route.

No server and no query syntax is built in: RFC 3912 does not define what a request means. The
caller supplies :class:`RouteSource` objects; :class:`ObjectSource` serves parsed objects, a dump
for example. A source over :func:`bgpspy.irr.client.query` must raise when the server did not
answer in full (a refusal in a ``%`` message, a parser issue), or an empty reply reads as
"not registered".
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from .objects import RouteView, matches_prefix, route_view
from .ranges import parse_prefix
from .sets import Issue

if TYPE_CHECKING:
    from ipaddress import IPv4Network, IPv6Network

    from .parser import RpslObject

__all__ = [
    "ObjectSource",
    "OriginClaim",
    "Origins",
    "RouteSource",
    "origins",
]

_FAMILY = {"route": 4, "route6": 6}


class RouteSource(Protocol):
    """One place route objects come from."""

    @property
    def name(self) -> str:
        """The label recorded on every claim this source makes."""
        ...

    async def route_objects(self, prefix: IPv4Network | IPv6Network) -> Iterable[RpslObject]:
        """The source's route and route6 objects for ``prefix``.

        Other objects may be included; :func:`origins` ignores them. Raise ``OSError`` or
        ``ValueError`` when the source cannot answer in full.
        """
        ...


class ObjectSource:
    """A :class:`RouteSource` over objects already parsed."""

    def __init__(self, name: str, objects: Iterable[RpslObject]) -> None:
        self.name = name
        self._objects = tuple(obj for obj in objects if obj.cls in _FAMILY)

    async def route_objects(
        self,
        prefix: IPv4Network | IPv6Network,  # noqa: ARG002 - origins() does the matching
    ) -> Iterable[RpslObject]:
        return self._objects


@dataclass(frozen=True)
class OriginClaim:
    """One route object saying that ``asn`` originates the prefix, and where it was read.

    ``source`` is the :attr:`RouteSource.name` that answered. ``registry`` is the object's own
    ``source`` attribute in upper case (RFC 2622 section 3.1), which differs from ``source`` when
    a server mirrors several registries, or ``None`` when the object has not exactly one.
    ``obj`` keeps the exact text and line.
    """

    asn: int
    source: str
    registry: str | None
    route: RouteView
    obj: RpslObject


@dataclass(frozen=True)
class Origins:
    """The result of :func:`origins`.

    ``claims`` follows the order of the sources given, then of their objects; identical objects
    are not merged. ``answered`` names the sources that replied. ``issues`` has the kind
    ``"failed"`` (the source did not answer) or ``"unreadable"`` (an object that may be for this
    prefix could not be read). When :attr:`complete` is false, :attr:`asns` is a lower bound; an
    empty, complete result means no source holds a route object for the prefix.
    """

    prefix: IPv4Network | IPv6Network
    claims: tuple[OriginClaim, ...]
    answered: tuple[str, ...]
    issues: tuple[Issue, ...]

    @property
    def asns(self) -> frozenset[int]:
        """Every origin claimed. More than one is an answer, not an error."""
        return frozenset(claim.asn for claim in self.claims)

    @property
    def complete(self) -> bool:
        return not self.issues


def _may_be_for(obj: RpslObject, network: IPv4Network | IPv6Network) -> bool:
    """Whether an object its view refused could be a route object for ``network``."""
    same_family = _FAMILY[obj.cls] == network.version
    values = obj.get(obj.cls)
    if not values:
        return same_family
    for value in values:
        try:
            if parse_prefix(" ".join(value.split())) == network:
                return True
        except ValueError:
            if same_family:
                return True
    return False


async def _ask(
    source: RouteSource, network: IPv4Network | IPv6Network
) -> tuple[list[RpslObject] | None, str]:
    try:
        return list(await source.route_objects(network)), ""
    except (OSError, ValueError) as error:
        return None, f"{type(error).__name__}: {error}"


async def origins(prefix: str, sources: Sequence[RouteSource]) -> Origins:
    """Who the route objects of ``sources`` say originates ``prefix`` (RFC 2622 section 5.3).

    The sources are asked concurrently. One that raises ``OSError`` or ``ValueError`` is
    reported as ``failed`` and the others still count. ``ValueError`` for a ``prefix`` that is
    not an IPv4 or IPv6 prefix, for no sources, and for two sources with one name.
    """
    network = parse_prefix(prefix)
    if not sources:
        raise ValueError("origins() needs at least one source")
    names = [source.name for source in sources]
    if len(set(names)) != len(names):
        raise ValueError(f"source names must be distinct: {names}")
    replies = await asyncio.gather(*(_ask(source, network) for source in sources))
    claims: list[OriginClaim] = []
    answered: list[str] = []
    issues: list[Issue] = []
    for name, (objects, failure) in zip(names, replies, strict=True):
        if objects is None:
            issues.append(Issue("failed", name, failure))
            continue
        answered.append(name)
        for obj in objects:
            if obj.cls not in _FAMILY:
                continue
            try:
                view = route_view(obj)
            except ValueError as error:
                if _may_be_for(obj, network):
                    detail = f"{obj.cls} object at line {obj.line}: {error}"
                    issues.append(Issue("unreadable", name, detail))
                continue
            if not matches_prefix(view, prefix):
                continue
            stated = obj.get("source")
            registry = stated[0].strip().upper() if len(stated) == 1 else ""
            claims.append(OriginClaim(view.origin, name, registry or None, view, obj))
    return Origins(network, tuple(claims), tuple(answered), tuple(issues))
