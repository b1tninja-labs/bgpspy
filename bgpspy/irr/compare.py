"""IRR against RPKI and against observed routing.

:func:`conflicts` takes three lists of assertions and returns where they contradict each other.
It is pure: nothing is fetched, and it has no opinion on which side is right.

* An IRR assertion is a route or route6 object: its prefix and origin (RFC 2622 section 4, RFC
  4012 section 3).
* An RPKI assertion is a Validated ROA Payload, with ``prefix``, ``max_length`` and ``asn``
  (:class:`bgpspy.validate.origin.Vrp` has that shape; this layer does not import it). Covered,
  Matched and the three states are those of RFC 6811 section 2 (read in full, no errata).
* An observation is an :class:`ObservedRoute`: a prefix seen in routing and its Route Origin ASN,
  ``None`` for the value "NONE" of the same section.

Three contradictions are reported, by design:

* ``irr-rpki-invalid``: a route object whose prefix and origin are RPKI Invalid;
* ``observed-rpki-invalid``: an observed route that is RPKI Invalid;
* ``observed-irr-origin``: an observed route whose exact prefix has route objects, none of them
  naming its origin.

Absence is not a contradiction. A prefix with no route object, or covered by no VRP (RFC 6811
NotFound), yields nothing, and so does a route object nobody observed.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from .objects import RouteView, route_view
from .parser import RpslObject

__all__ = [
    "Conflict",
    "ObservedRoute",
    "Roa",
    "conflicts",
]

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_MAX_ASN = 2**32 - 1


class Roa(Protocol):
    """What :func:`conflicts` reads from a Validated ROA Payload (RFC 6811 section 2)."""

    @property
    def prefix(self) -> Network: ...

    @property
    def max_length(self) -> int: ...

    @property
    def asn(self) -> int: ...


def _check_asn(value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_ASN:
        raise ValueError(f"an AS number is an integer 0..{_MAX_ASN}, not {value!r}")


def _check_network(value: object) -> None:
    if not isinstance(value, ipaddress.IPv4Network | ipaddress.IPv6Network):
        raise TypeError(f"a prefix must be an ipaddress network, not {type(value).__name__}")


@dataclass(frozen=True)
class ObservedRoute:
    """A route seen in routing. ``origin`` is ``None`` for "NONE" (RFC 6811 section 2).

    ``source`` says where it was seen (a collector, a peer) and is carried through.
    """

    prefix: Network
    origin: int | None
    source: str = ""

    def __post_init__(self) -> None:
        _check_network(self.prefix)
        if self.origin is not None:
            _check_asn(self.origin)


@dataclass(frozen=True)
class Conflict:
    """One contradiction about ``prefix`` and ``origin``, with what was said on each side.

    ``irr`` holds the route objects involved: for ``irr-rpki-invalid`` those asserting this
    prefix and origin, for ``observed-irr-origin`` those for the prefix, naming other origins.
    ``roas`` holds the covering VRPs of an Invalid, ``observed`` the observations. A field that
    plays no part in the kind is empty. Every assertion given is kept, repeats included.
    """

    kind: str
    prefix: Network
    origin: int | None
    irr: tuple[RouteView, ...] = ()
    roas: tuple[Roa, ...] = ()
    observed: tuple[ObservedRoute, ...] = ()


class _Roas:
    """VRPs indexed by prefix, so that one lookup costs one probe per prefix length."""

    def __init__(self, roas: Iterable[Roa]) -> None:
        self._by_prefix: dict[tuple[int, int, int], list[Roa]] = {}
        for roa in roas:
            _check_network(roa.prefix)
            _check_asn(roa.asn)
            prefix, max_length = roa.prefix, roa.max_length
            if not prefix.prefixlen <= max_length <= prefix.max_prefixlen:
                raise ValueError(f"max length {max_length} is outside the range for {prefix}")
            key = (prefix.version, prefix.prefixlen, int(prefix.network_address))
            self._by_prefix.setdefault(key, []).append(roa)

    def covering_if_invalid(self, prefix: Network, origin: int | None) -> tuple[Roa, ...]:
        """The covering VRPs when the route is Invalid; empty when Valid or NotFound."""
        address, width = int(prefix.network_address), prefix.max_prefixlen
        covering: list[Roa] = []
        for length in range(prefix.prefixlen + 1):
            masked = address >> (width - length) << (width - length)
            covering += self._by_prefix.get((prefix.version, length, masked), [])
        # Matched: covered, within max length, same origin; never for "NONE" or AS 0.
        if origin and any(
            prefix.prefixlen <= roa.max_length and roa.asn == origin for roa in covering
        ):
            return ()
        return tuple(covering)


def _order(conflict: Conflict) -> tuple[int, int, int, int, str]:
    prefix = conflict.prefix
    origin = -1 if conflict.origin is None else conflict.origin
    return (
        prefix.version,
        int(prefix.network_address),
        prefix.prefixlen,
        origin,
        conflict.kind,
    )


def conflicts(
    irr: Iterable[RouteView | RpslObject],
    roas: Iterable[Roa],
    observed: Iterable[ObservedRoute],
) -> list[Conflict]:
    """Where IRR, RPKI and observed routing contradict each other (design).

    ``irr`` holds route and route6 objects, parsed or already views; ``roas`` VRPs; ``observed``
    observations. The kinds are listed in the module docstring. One :class:`Conflict` is returned
    per kind, prefix and origin, ordered by those (IPv4 first), whatever order the input had.

    An empty list means no contradiction among what was given, not that anything was checked
    against a whole registry or a whole RPKI: a source that failed has to be reported by the
    caller, who holds that fact.

    ``ValueError`` for a route object that cannot be read (never dropped: it may be the one that
    conflicts, or the one that agrees), an AS number out of range or a VRP maximum length
    outside its prefix's range; ``TypeError`` for a prefix that is not an ``ipaddress`` network.
    """
    registered: dict[Network, list[RouteView]] = {}
    for item in irr:
        view = route_view(item) if isinstance(item, RpslObject) else item
        _check_network(view.prefix)
        _check_asn(view.origin)
        registered.setdefault(view.prefix, []).append(view)
    table = _Roas(roas)
    seen: dict[tuple[Network, int | None], list[ObservedRoute]] = {}
    for route in observed:
        seen.setdefault((route.prefix, route.origin), []).append(route)

    found: list[Conflict] = []
    for prefix, views in registered.items():
        for origin in {view.origin for view in views}:
            covering = table.covering_if_invalid(prefix, origin)
            if covering:
                asserting = tuple(view for view in views if view.origin == origin)
                found.append(Conflict("irr-rpki-invalid", prefix, origin, asserting, covering))
    for (prefix, seen_origin), routes in seen.items():
        covering = table.covering_if_invalid(prefix, seen_origin)
        if covering:
            found.append(
                Conflict(
                    "observed-rpki-invalid",
                    prefix,
                    seen_origin,
                    roas=covering,
                    observed=tuple(routes),
                )
            )
        others = registered.get(prefix, [])
        if others and all(view.origin != seen_origin for view in others):
            found.append(
                Conflict(
                    "observed-irr-origin",
                    prefix,
                    seen_origin,
                    irr=tuple(others),
                    observed=tuple(routes),
                )
            )
    return sorted(found, key=_order)
