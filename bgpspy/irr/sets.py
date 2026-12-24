"""as-set and route-set expansion with cycles, depth and ambiguity reported (RFC 2622 section 5).

Semantics, from RFC 2622 section 5 read in full through rfclib:

* an as-set holds AS numbers and other as-set names (section 5.1, Figure 10); a set's
  ``mbrs-by-ref`` adds every aut-num whose ``member-of`` names the set and whose ``mnt-by``
  is listed, or every one referring to it when the value is ``ANY`` (Figure 11);
* a route-set holds address prefix ranges, route-set names, AS numbers and as-set names, each
  optionally followed by a range operator (section 5.2, Figures 12 to 14). An AS number ASx
  stands for the routes whose route object has ``origin: ASx`` and an as-set for the routes of
  the ASes in it (section 5.3, Figure 15; erratum 8243 only moves the 5.3 heading). The route
  objects named by ``mbrs-by-ref`` join the set. The range operator of section 2 distributes
  over the members, which :func:`bgpspy.irr.ranges.apply_operator` implements;
* an rtr-set holds inet-rtr names, router addresses and other rtr-set names (section 5.5,
  Figure 18; RFC 4012 section 4.6 adds IPv6 addresses through ``mp-members``). Its
  ``mbrs-by-ref`` adds every inet-rtr whose ``member-of`` names the set and whose ``mnt-by`` is
  listed, or every one referring to it when the value is ``ANY`` (Figure 20). An inet-rtr member
  is a name, not a reference: it is not looked up, and the result lists names and addresses;
* ``as-any`` and ``rs-any`` are the predefined sets of every AS and every route registered in
  the IRR (section 5.3). They are not expanded: reaching one is reported as ``universe`` and
  the expansion is incomplete.

Policy where the RFC is silent, so that nothing is guessed:

* a cycle is not an error. The result is the least fixed point of the membership equations,
  which for an as-set is plain reachability; every strongly connected group of sets is
  reported as ``cycle``;
* ``depth`` bounds the nesting below the named set. A set that would be opened deeper is not
  opened and is reported as ``depth``;
* a set that is not in the store is ``missing``; a member the object view could not read is
  ``unreadable``; a name with a ``PeerAS`` component is ``peeras`` (it needs a peer);
* a set defined by several objects (two sources, two copies) is expanded as the union of the
  definitions and reported as ``ambiguous`` with the sources: the library does not choose.

``Expansion.complete`` is false when any of ``missing``, ``depth``, ``universe``, ``peeras``,
``unreadable`` or ``ambiguous`` was reported: the sets listed are then a lower bound, or one of
several answers, and not "the" answer. An ``ambiguous`` set is the union of its definitions, so a
registry that does not authenticate the registrant lets another copy of a set add members; a
caller that gates on ``complete`` must not accept that silently. ``unreadable`` also covers a
``member-of`` or ``mnt-by`` value of a route or aut-num that joins a set and that its view could
not read.

:class:`WhoisStore` reads from a live server instead of a dump. What it can ask is limited by
what a recorded source defines: a set is looked up by its own name, the plain whois query of
RFC 2650 section 1 (shown there for a route prefix) and RFC 1786 section 4; RFC 3912 does not
define what a request means. No source read for this project gives the syntax of an inverse
query (by ``member-of`` or ``origin``), so none is built in and the caller supplies it
(:class:`InverseQueries`).
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from . import client
from .names import SetName, format_asn, parse_set_name
from .objects import (
    AutNumView,
    InetRtrView,
    RouteView,
    SetView,
    aut_num_view,
    inet_rtr_view,
    route_view,
    set_view,
)
from .ranges import PrefixRange, apply_operator

if TYPE_CHECKING:
    from ..feeds.budget import Gate
    from .parser import RpslObject

__all__ = [
    "INCOMPLETE",
    "Expansion",
    "InverseQueries",
    "Issue",
    "ObjectStore",
    "Store",
    "StoreError",
    "WhoisStore",
    "expand",
    "report",
]

# Issue kinds that make an expansion a lower bound rather than the answer.
INCOMPLETE = frozenset({"missing", "depth", "universe", "peeras", "unreadable", "ambiguous"})


class Store(Protocol):
    """What expansion reads. :class:`ObjectStore` is the in-memory implementation."""

    def set_views(self, name: SetName) -> Sequence[SetView]:
        """Every object defining the set ``name`` (more than one means an ambiguity)."""
        ...

    def aut_nums_referring(self, name: SetName) -> Sequence[AutNumView]:
        """aut-num objects whose ``member-of`` lists the as-set ``name``."""
        ...

    def routes_referring(self, name: SetName) -> Sequence[RouteView]:
        """route and route6 objects whose ``member-of`` lists the route-set ``name``."""
        ...

    def inet_rtrs_referring(self, name: SetName) -> Sequence[InetRtrView]:
        """inet-rtr objects whose ``member-of`` lists the rtr-set ``name``."""
        ...

    def routes_originated_by(self, asn: int) -> Sequence[RouteView]:
        """route and route6 objects whose ``origin`` is ``asn``."""
        ...


class ObjectStore:
    """An in-memory :class:`Store` built from parsed objects.

    Objects of other classes are ignored. An object of a handled class that its view refuses
    is recorded in :attr:`rejected` as ``(source, line, reason)`` and left out, so a caller can
    see what the store could not use.
    """

    def __init__(self, objects: Iterable[RpslObject] = ()) -> None:
        self._sets: dict[tuple[str, str], list[SetView]] = {}
        self._aut_nums: dict[str, list[AutNumView]] = {}
        self._routes_by_set: dict[str, list[RouteView]] = {}
        self._inet_rtrs: dict[str, list[InetRtrView]] = {}
        self._routes_by_origin: dict[int, list[RouteView]] = {}
        self.rejected: list[tuple[str, int, str]] = []
        for obj in objects:
            self.add(obj)

    def add(self, obj: RpslObject) -> None:
        """Index one parsed object."""
        try:
            if obj.cls in ("as-set", "route-set", "rtr-set"):
                view = set_view(obj)
                self._sets.setdefault((view.cls, view.name.canonical), []).append(view)
            elif obj.cls == "aut-num":
                aut = aut_num_view(obj)
                for name in aut.member_of:
                    self._aut_nums.setdefault(name.canonical, []).append(aut)
            elif obj.cls == "inet-rtr":
                router = inet_rtr_view(obj)
                for name in router.member_of:
                    self._inet_rtrs.setdefault(name.canonical, []).append(router)
            elif obj.cls in ("route", "route6"):
                route = route_view(obj)
                self._routes_by_origin.setdefault(route.origin, []).append(route)
                for name in route.member_of:
                    self._routes_by_set.setdefault(name.canonical, []).append(route)
        except ValueError as error:
            self.rejected.append((obj.source, obj.line, str(error)))

    def set_views(self, name: SetName) -> Sequence[SetView]:
        return self._sets.get((name.kind, name.canonical), [])

    def aut_nums_referring(self, name: SetName) -> Sequence[AutNumView]:
        return self._aut_nums.get(name.canonical, [])

    def routes_referring(self, name: SetName) -> Sequence[RouteView]:
        return self._routes_by_set.get(name.canonical, [])

    def inet_rtrs_referring(self, name: SetName) -> Sequence[InetRtrView]:
        return self._inet_rtrs.get(name.canonical, [])

    def routes_originated_by(self, asn: int) -> Sequence[RouteView]:
        return self._routes_by_origin.get(asn, [])


class StoreError(ValueError):
    """A server's reply cannot be taken as an answer, so there is no answer: not an empty one."""


@dataclass(frozen=True)
class InverseQueries:
    """The request text for each inverse lookup, as the caller's server defines it.

    Each is a function from the thing asked about (the canonical set name, or the AS number) to
    one request. The reply must hold every matching object and, when there is none, be one the
    caller's ``not_found`` recognises.
    """

    aut_nums_referring: Callable[[str], str] | None = None
    routes_referring: Callable[[str], str] | None = None
    inet_rtrs_referring: Callable[[str], str] | None = None
    routes_originated_by: Callable[[int], str] | None = None


class WhoisStore:
    """A :class:`Store` that asks one WHOIS server through :func:`bgpspy.irr.client.query`.

    ``source``, ``gate``, ``policy``, ``timeout``, ``max_bytes`` and ``open_connection`` are
    those of :func:`~bgpspy.irr.client.query`. The store's methods are synchronous, as
    :class:`Store` is, and run the query on an event loop the store owns: call them, and
    :func:`expand`, outside a running loop (from a coroutine, ``await asyncio.to_thread(expand,
    name, store)``). Give the gate to no other event loop. Use the store as a context manager,
    or :meth:`close` it. Replies are kept for the life of the store, which is therefore a
    snapshot of what it was asked and is not for use by two threads at once.

    A reply is an answer only when it holds objects of the kind asked for, every one of them
    readable and matching what was asked. It raises :class:`StoreError` when the parser reports
    any issue, when a ``%`` message starts with ``ERROR``, when an object does not match, or
    when there is no object at all. Only ``not_found(response)``, the caller's knowledge of how
    this server says "no entries", turns a reply without objects into an empty answer; without
    it a set that does not exist raises too. Transport failures raise
    :class:`~bgpspy.irr.client.WhoisError`. None of these is recorded as ``missing`` by
    :func:`expand`: they end the expansion. RFC 3912 marks the end of a reply only by the
    close, so a reply cut off between two objects is not detected.

    Referring objects count only through ``mbrs-by-ref`` (RFC 2622 sections 5.1 to 5.5), so
    when no definition of a set has that attribute and no inverse query is configured, the
    answer is that none can join, and nothing is asked. Otherwise a lookup with no configured
    query raises ``NotImplementedError``.
    """

    def __init__(
        self,
        source: str,
        gate: Gate,
        *,
        queries: InverseQueries | None = None,
        not_found: Callable[[client.Response], bool] | None = None,
        policy: client.SourcePolicy = client.DEFAULT_SOURCES,
        timeout: float = 30.0,
        max_bytes: int = 16 * 1024 * 1024,
        open_connection: client.OpenConnection = asyncio.open_connection,
    ) -> None:
        self.source = source
        self._gate = gate
        self._queries = queries if queries is not None else InverseQueries()
        self._not_found = not_found
        self._policy = policy
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._open_connection = open_connection
        self._runner = asyncio.Runner()
        self._replies: dict[str, client.Response] = {}

    def __enter__(self) -> WhoisStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the store's event loop."""
        self._runner.close()

    def _ask(self, needle: str) -> client.Response:
        if needle not in self._replies:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                pass
            else:
                raise RuntimeError("WhoisStore is synchronous: use asyncio.to_thread")
            self._replies[needle] = self._runner.run(
                client.query(
                    self.source,
                    needle,
                    self._gate,
                    timeout=self._timeout,
                    max_bytes=self._max_bytes,
                    policy=self._policy,
                    open_connection=self._open_connection,
                )
            )
        return self._replies[needle]

    def _objects(self, needle: str, classes: tuple[str, ...]) -> list[RpslObject]:
        """The reply's objects of ``classes``; empty only for a recognised not-found reply."""
        reply = self._ask(needle)
        where = f"{self.source}, request {needle!r}"
        if reply.issues:
            first = reply.issues[0]
            raise StoreError(f"{where}: unreadable reply, line {first.line}: {first.reason}")
        found = [obj for obj in reply.objects if obj.cls in classes]
        if not reply.objects and self._not_found is not None and self._not_found(reply):
            return []
        errors = [m for m in reply.server_messages if m.upper().startswith("ERROR")]
        if errors:
            raise StoreError(f"{where}: server error: {errors[0]!r}")
        if not found:
            said = "; ".join(reply.server_messages) or "nothing"
            raise StoreError(f"{where}: no {' or '.join(classes)} object; server said {said!r}")
        return found

    def _definitions(self, name: SetName) -> list[tuple[RpslObject, SetView]]:
        found: list[tuple[RpslObject, SetView]] = []
        for obj in self._objects(name.canonical, (name.kind,)):
            try:
                view = set_view(obj)
            except ValueError as error:
                raise StoreError(f"{self.source}: unreadable {obj.cls}: {error}") from error
            if view.name.canonical != name.canonical:
                raise StoreError(
                    f"{self.source}: asked for {name.canonical}, got {view.name.canonical}"
                )
            found.append((obj, view))
        return found

    def set_views(self, name: SetName) -> Sequence[SetView]:
        return [view for _, view in self._definitions(name)]

    def _referring[View: (AutNumView, RouteView, InetRtrView)](
        self,
        name: SetName,
        query: Callable[[str], str] | None,
        classes: tuple[str, ...],
        read: Callable[[RpslObject], View],
    ) -> list[View]:
        if query is None:
            if not any(obj.get("mbrs-by-ref") for obj, _ in self._definitions(name)):
                return []
            raise NotImplementedError(
                f"{name.canonical} has mbrs-by-ref and no inverse query for "
                f"{' or '.join(classes)} objects is configured"
            )
        found: list[View] = []
        for obj in self._objects(query(name.canonical), classes):
            try:
                view = read(obj)
            except ValueError as error:
                raise StoreError(f"{self.source}: unreadable {obj.cls}: {error}") from error
            if name.canonical not in {entry.canonical for entry in view.member_of}:
                raise StoreError(f"{self.source}: a {obj.cls} not a member-of {name.canonical}")
            found.append(view)
        return found

    def aut_nums_referring(self, name: SetName) -> Sequence[AutNumView]:
        return self._referring(name, self._queries.aut_nums_referring, ("aut-num",), aut_num_view)

    def routes_referring(self, name: SetName) -> Sequence[RouteView]:
        return self._referring(
            name, self._queries.routes_referring, ("route", "route6"), route_view
        )

    def inet_rtrs_referring(self, name: SetName) -> Sequence[InetRtrView]:
        return self._referring(
            name, self._queries.inet_rtrs_referring, ("inet-rtr",), inet_rtr_view
        )

    def routes_originated_by(self, asn: int) -> Sequence[RouteView]:
        query = self._queries.routes_originated_by
        if query is None:
            raise NotImplementedError("no inverse query for routes by origin is configured")
        found: list[RouteView] = []
        for obj in self._objects(query(asn), ("route", "route6")):
            try:
                view = route_view(obj)
            except ValueError as error:
                raise StoreError(f"{self.source}: unreadable {obj.cls}: {error}") from error
            if view.origin != asn:
                raise StoreError(
                    f"{self.source}: asked for routes of {format_asn(asn)}, got one of "
                    f"{format_asn(view.origin)}"
                )
            found.append(view)
        return found


@dataclass(frozen=True)
class Issue:
    """Something expansion found and did not paper over."""

    kind: str
    subject: str
    detail: str


@dataclass(frozen=True)
class Expansion:
    """The result of :func:`expand`.

    ``asns`` is filled for an as-set, ``ranges`` for a route-set and ``routers`` (lower-case
    inet-rtr names and router addresses in their canonical text form) for an rtr-set. ``sets`` lists every set
    opened, root first, in breadth-first order. ``sources`` lists the sources of the
    definitions used. ``issues`` is everything reported, never trimmed.
    """

    name: str
    kind: str
    asns: frozenset[int]
    ranges: frozenset[PrefixRange]
    sets: tuple[str, ...]
    sources: tuple[str, ...]
    issues: tuple[Issue, ...]
    routers: frozenset[str] = frozenset()

    @property
    def complete(self) -> bool:
        return not any(issue.kind in INCOMPLETE for issue in self.issues)


class _Walk:
    """Breadth-first discovery of the sets reachable from a root, with levels and edges."""

    def __init__(self, store: Store, kind: str, depth: int) -> None:
        self.store = store
        self.kind = kind
        self.depth = depth
        self.views: dict[str, list[SetView]] = {}
        self.level: dict[str, int] = {}
        self.names: dict[str, SetName] = {}
        self.edges: dict[str, set[str]] = {}
        self.issues: list[Issue] = []
        self._seen: set[Issue] = set()
        self.order: list[str] = []

    def issue(self, kind: str, subject: str, detail: str) -> None:
        item = Issue(kind, subject, detail)
        if item not in self._seen:
            self._seen.add(item)
            self.issues.append(item)

    def run(self, roots: Sequence[SetName]) -> None:
        """Open every set reachable from ``roots``, which all sit at level 0."""
        queue: deque[SetName] = deque()
        for root in roots:
            if root.canonical not in self.level:
                self.level[root.canonical] = 0
                self.names[root.canonical] = root
                queue.append(root)
        while queue:
            name = queue.popleft()
            key = name.canonical
            if name.has_peeras:
                self.issue("peeras", key, "a PeerAS component needs a peer to resolve")
                continue
            if self.level[key] > self.depth:
                self.issue("depth", key, f"not opened: nesting deeper than {self.depth}")
                continue
            views = list(self.store.set_views(name))
            if not views:
                self.issue("missing", key, f"no {name.kind} object in the store")
                continue
            self.views[key] = views
            self.order.append(key)
            if len(views) > 1:
                sources = ", ".join(sorted({view.source for view in views}))
                self.issue("ambiguous", key, f"{len(views)} definitions, sources: {sources}")
            self.edges.setdefault(key, set())
            for view in views:
                for entry in view.issues:
                    self.issue("unreadable", key, f"{entry.text!r}: {entry.reason}")
                for member in view.members:
                    child = member.name
                    if child is None or child.kind != self.kind:
                        continue
                    if child.any:
                        self.issue("universe", child.canonical, "predefined set (section 5.3)")
                        continue
                    self.edges[key].add(child.canonical)
                    if child.canonical not in self.level:
                        self.level[child.canonical] = self.level[key] + 1
                        self.names[child.canonical] = child
                        queue.append(child)

    def report_cycles(self) -> None:
        for group in _cycles(self.edges):
            self.issue("cycle", group[0], "sets in a cycle: " + ", ".join(group))


def _cycles(edges: dict[str, set[str]]) -> list[list[str]]:
    """Strongly connected groups with a cycle (size above 1, or a self loop), Tarjan style."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    found: list[list[str]] = []
    counter = 0
    for start in sorted(edges):
        if start in index:
            continue
        index[start] = low[start] = counter
        counter += 1
        stack.append(start)
        on_stack.add(start)
        work: list[tuple[str, list[str]]] = [(start, sorted(edges[start]))]
        while work:
            node, pending = work[-1]
            if pending:
                nxt = pending.pop()
                if nxt not in edges:
                    continue
                if nxt not in index:
                    index[nxt] = low[nxt] = counter
                    counter += 1
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, sorted(edges[nxt])))
                elif nxt in on_stack:
                    low[node] = min(low[node], index[nxt])
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                group = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    group.append(member)
                    if member == node:
                        break
                if len(group) > 1 or node in edges[node]:
                    found.append(sorted(group))
    return sorted(found)


def _referring_asns(
    store: Store, name: SetName, views: list[SetView], walk: _Walk | None = None
) -> set[int]:
    """AS numbers that join the as-set through ``mbrs-by-ref`` (RFC 2622 section 5.1).

    An aut-num that names the set and has a ``member-of`` or ``mnt-by`` value its view could not
    read is reported as ``unreadable`` on ``walk``: the unreadable value may be the one that
    would have admitted or refused it.
    """
    found: set[int] = set()
    for aut in store.aut_nums_referring(name):
        if walk is not None:
            for entry in aut.issues:
                walk.issue("unreadable", format_asn(aut.asn), f"{entry.text!r}: {entry.reason}")
        for view in views:
            if view.ref_any or set(aut.mnt_by) & set(view.mbrs_by_ref):
                found.add(aut.asn)
    return found


def _expand_as(roots: Sequence[SetName], store: Store, depth: int) -> tuple[set[int], _Walk]:
    """One walk from every root at once: the union of what each root would give alone."""
    walk = _Walk(store, "as-set", depth)
    walk.run(roots)
    asns: set[int] = set()
    for key, views in walk.views.items():
        for view in views:
            for member in view.members:
                if member.kind == "asn" and member.asn is not None:
                    asns.add(member.asn)
        asns |= _referring_asns(store, walk.names[key], views, walk)
    walk.report_cycles()
    return asns, walk


def _expand_rtrs(root: SetName, store: Store, depth: int) -> tuple[set[str], _Walk]:
    """Routers of an rtr-set: its members, nested rtr-sets and ``mbrs-by-ref`` (section 5.5)."""
    walk = _Walk(store, "rtr-set", depth)
    walk.run([root])
    routers: set[str] = set()
    for key, views in walk.views.items():
        for view in views:
            for member in view.members:
                if member.kind == "inet-rtr":
                    routers.add(member.text.lower())
                elif member.kind == "address":
                    routers.add(str(ipaddress.ip_address(member.text)))
            for router in store.inet_rtrs_referring(walk.names[key]):
                for entry in router.issues:
                    walk.issue("unreadable", router.name, f"{entry.text!r}: {entry.reason}")
                if view.ref_any or set(router.mnt_by) & set(view.mbrs_by_ref):
                    routers.add(router.name)
    walk.report_cycles()
    return routers, walk


def _routes_of(store: Store, asns: Iterable[int]) -> set[PrefixRange]:
    found: set[PrefixRange] = set()
    for asn in asns:
        for route in store.routes_originated_by(asn):
            length = route.prefix.prefixlen
            found.add(PrefixRange(route.prefix, length, length))
    return found


def _operate(items: Iterable[PrefixRange], operator: str | None) -> set[PrefixRange]:
    if operator is None:
        return set(items)
    return set(apply_operator(items, operator))


class _AskOnce:
    """A :class:`Store` that asks the one under it each question once, for one expansion.

    Route-set expansion walks as-sets many times over, so what they read is kept.
    """

    def __init__(self, store: Store) -> None:
        self._store = store
        self._sets: dict[tuple[str, str], Sequence[SetView]] = {}
        self._aut_nums: dict[str, Sequence[AutNumView]] = {}
        self._routes: dict[int, Sequence[RouteView]] = {}

    def set_views(self, name: SetName) -> Sequence[SetView]:
        key = (name.kind, name.canonical)
        if key not in self._sets:
            self._sets[key] = self._store.set_views(name)
        return self._sets[key]

    def aut_nums_referring(self, name: SetName) -> Sequence[AutNumView]:
        if name.canonical not in self._aut_nums:
            self._aut_nums[name.canonical] = self._store.aut_nums_referring(name)
        return self._aut_nums[name.canonical]

    def routes_referring(self, name: SetName) -> Sequence[RouteView]:
        return self._store.routes_referring(name)

    def inet_rtrs_referring(self, name: SetName) -> Sequence[InetRtrView]:
        return self._store.inet_rtrs_referring(name)

    def routes_originated_by(self, asn: int) -> Sequence[RouteView]:
        if asn not in self._routes:
            self._routes[asn] = self._store.routes_originated_by(asn)
        return self._routes[asn]


def _expand_routes(root: SetName, store: Store, depth: int) -> tuple[set[PrefixRange], _Walk]:
    store = _AskOnce(store)
    walk = _Walk(store, "route-set", depth)
    walk.run([root])
    children: dict[str, list[tuple[str, str | None]]] = {}
    result: dict[str, set[PrefixRange]] = {}
    # as-set walks already made, by (roots, remaining depth), for all route-sets. The same roots
    # at the same depth open the same sets, so a repeat would give the same AS numbers and no
    # issue not already listed. Walks from different roots are not merged: what is cut at the
    # depth limit, and which cycles are seen, belongs to each walk.
    walked: dict[tuple[frozenset[str], int], set[int]] = {}
    operated: dict[tuple[frozenset[str], int, str | None], set[PrefixRange]] = {}
    for key, views in walk.views.items():
        here: set[PrefixRange] = set()
        below: list[tuple[str, str | None]] = []
        # as-set members of this route-set, grouped by remaining depth and operator so that
        # one walk serves every member of a group: K as-sets that reach one chain of L as-sets
        # traverse K + L sets, not K * L. The operator distributes over the union (section 2).
        pending: dict[tuple[int, str | None], list[SetName]] = {}
        for view in views:
            for member in view.members:
                if member.kind == "prefix" and member.range is not None:
                    here.add(member.range)
                elif member.kind == "asn" and member.asn is not None:
                    here |= _operate(_routes_of(store, [member.asn]), member.operator)
                elif member.kind == "as-set" and member.name is not None:
                    if member.name.any:
                        walk.issue(
                            "universe", member.name.canonical, "predefined set (section 5.3)"
                        )
                        continue
                    group = (depth - walk.level[key] - 1, member.operator)
                    pending.setdefault(group, []).append(member.name)
                elif (
                    member.kind == "route-set"
                    and member.name is not None
                    and member.name.canonical in walk.level
                ):
                    below.append((member.name.canonical, member.operator))
            for route in store.routes_referring(walk.names[key]):
                for entry in route.issues:
                    walk.issue("unreadable", str(route.prefix), f"{entry.text!r}: {entry.reason}")
                if view.ref_any or set(route.mnt_by) & set(view.mbrs_by_ref):
                    length = route.prefix.prefixlen
                    here.add(PrefixRange(route.prefix, length, length))
        for (remaining, operator), roots in pending.items():
            shared = (frozenset(name.canonical for name in roots), remaining)
            if shared not in walked:
                walked[shared], inner = _expand_as(roots, store, remaining)
                for item in inner.issues:
                    walk.issue(item.kind, item.subject, item.detail)
            if (*shared, operator) not in operated:
                routes = _routes_of(store, walked[shared])
                operated[*shared, operator] = _operate(routes, operator)
            here |= operated[*shared, operator]
        result[key] = here
        children[key] = below
    changed = True
    while changed:
        changed = False
        for key, below in children.items():
            for child, operator in below:
                if child not in result:
                    continue
                gained = _operate(result[child], operator) - result[key]
                if gained:
                    result[key] |= gained
                    changed = True
    walk.report_cycles()
    return result.get(root.canonical, set()), walk


def expand(name: str, store: Store, depth: int = 32) -> Expansion:
    """Expand an as-set, a route-set or an rtr-set to its members (RFC 2622 section 5).

    ``name`` may be hierarchical. An as-set gives AS numbers; a route-set gives address prefix
    ranges, with AS numbers and as-sets in it replaced by the routes they originate (section
    5.3); an rtr-set gives router names and addresses (section 5.5). ``depth`` is how many levels of nested sets are opened below ``name``; the module
    docstring lists everything reported instead of guessed. ``ValueError`` for a name that is
    not a set name, is ``as-any`` or ``rs-any`` (the predefined sets are never expanded), or
    names a class that has no members to expand.
    """
    if depth < 0:
        raise ValueError("depth must not be negative")
    parsed = parse_set_name(name, allow_any=True)
    if parsed.any:
        raise ValueError(f"{parsed.canonical} is the predefined set of everything: not expanded")
    if parsed.kind == "as-set":
        asns, walk = _expand_as([parsed], store, depth)
        return _result(parsed, frozenset(asns), frozenset(), walk)
    if parsed.kind == "route-set":
        ranges, walk = _expand_routes(parsed, store, depth)
        return _result(parsed, frozenset(), frozenset(ranges), walk)
    if parsed.kind == "rtr-set":
        routers, walk = _expand_rtrs(parsed, store, depth)
        return _result(parsed, frozenset(), frozenset(), walk, frozenset(routers))
    raise ValueError(f"{parsed.kind} names are not expanded to members: {parsed.canonical}")


def _result(
    name: SetName,
    asns: frozenset[int],
    ranges: frozenset[PrefixRange],
    walk: _Walk,
    routers: frozenset[str] = frozenset(),
) -> Expansion:
    sources = sorted({view.source for views in walk.views.values() for view in views})
    return Expansion(
        name=name.canonical,
        kind=name.kind,
        asns=asns,
        ranges=ranges,
        sets=tuple(walk.order),
        sources=tuple(sources),
        issues=tuple(walk.issues),
        routers=routers,
    )


def report(expansion: Expansion) -> str:
    """A plain text report of an expansion: size, completeness and every issue, in order."""
    lines = [
        f"{expansion.name} ({expansion.kind}): "
        + ("complete" if expansion.complete else "INCOMPLETE"),
        f"sets opened: {len(expansion.sets)}",
    ]
    if expansion.kind == "as-set":
        lines.append(f"AS numbers: {len(expansion.asns)}")
        lines.append(" ".join(format_asn(a) for a in sorted(expansion.asns)))
    elif expansion.kind == "rtr-set":
        lines.append(f"routers: {len(expansion.routers)}")
        lines.append(" ".join(sorted(expansion.routers)))
    else:
        lines.append(f"prefix ranges: {len(expansion.ranges)}")
    lines.append("sources: " + (", ".join(expansion.sources) or "none"))
    lines.extend(f"{issue.kind}: {issue.subject}: {issue.detail}" for issue in expansion.issues)
    return "\n".join(lines) + "\n"
