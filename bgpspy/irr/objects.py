"""Typed views of RPSL objects: route, route6, aut-num and the set classes (RFC 2622, RFC 4012).

:mod:`bgpspy.irr.parser` returns text. A view reads one parsed :class:`~bgpspy.irr.parser.RpslObject`
into the fields set expansion needs, and keeps what it cannot read as an issue rather than
dropping it: a member the view could not parse is listed in ``issues`` with the reason, so a
caller can tell an empty set from a set whose members were unreadable.

Sources, all read through rfclib:

* route (RFC 2622 section 4, Figure 7): ``route`` and ``origin`` form the class key,
  ``member-of`` lists route-set names, ``mnt-by`` the maintainers;
* route6 (RFC 4012 section 3): the same with an IPv6 prefix in ``route6``;
* as-set (RFC 2622 section 5.1): ``members`` are AS numbers or as-set names, and
  ``mbrs-by-ref`` names maintainers or ``ANY``; RFC 4012 section 4.1 leaves the class as is;
* route-set (RFC 2622 sections 5.2 and 5.3, Figure 12): ``members`` are address prefix
  ranges, route-set names, AS numbers and as-set names, each optionally followed by a range
  operator; RFC 4012 section 4.2 adds ``mp-members`` for IPv4 and IPv6 ranges;
* rtr-set (RFC 2622 section 5.5, Figure 18; RFC 4012 section 4.6);
* filter-set (RFC 2622 section 5.4, Figure 16; RFC 4012 section 4.3): one ``filter`` or one
  ``mp-filter``, never both (the RFC says implementations should reject such an object);
* peering-set (RFC 2622 section 5.6, Figure 21; RFC 4012 section 4.4): ``peering`` and
  ``mp-peering`` values, at least one. Their syntax is the Appendix B grammar, read by
  :mod:`bgpspy.irr.exprs`.

Policy beyond the RFCs: names are upper-cased (RPSL is case insensitive); an IPv6 prefix in a
route-set ``members`` attribute is kept and flagged in ``warnings``, because RFC 2622 allows
only IPv4 there and RFC 4012 moved IPv6 to ``mp-members`` yet registries hold such objects.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .exprs import Filter, Peering, parse_filter, parse_peering
from .names import SetName, parse_asn, parse_set_name, validate_object_name
from .ranges import PrefixRange, parse_operator, parse_prefix, parse_prefix_range

if TYPE_CHECKING:
    from .parser import RpslObject

__all__ = [
    "AutNumView",
    "FilterSetView",
    "InetRtrView",
    "Member",
    "MemberIssue",
    "PeeringSetView",
    "RouteView",
    "SetView",
    "aut_num_view",
    "filter_set_view",
    "inet_rtr_view",
    "matches_prefix",
    "peering_set_view",
    "route_view",
    "set_view",
]

_INET_RTR_NAME = re.compile(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*")
_PLAIN_ASN = re.compile(r"as[0-9]+", re.IGNORECASE)


@dataclass(frozen=True)
class MemberIssue:
    """A list element the view could not read, with the reason; the text is never lost."""

    text: str
    reason: str


@dataclass(frozen=True)
class Member:
    """One element of a ``members`` or ``mp-members`` list.

    ``kind`` is ``"asn"``, ``"as-set"``, ``"route-set"``, ``"rtr-set"``, ``"prefix"``,
    ``"address"`` (an IPv4 or IPv6 router address) or ``"inet-rtr"``. ``operator`` is the
    range operator text (``"^+"``) that followed an AS number or a set name, or ``None``.
    A prefix keeps its own operator inside ``range``.
    """

    kind: str
    text: str
    asn: int | None = None
    name: SetName | None = None
    range: PrefixRange | None = None
    operator: str | None = None


@dataclass(frozen=True)
class SetView:
    """An as-set, route-set or rtr-set object read into typed members."""

    cls: str
    name: SetName
    members: tuple[Member, ...]
    mbrs_by_ref: tuple[str, ...]
    ref_any: bool
    source: str
    issues: tuple[MemberIssue, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class RouteView:
    """A route or route6 object (RFC 2622 section 4, RFC 4012 section 3)."""

    prefix: ipaddress.IPv4Network | ipaddress.IPv6Network
    origin: int
    member_of: tuple[SetName, ...]
    mnt_by: tuple[str, ...]
    source: str
    issues: tuple[MemberIssue, ...] = ()


@dataclass(frozen=True)
class AutNumView:
    """An aut-num object, reduced to what as-set ``mbrs-by-ref`` needs (RFC 2622 section 5.1)."""

    asn: int
    member_of: tuple[SetName, ...]
    mnt_by: tuple[str, ...]
    source: str
    issues: tuple[MemberIssue, ...] = ()


@dataclass(frozen=True)
class InetRtrView:
    """An inet-rtr object, reduced to what rtr-set ``mbrs-by-ref`` needs (RFC 2622 section 5.5)."""

    name: str
    member_of: tuple[SetName, ...]
    mnt_by: tuple[str, ...]
    source: str
    issues: tuple[MemberIssue, ...] = ()


@dataclass(frozen=True)
class FilterSetView:
    """A filter-set object (RFC 2622 section 5.4, RFC 4012 section 4.3).

    ``expression`` is the parsed ``filter`` or ``mp-filter`` (``multiprotocol`` says which),
    or ``None`` when it could not be read, in which case ``issues`` holds the reason and
    ``text`` the value as written.
    """

    name: SetName
    text: str
    expression: Filter | None
    multiprotocol: bool
    source: str
    issues: tuple[MemberIssue, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class PeeringSetView:
    """A peering-set object (RFC 2622 section 5.6, RFC 4012 section 4.4).

    ``peerings`` holds the ``peering`` values and then the ``mp-peering`` values, each in the
    order written; ``mp_peerings`` is how many of the tail came from ``mp-peering``.
    """

    name: SetName
    peerings: tuple[Peering, ...]
    mp_peerings: int
    source: str
    issues: tuple[MemberIssue, ...] = ()


def _elements(values: list[str]) -> list[str]:
    """Split attribute values into comma-separated list elements (RFC 2622 section 2)."""
    found: list[str] = []
    for value in values:
        for part in value.replace("\n", " ").split(","):
            text = part.strip()
            if text:
                found.append(text)
    return found


def _names(values: list[str], kind: str, issues: list[MemberIssue]) -> tuple[SetName, ...]:
    result: list[SetName] = []
    for text in _elements(values):
        try:
            name = parse_set_name(text)
        except ValueError as error:
            issues.append(MemberIssue(text, str(error)))
            continue
        if name.kind != kind:
            issues.append(MemberIssue(text, f"expected a {kind} name, found a {name.kind} name"))
            continue
        result.append(name)
    return tuple(result)


def _maintainers(values: list[str], issues: list[MemberIssue]) -> tuple[str, ...]:
    found: list[str] = []
    for text in _elements(values):
        if text.upper() == "ANY":
            found.append("ANY")
            continue
        try:
            found.append(validate_object_name(text))
        except ValueError as error:
            issues.append(MemberIssue(text, str(error)))
    return tuple(found)


def _single(obj: RpslObject, attribute: str) -> str:
    values = obj.get(attribute)
    if len(values) != 1 or not values[0].strip():
        raise ValueError(f"{obj.cls} object needs exactly one {attribute} attribute")
    return " ".join(values[0].split())


def route_view(obj: RpslObject) -> RouteView:
    """Read a ``route`` or ``route6`` object (RFC 2622 section 4, RFC 4012 section 3).

    ``ValueError`` when the class is neither, when ``route`` or ``route6`` or ``origin`` is
    missing, repeated or unreadable (a range operator is not part of an address prefix,
    section 4 Figure 7), or when the prefix family does not match the class
    (an IPv6 prefix in ``route``, an IPv4 prefix in ``route6``).
    """
    if obj.cls not in ("route", "route6"):
        raise ValueError(f"not a route or route6 object: {obj.cls!r}")
    prefix = parse_prefix(_single(obj, obj.cls))
    wanted = 4 if obj.cls == "route" else 6
    if prefix.version != wanted:
        raise ValueError(f"{obj.cls} object holds an IPv{prefix.version} prefix")
    origin = parse_asn(_single(obj, "origin"))
    issues: list[MemberIssue] = []
    member_of = _names(obj.get("member-of"), "route-set", issues)
    mnt_by = _maintainers(obj.get("mnt-by"), issues)
    return RouteView(prefix, origin, member_of, mnt_by, obj.source, tuple(issues))


def aut_num_view(obj: RpslObject) -> AutNumView:
    """Read an ``aut-num`` object's key, ``member-of`` and ``mnt-by`` (RFC 2622 section 5.1)."""
    if obj.cls != "aut-num":
        raise ValueError(f"not an aut-num object: {obj.cls!r}")
    asn = parse_asn(_single(obj, "aut-num"))
    issues: list[MemberIssue] = []
    member_of = _names(obj.get("member-of"), "as-set", issues)
    mnt_by = _maintainers(obj.get("mnt-by"), issues)
    return AutNumView(asn, member_of, mnt_by, obj.source, tuple(issues))


def _router_name(text: str) -> str | None:
    """An inet-rtr ``<dns-name>`` (RFC 2622 section 9) in lower case, or ``None``.

    The trailing dot of an absolute name (RFC 1034 section 3.1) is dropped, so that both
    spellings of one router compare equal.
    """
    name = text.removesuffix(".")
    return name.lower() if _INET_RTR_NAME.fullmatch(name) else None


def inet_rtr_view(obj: RpslObject) -> InetRtrView:
    """Read an ``inet-rtr`` object's key, ``member-of`` and ``mnt-by`` (RFC 2622 section 5.5).

    The name is lower-cased, as DNS names are. ``ValueError`` when the class is not inet-rtr or
    the key is missing, repeated or not a router name.
    """
    if obj.cls != "inet-rtr":
        raise ValueError(f"not an inet-rtr object: {obj.cls!r}")
    key = _single(obj, "inet-rtr")
    name = _router_name(key)
    if name is None:
        raise ValueError(f"not an inet-rtr name: {key!r}")
    issues: list[MemberIssue] = []
    member_of = _names(obj.get("member-of"), "rtr-set", issues)
    mnt_by = _maintainers(obj.get("mnt-by"), issues)
    return InetRtrView(name, member_of, mnt_by, obj.source, tuple(issues))


def _split_operator(text: str) -> tuple[str, str | None]:
    head, caret, tail = text.partition("^")
    if not caret:
        return text, None
    parse_operator("^" + tail)  # raises ValueError for a second operator or a bad one
    return head, "^" + tail


def _member(cls: str, text: str, *, multiprotocol: bool, warnings: list[str]) -> Member:
    """Classify one list element of a set object; ``ValueError`` explains a refusal."""
    if cls == "rtr-set":
        return _rtr_member(text, multiprotocol=multiprotocol)
    if "/" in text:
        if cls != "route-set":
            raise ValueError("an address prefix is not a member of an as-set")
        item = parse_prefix_range(text)
        if item.network.version == 6 and not multiprotocol:
            warnings.append(f"{text}: IPv6 prefix in members; RFC 4012 section 4.2 uses mp-members")
        return Member("prefix", text, range=item)
    head, operator = _split_operator(text)
    if cls == "as-set" and operator is not None:
        raise ValueError("a range operator is not allowed in an as-set")
    if _PLAIN_ASN.fullmatch(head):
        return Member("asn", text, asn=parse_asn(head), operator=operator)
    name = parse_set_name(head, allow_any=True)
    allowed = {"as-set"} if cls == "as-set" else {"as-set", "route-set"}
    if name.kind not in allowed:
        raise ValueError(f"a {name.kind} name is not a member of a {cls}")
    return Member(name.kind, text, name=name, operator=operator)


def _rtr_member(text: str, *, multiprotocol: bool) -> Member:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        address = None
    if address is not None:
        if address.version == 6 and not multiprotocol:
            raise ValueError("an IPv6 address needs mp-members (RFC 4012 section 4.6)")
        return Member("address", text)
    # A set name has no dot, so "rtrs-1.example.net" is a router's DNS name, not a set.
    if ":" in text or (text.lower().startswith("rtrs-") and "." not in text):
        name = parse_set_name(text)
        if name.kind != "rtr-set":
            raise ValueError(f"a {name.kind} name is not a member of an rtr-set")
        return Member("rtr-set", text, name=name)
    router = _router_name(text)
    if router is None:
        raise ValueError("not an inet-rtr name, router address or rtr-set name")
    return Member("inet-rtr", router)


def set_view(obj: RpslObject) -> SetView:
    """Read an ``as-set``, ``route-set`` or ``rtr-set`` object (RFC 2622 section 5, RFC 4012).

    ``members`` and, for route-set and rtr-set, ``mp-members`` are read in the order they
    appear. An element that cannot be read is listed in ``issues`` and the rest are kept.
    ``mbrs-by-ref`` is a list of maintainer names or ``ANY`` (section 5.1). ``ValueError``
    when the class is not one of the three, or the key is missing, repeated, not a valid
    name of that class, or one of the reserved ``as-any`` and ``rs-any``.
    """
    if obj.cls not in ("as-set", "route-set", "rtr-set"):
        raise ValueError(f"not a set object this module reads: {obj.cls!r}")
    name = parse_set_name(_single(obj, obj.cls))
    if name.kind != obj.cls:
        raise ValueError(f"{obj.cls} object carries a {name.kind} name")
    members: list[Member] = []
    issues: list[MemberIssue] = []
    warnings: list[str] = []
    attributes = [("members", False)]
    if obj.cls != "as-set":
        attributes.append(("mp-members", True))
    for attribute, multiprotocol in attributes:
        for text in _elements(obj.get(attribute)):
            try:
                members.append(
                    _member(obj.cls, text, multiprotocol=multiprotocol, warnings=warnings)
                )
            except ValueError as error:
                issues.append(MemberIssue(text, str(error)))
    refs = _maintainers(obj.get("mbrs-by-ref"), issues)
    return SetView(
        cls=obj.cls,
        name=name,
        members=tuple(members),
        mbrs_by_ref=tuple(r for r in refs if r != "ANY"),
        ref_any="ANY" in refs,
        source=obj.source,
        issues=tuple(issues),
        warnings=tuple(warnings),
    )


def filter_set_view(obj: RpslObject) -> FilterSetView:
    """Read a ``filter-set`` object (RFC 2622 section 5.4, RFC 4012 section 4.3).

    ``ValueError`` when the class is not filter-set, the key is missing, repeated or not a
    ``fltr-`` name, when neither ``filter`` nor ``mp-filter`` is present, when either is
    repeated, or when both are present (RFC 4012 section 4.3: the meaning is undefined and
    implementations should reject it). A filter that does not parse is not an error: the view
    keeps its text, sets ``expression`` to ``None`` and lists the reason in ``issues``.
    """
    if obj.cls != "filter-set":
        raise ValueError(f"not a filter-set object: {obj.cls!r}")
    name = parse_set_name(_single(obj, "filter-set"))
    if name.kind != "filter-set":
        raise ValueError(f"filter-set object carries a {name.kind} name")
    plain, mp = obj.get("filter"), obj.get("mp-filter")
    if plain and mp:
        raise ValueError("filter-set has both filter and mp-filter (RFC 4012 section 4.3)")
    if not plain and not mp:
        raise ValueError("filter-set needs a filter or an mp-filter attribute")
    multiprotocol = bool(mp)
    text = _single(obj, "mp-filter" if multiprotocol else "filter")
    warnings: list[str] = []
    issues: list[MemberIssue] = []
    expression: Filter | None = None
    try:
        expression = parse_filter(text, multiprotocol=multiprotocol, warnings=warnings)
    except ValueError as error:
        issues.append(MemberIssue(text, str(error)))
    return FilterSetView(
        name, text, expression, multiprotocol, obj.source, tuple(issues), tuple(warnings)
    )


def peering_set_view(obj: RpslObject) -> PeeringSetView:
    """Read a ``peering-set`` object (RFC 2622 section 5.6, RFC 4012 section 4.4).

    ``ValueError`` when the class is not peering-set, the key is missing, repeated or not a
    ``prng-`` name, or when neither ``peering`` nor ``mp-peering`` is present. A value that
    does not parse is listed in ``issues`` and the others are kept.
    """
    if obj.cls != "peering-set":
        raise ValueError(f"not a peering-set object: {obj.cls!r}")
    name = parse_set_name(_single(obj, "peering-set"))
    if name.kind != "peering-set":
        raise ValueError(f"peering-set object carries a {name.kind} name")
    if not obj.get("peering") and not obj.get("mp-peering"):
        raise ValueError("peering-set needs a peering or an mp-peering attribute")
    peerings: list[Peering] = []
    issues: list[MemberIssue] = []
    mp_count = 0
    for attribute, multiprotocol in (("peering", False), ("mp-peering", True)):
        for value in obj.get(attribute):
            text = " ".join(value.split())
            try:
                peerings.append(parse_peering(text, multiprotocol=multiprotocol))
            except ValueError as error:
                issues.append(MemberIssue(text, str(error)))
            else:
                mp_count += multiprotocol
    return PeeringSetView(name, tuple(peerings), mp_count, obj.source, tuple(issues))


def matches_prefix(obj: RouteView | RpslObject, prefix: str) -> bool:
    """Whether ``obj`` is a route object for ``prefix`` itself (RFC 2622 section 4).

    ``obj`` is a route or route6 object, parsed or already a :class:`RouteView`. Its ``route``
    or ``route6`` value is the address prefix of the route it specifies (RFC 4012 section 3 for
    IPv6), so the match is equality of network and length: a covering or a more specific prefix
    is another route, and so is a prefix of the other family. Range operators belong to sets
    and filters (:func:`bgpspy.irr.ranges.contains`), not to route objects.

    ``ValueError`` when ``prefix`` is not an address prefix, or ``obj`` is not a readable route
    or route6 object: a refusal is never reported as "no match".
    """
    network = parse_prefix(prefix)
    view = obj if isinstance(obj, RouteView) else route_view(obj)
    return view.prefix == network
