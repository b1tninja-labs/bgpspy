"""Filter and peering expressions of RPSL (RFC 2622 sections 5.4 and 5.6, RFC 4012 section 2.5).

The grammar is Appendix B of RFC 2622, read through rfclib on 2026-12-23: ``filter`` is ``OR``
(also written as a space) over ``AND`` over ``NOT``; a filter operand is ``ANY``, an AS-path
regular expression in ``<`` and ``>``, a routing policy attribute, a filter-set name, or a
prefix operand (an AS number, ``PeerAS``, an as-set name, a route-set name or a braced
address-prefix list) with an optional range operator. ``peering`` is an AS expression, an
optional router expression and ``at`` and an optional router expression, or a peering-set
name; ``EXCEPT`` binds like ``AND`` (section 5.6). RFC 4012 sections 2.5.1 and 2.5.2 widen
the prefix list and the router operands to IPv6 for ``mp-filter`` and ``mp-peering``.

What this reads, and what it keeps as text: an AS-path regular expression and a routing
policy attribute such as ``community(NO_EXPORT)`` depend on the dictionary (section 7), so
each is kept as its source text and checked only for being non-empty. The grammar has no
``NOT`` in an AS or router expression, although the section 5.6 example (6) writes one; this
module follows the grammar and refuses it with a reason.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from .names import SetName, parse_asn, parse_set_name
from .ranges import PrefixRange, parse_operator, parse_prefix_range

__all__ = [
    "Filter",
    "FilterAny",
    "FilterAsPath",
    "FilterAttribute",
    "FilterBinary",
    "FilterNot",
    "FilterPrefixSet",
    "FilterRef",
    "PeerBinary",
    "PeerExpr",
    "PeerOperand",
    "Peering",
    "parse_filter",
    "parse_peering",
]

_TOKEN = re.compile(
    r"""\s*(?:
    (?P<set>\{[^{}]*\}(?:\^[^\s(){}<>]*)?)
  | (?P<aspath><[^<>]*>)
  | (?P<call>[A-Za-z][\w.-]*\([^()]*\))
  | (?P<paren>[()])
  | (?P<word>[^\s(){}<>]+)
  )""",
    re.VERBOSE,
)
_PLAIN_ASN = re.compile(r"as[0-9]+", re.IGNORECASE)
_DNS = re.compile(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+")
_OPERATORS = {"and", "or", "not", "except"}


@dataclass(frozen=True)
class FilterAny:
    """The keyword ``ANY``: every route."""


@dataclass(frozen=True)
class FilterPrefixSet:
    """A braced address-prefix list, with the range operator that followed ``}``, or ``None``."""

    ranges: tuple[PrefixRange, ...]
    operator: str | None = None


@dataclass(frozen=True)
class FilterRef:
    """An AS number, ``PeerAS``, a set name or a filter-set name, with an optional operator.

    ``kind`` is ``"asn"``, ``"peeras"``, ``"as-set"``, ``"route-set"`` or ``"filter-set"``.
    """

    kind: str
    text: str
    asn: int | None = None
    name: SetName | None = None
    operator: str | None = None


@dataclass(frozen=True)
class FilterAsPath:
    """An AS-path regular expression, ``pattern`` being the text between ``<`` and ``>``."""

    pattern: str


@dataclass(frozen=True)
class FilterAttribute:
    """A routing policy attribute test, kept as text (it depends on the dictionary)."""

    text: str


@dataclass(frozen=True)
class FilterNot:
    operand: Filter


@dataclass(frozen=True)
class FilterBinary:
    """``op`` is ``"and"`` or ``"or"``; a space between two operands is an ``or``."""

    op: str
    left: Filter
    right: Filter


Filter = (
    FilterAny
    | FilterPrefixSet
    | FilterRef
    | FilterAsPath
    | FilterAttribute
    | FilterNot
    | FilterBinary
)


@dataclass(frozen=True)
class PeerOperand:
    """One operand of an AS or router expression.

    ``kind`` is ``"asn"`` or ``"as-set"`` in an AS expression, and ``"address"``,
    ``"inet-rtr"`` or ``"rtr-set"`` in a router expression.
    """

    kind: str
    text: str
    asn: int | None = None
    name: SetName | None = None


@dataclass(frozen=True)
class PeerBinary:
    """``op`` is ``"and"``, ``"or"`` or ``"except"``."""

    op: str
    left: PeerExpr
    right: PeerExpr


PeerExpr = PeerOperand | PeerBinary


@dataclass(frozen=True)
class Peering:
    """One ``peering`` or ``mp-peering`` value.

    Either ``peering_set`` names a peering-set, or ``as_expression`` is set and the two router
    expressions are the optional one after it (``remote``) and the one after ``at`` (``local``).
    """

    text: str
    peering_set: SetName | None = None
    as_expression: PeerExpr | None = None
    remote: PeerExpr | None = None
    local: PeerExpr | None = None


def _tokens(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    position = 0
    text = text.strip()
    while position < len(text):
        match = _TOKEN.match(text, position)
        if match is None or match.end() == position:
            raise ValueError(f"cannot read {text[position:]!r}")
        kind = match.lastgroup or ""
        found.append((kind, match.group(kind)))
        position = match.end()
        while position < len(text) and text[position].isspace():
            position += 1
    return found


def _split_operator(text: str) -> tuple[str, str | None]:
    head, caret, tail = text.partition("^")
    if not caret:
        return text, None
    parse_operator("^" + tail)
    return head, "^" + tail


class _FilterParser:
    def __init__(self, text: str, *, multiprotocol: bool, warnings: list[str]) -> None:
        self.tokens = _tokens(text)
        self.index = 0
        self.multiprotocol = multiprotocol
        self.warnings = warnings

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def keyword(self) -> str | None:
        token = self.peek()
        if token is not None and token[0] == "word" and token[1].lower() in _OPERATORS:
            return token[1].lower()
        return None

    def parse(self) -> Filter:
        if not self.tokens:
            raise ValueError("an empty filter")
        result = self.parse_or()
        if self.peek() is not None:
            raise ValueError(f"unexpected {self.peek()[1]!r}")  # type: ignore[index]
        return result

    def parse_or(self) -> Filter:
        left = self.parse_and()
        while True:
            token = self.peek()
            if token is None or token == ("paren", ")"):
                return left
            if self.keyword() == "or":
                self.index += 1
            elif self.keyword() is not None:
                raise ValueError(f"unexpected {token[1]!r}")
            left = FilterBinary("or", left, self.parse_and())

    def parse_and(self) -> Filter:
        left = self.parse_factor()
        while self.keyword() == "and":
            self.index += 1
            left = FilterBinary("and", left, self.parse_factor())
        return left

    def parse_factor(self) -> Filter:
        token = self.peek()
        if token is None:
            raise ValueError("the filter ends where an operand is expected")
        if self.keyword() == "not":
            self.index += 1
            return FilterNot(self.parse_factor())
        if token == ("paren", "("):
            self.index += 1
            inner = self.parse_or()
            if self.peek() != ("paren", ")"):
                raise ValueError("a '(' has no closing ')'")
            self.index += 1
            return inner
        if token == ("paren", ")"):
            raise ValueError("a ')' without a '('")
        self.index += 1
        return self.operand(*token)

    def operand(self, kind: str, text: str) -> Filter:
        if kind == "aspath":
            pattern = text[1:-1].strip()
            if not pattern:
                raise ValueError("an empty AS-path expression")
            return FilterAsPath(pattern)
        if kind == "call":
            return FilterAttribute(text)
        if kind == "set":
            return self.prefix_set(text)
        if self.keyword_text(text) == "any":
            return FilterAny()
        head, operator = _split_operator(text)
        if _PLAIN_ASN.fullmatch(head):
            return FilterRef("asn", text, asn=parse_asn(head), operator=operator)
        if head.lower() == "peeras":
            return FilterRef("peeras", text, operator=operator)
        name = parse_set_name(head, allow_any=True)
        if name.kind not in ("as-set", "route-set", "filter-set"):
            raise ValueError(f"a {name.kind} name is not a filter operand")
        if name.kind == "filter-set" and operator is not None:
            raise ValueError("a range operator does not apply to a filter-set name")
        return FilterRef(name.kind, text, name=name, operator=operator)

    @staticmethod
    def keyword_text(text: str) -> str:
        return text.lower()

    def prefix_set(self, text: str) -> FilterPrefixSet:
        body, _, tail = text[1:].partition("}")
        operator = None
        if tail:
            parse_operator(tail)
            operator = tail
        ranges: list[PrefixRange] = []
        for part in body.split(","):
            item = part.strip()
            if not item:
                if body.strip():
                    raise ValueError("an empty element in an address-prefix list")
                continue
            parsed = parse_prefix_range(item)
            if parsed.network.version == 6 and not self.multiprotocol:
                self.warnings.append(f"{item}: IPv6 prefix in filter; RFC 4012 uses mp-filter")
            ranges.append(parsed)
        return FilterPrefixSet(tuple(ranges), operator)


def parse_filter(
    text: str, *, multiprotocol: bool = False, warnings: list[str] | None = None
) -> Filter:
    """Parse a ``filter`` (RFC 2622 section 5.4) or, with ``multiprotocol``, an ``mp-filter``.

    ``ValueError`` explains a refusal. An IPv6 prefix in a plain filter is kept and added to
    ``warnings`` when a list is given, because the grammar allows IPv4 there only and
    registries hold such objects.
    """
    return _FilterParser(
        text, multiprotocol=multiprotocol, warnings=warnings if warnings is not None else []
    ).parse()


class _PeeringParser:
    def __init__(self, tokens: list[tuple[str, str]], *, multiprotocol: bool) -> None:
        self.tokens = tokens
        self.index = 0
        self.multiprotocol = multiprotocol

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def word(self, *wanted: str) -> str | None:
        token = self.peek()
        if token is not None and token[0] == "word" and token[1].lower() in wanted:
            return token[1].lower()
        return None

    def expression(self, operand_of) -> PeerExpr:
        left = self.term(operand_of)
        while self.word("or"):
            self.index += 1
            left = PeerBinary("or", left, self.term(operand_of))
        return left

    def term(self, operand_of) -> PeerExpr:
        left = self.factor(operand_of)
        while (keyword := self.word("and", "except")) is not None:
            self.index += 1
            left = PeerBinary(keyword, left, self.factor(operand_of))
        return left

    def factor(self, operand_of) -> PeerExpr:
        token = self.peek()
        if token is None:
            raise ValueError("the peering ends where an operand is expected")
        if token == ("paren", "("):
            self.index += 1
            inner = self.expression(operand_of)
            if self.peek() != ("paren", ")"):
                raise ValueError("a '(' has no closing ')'")
            self.index += 1
            return inner
        if token[0] != "word":
            raise ValueError(f"unexpected {token[1]!r}")
        if token[1].lower() == "not":
            raise ValueError("NOT is not part of the Appendix B peering grammar")
        self.index += 1
        return operand_of(token[1])

    def starts_router(self) -> bool:
        token = self.peek()
        return token is not None and token != ("paren", ")") and self.word("at") is None

    def as_operand(self, text: str) -> PeerOperand:
        if _PLAIN_ASN.fullmatch(text):
            return PeerOperand("asn", text, asn=parse_asn(text))
        name = parse_set_name(text, allow_any=True)
        if name.kind != "as-set":
            raise ValueError(f"a {name.kind} name is not an AS expression operand")
        return PeerOperand("as-set", text, name=name)

    def router_operand(self, text: str) -> PeerOperand:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            address = None
        if address is not None:
            if address.version == 6 and not self.multiprotocol:
                raise ValueError("an IPv6 address needs mp-peering (RFC 4012 section 2.5.1)")
            return PeerOperand("address", text)
        if text.lower().startswith("rtrs-") or ":" in text:
            name = parse_set_name(text)
            if name.kind != "rtr-set":
                raise ValueError(f"a {name.kind} name is not a router expression operand")
            return PeerOperand("rtr-set", text, name=name)
        if _DNS.fullmatch(text) is None:
            raise ValueError("not a router address, DNS name or rtr-set name")
        return PeerOperand("inet-rtr", text.lower())


def parse_peering(text: str, *, multiprotocol: bool = False) -> Peering:
    """Parse a ``peering`` (RFC 2622 section 5.6) or, with ``multiprotocol``, an ``mp-peering``.

    ``ValueError`` explains a refusal, including a ``NOT`` (the grammar has none) and an IPv6
    router address in a plain ``peering``.
    """
    tokens = _tokens(text)
    if not tokens:
        raise ValueError("an empty peering")
    if len(tokens) == 1 and tokens[0][0] == "word" and "prng-" in tokens[0][1].lower():
        name = parse_set_name(tokens[0][1])
        if name.kind != "peering-set":
            raise ValueError(f"a {name.kind} name is not a peering-set name")
        return Peering(" ".join(text.split()), peering_set=name)
    parser = _PeeringParser(tokens, multiprotocol=multiprotocol)
    as_expression = parser.expression(parser.as_operand)
    remote = local = None
    if parser.starts_router():
        remote = parser.expression(parser.router_operand)
    if parser.word("at"):
        parser.index += 1
        local = parser.expression(parser.router_operand)
    if parser.peek() is not None:
        raise ValueError(f"unexpected {parser.peek()[1]!r}")  # type: ignore[index]
    return Peering(" ".join(text.split()), None, as_expression, remote, local)
