"""RPSL object names, AS numbers and set names (RFC 2622 sections 2 and 5, Appendix B).

Reading rules, each from the RFC text read through rfclib:

* an ``<object-name>`` is letters, digits, ``_`` and ``-``; it starts with a letter and ends
  with a letter or a digit (section 2); the words in :data:`RESERVED` cannot be names;
* the prefixes ``as-``, ``rs-``, ``rtrs-``, ``fltr-`` and ``prng-`` are reserved for the five
  set classes (sections 2 and 5);
* a hierarchical set name is colon-separated components, each an AS number, ``PeerAS`` or a
  set name; at least one component must be a set name and all the set-name components must be
  of the same type (section 5, and the TKN_*NAME rules of Appendix B);
* ``as-any`` and ``rs-any`` are predefined sets (section 5.3) and reserved, so no object may
  carry them as its own name.

Policy beyond the RFC: RPSL is case insensitive (section 2), so names are returned in upper
case, which is how the grammar writes them. An AS number is ``AS`` and decimal digits only,
checked against the 32-bit range; the dotted ``asdot`` form is refused because the grammar
has no such token. A hierarchical name with a ``PeerAS`` component parses, and
:attr:`SetName.has_peeras` says it cannot be resolved without a peer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = [
    "PREFIXES",
    "RESERVED",
    "SetName",
    "format_asn",
    "parse_asn",
    "parse_set_name",
    "validate_object_name",
]

# RFC 2622 section 2: words reserved by RPSL, which cannot be used as names.
RESERVED = frozenset(
    {
        "any",
        "as-any",
        "rs-any",
        "peeras",
        "and",
        "or",
        "not",
        "atomic",
        "from",
        "to",
        "at",
        "action",
        "accept",
        "announce",
        "except",
        "refine",
        "networks",
        "into",
        "inbound",
        "outbound",
    }
)

# RFC 2622 sections 2 and 5: set-name prefix to class.
PREFIXES: dict[str, str] = {
    "as-": "as-set",
    "rs-": "route-set",
    "rtrs-": "rtr-set",
    "fltr-": "filter-set",
    "prng-": "peering-set",
}

_OBJECT_NAME = re.compile(r"[A-Za-z]([A-Za-z0-9_-]*[A-Za-z0-9])?")
_ASN = re.compile(r"AS([0-9]+)", re.IGNORECASE)
_MAX_ASN = 2**32 - 1


@dataclass(frozen=True)
class SetName:
    """A parsed set name in canonical (upper case) form.

    ``kind`` is the set class (``"as-set"``, ``"route-set"``, ...). ``components`` are the
    colon-separated parts. ``any`` is true for the predefined ``as-any`` and ``rs-any``.
    """

    kind: str
    components: tuple[str, ...]
    any: bool = False

    @property
    def canonical(self) -> str:
        return ":".join(self.components)

    @property
    def has_peeras(self) -> bool:
        return "PEERAS" in self.components

    @property
    def is_hierarchical(self) -> bool:
        return len(self.components) > 1


def parse_asn(text: str) -> int:
    """Parse ``ASx`` (RFC 2622 section 2) to its number; ``ValueError`` for anything else."""
    match = _ASN.fullmatch(text) if text.isascii() else None
    if match is None:
        raise ValueError(f"not an AS number: {text!r}")
    number = int(match.group(1))
    if number > _MAX_ASN:
        raise ValueError(f"AS number above {_MAX_ASN}: {text!r}")
    return number


def format_asn(number: int) -> str:
    """The RPSL form of an AS number, ``AS226`` (RFC 2622 section 2)."""
    if not 0 <= number <= _MAX_ASN:
        raise ValueError(f"AS number out of range: {number}")
    return f"AS{number}"


def validate_object_name(text: str) -> str:
    """Return ``text`` upper-cased if it is a valid ``<object-name>`` (RFC 2622 section 2).

    Refuses a name that is empty, not letters, digits, ``_`` and ``-``, not starting with a
    letter, not ending in a letter or digit, or one of the reserved words.
    """
    if not text.isascii() or _OBJECT_NAME.fullmatch(text) is None:
        raise ValueError(f"not a valid RPSL object name: {text!r}")
    if text.lower() in RESERVED:
        raise ValueError(f"{text!r} is a reserved RPSL word and cannot be a name")
    return text.upper()


def _set_kind(component: str) -> str | None:
    lowered = component.lower()
    for prefix, kind in PREFIXES.items():
        if lowered.startswith(prefix):
            return kind
    return None


def parse_set_name(text: str, *, allow_any: bool = False) -> SetName:
    """Parse a plain or hierarchical set name (RFC 2622 section 5 and Appendix B).

    ``ValueError`` when no component is a set name, when set-name components are of
    different types, when a component is neither an AS number, ``PeerAS`` nor a valid set
    name, or when the name is ``as-any`` or ``rs-any`` and ``allow_any`` is false. With
    ``allow_any`` the two predefined sets (section 5.3) parse, flagged ``any``.
    """
    if not text.isascii() or not text:
        raise ValueError(f"not a set name: {text!r}")
    lowered = text.lower()
    if lowered in ("as-any", "rs-any"):
        if not allow_any:
            raise ValueError(f"{text!r} is a predefined set, not a name an object can carry")
        return SetName(PREFIXES[lowered[:3]], (lowered.upper(),), any=True)
    kinds: set[str] = set()
    parts: list[str] = []
    for component in text.split(":"):
        if component.lower() == "peeras":
            parts.append("PEERAS")
        elif _ASN.fullmatch(component):
            parts.append(format_asn(parse_asn(component)))
        else:
            kind = _set_kind(component)
            if kind is None:
                raise ValueError(f"component {component!r} of {text!r} is not a set name")
            prefix_length = next(len(p) for p in PREFIXES if component.lower().startswith(p))
            tail = component[prefix_length:]
            if not tail or not re.fullmatch(r"[A-Za-z0-9_-]*[A-Za-z0-9]", tail):
                raise ValueError(f"component {component!r} of {text!r} is not a valid set name")
            if component.lower() in RESERVED:
                raise ValueError(f"component {component!r} of {text!r} is a reserved word")
            kinds.add(kind)
            parts.append(component.upper())
    if not kinds:
        raise ValueError(f"a hierarchical set name needs one set-name component: {text!r}")
    if len(kinds) > 1:
        raise ValueError(f"the set-name components of {text!r} are of different types")
    return SetName(next(iter(kinds)), tuple(parts))
