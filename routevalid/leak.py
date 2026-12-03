"""role and relationship checks on AS paths (RFC 9234).

The OTC ingress and egress procedures (RFC 9234 section 5) are implemented; every other object in
this module is a placeholder until the milestone named in ROADMAP.md lands. A stub raises instead of returning a plausible empty value: a protocol library that silently
answers nothing is worse than one that refuses to answer.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

    LeakVerdict = Any  # placeholder: give it a real type in the milestone that needs it
    Relationships = Any  # placeholder: give it a real type in the milestone that needs it

__all__ = [
    "MAX_ASN",
    "OtcEgress",
    "OtcIngress",
    "check_path",
    "otc_check_egress",
    "otc_check_ingress",
]

MAX_ASN = 2**32 - 1

# RFC 9234 Table 1 values, what the neighbour is to us (the Role it advertised).
_PROVIDER, _RS, _RS_CLIENT, _CUSTOMER, _PEER = 0, 1, 2, 3, 4


def _role(value: int) -> int:
    if isinstance(value, bool) or value not in (_PROVIDER, _RS, _RS_CLIENT, _CUSTOMER, _PEER):
        raise ValueError(f"BGP Role value {value!r} is unassigned (RFC 9234 Table 1)")
    return value


def _asn(value: int | None, what: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_ASN:
        raise ValueError(f"{what} must be an integer 0..{MAX_ASN}, not {value!r}")


@dataclass(frozen=True, slots=True)
class OtcIngress:
    """The outcome of the RFC 9234 section 5 ingress procedure.

    ``ineligible`` is a route leak that MUST be considered ineligible (steps 1 and 2).
    ``add_otc`` is the value step 3 says to attach when the route had none, else None.
    """

    ineligible: bool
    add_otc: int | None = None
    reason: str = ""


def otc_check_ingress(remote_role: int, remote_asn: int, otc: int | None) -> OtcIngress:
    """RFC 9234 section 5 ingress procedure for a route received from the remote AS.

    ``remote_role`` is what the remote AS is to us, as a Table 1 value (Provider 0, RS 1,
    RS-Client 2, Customer 3, Peer 4); ``otc`` is the received OTC value or None when absent.
    A route with OTC from a Customer or an RS-Client is a leak (step 1); with an OTC that is not
    the Peer's own AS from a Peer it is a leak (step 2); with no OTC from a Provider, Peer or RS it
    gets ``remote_asn`` (step 3). Any other OTC is preserved unchanged. The procedure applies only
    to AFI 1 and 2 with SAFI 1; the caller decides that. A malformed OTC (length not 4) is
    treat-as-withdraw (RFC 7606) and is the attribute parser's to refuse, not this function's.

    Raises:
        ValueError: ``remote_role`` is unassigned, or an ASN is outside 0..4294967295.
    """
    _role(remote_role)
    _asn(remote_asn, "remote_asn")
    _asn(otc, "otc")
    if remote_role in (_CUSTOMER, _RS_CLIENT) and otc is not None:
        return OtcIngress(True, None, "OTC received from a Customer or RS-Client (step 1)")
    if remote_role == _PEER and otc is not None and otc != remote_asn:
        return OtcIngress(True, None, f"OTC {otc} from a Peer is not its AS {remote_asn} (step 2)")
    if otc is None and remote_role in (_PROVIDER, _PEER, _RS):
        return OtcIngress(False, remote_asn)
    return OtcIngress(False)


@dataclass(frozen=True, slots=True)
class OtcEgress:
    """The outcome of the RFC 9234 section 5 egress procedure.

    ``advertise`` is False when the route MUST NOT be propagated; ``otc`` is the value the
    advertised route carries (None for none).
    """

    advertise: bool
    otc: int | None = None
    reason: str = ""


def otc_check_egress(remote_role: int, local_asn: int, otc: int | None) -> OtcEgress:
    """RFC 9234 section 5 egress procedure for a route about to go to the remote AS.

    ``remote_role`` is what the neighbour the route goes to is to us (Table 1 value); ``otc`` is
    the route's current OTC or None. To a Customer, Peer or RS-Client a route with no OTC gets
    ``local_asn`` (step 1); a route that already has OTC is never propagated to a Provider, Peer or
    RS (step 2); once set, OTC is preserved unchanged, so a route to a Customer or RS-Client keeps
    its value. The confederation and Internet-facing-ASN egress rules need configuration this
    function is not given and are not applied.

    Raises:
        ValueError: ``remote_role`` is unassigned, or an ASN is outside 0..4294967295.
    """
    _role(remote_role)
    _asn(local_asn, "local_asn")
    _asn(otc, "otc")
    if otc is not None and remote_role in (_PROVIDER, _PEER, _RS):
        return OtcEgress(False, otc, "a route with OTC must not go to a Provider, Peer or RS")
    if otc is None and remote_role in (_CUSTOMER, _PEER, _RS_CLIENT):
        return OtcEgress(True, local_asn)
    return OtcEgress(True, otc)


def check_path(asn_path: list, relationships: Relationships) -> LeakVerdict:
    """Pending behaviour defined by RFC 9234.

    Not implemented yet. See the ``leak.check_path()`` row in ROADMAP.md; this stub
    raises on purpose so nothing downstream mistakes it for working code.
    """
    raise NotImplementedError("check_path() is not implemented: RFC 9234")
