"""role and relationship checks on AS paths (RFC 9234).

The OTC ingress and egress procedures (RFC 9234 section 5) and `check_path`, which applies them and
the section 3.1 propagation rules to a whole AS path, are implemented. `infer_relationships` is not
written: see ROADMAP.md.
"""

from __future__ import annotations

import enum
import itertools
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .aspa import applicable, compress_path

__all__ = [
    "MAX_ASN",
    "LeakState",
    "LeakVerdict",
    "OtcEgress",
    "OtcIngress",
    "Relationships",
    "check_path",
    "otc_check_egress",
    "otc_check_ingress",
]

MAX_ASN = 2**32 - 1

# RFC 9234 Table 1 values, what the neighbour is to us (the Role it advertised).
_PROVIDER, _RS, _RS_CLIENT, _CUSTOMER, _PEER = 0, 1, 2, 3, 4

# RFC 9234 section 4.2 Table 2: the Role the other end of the session holds.
_PAIR = {
    _PROVIDER: _CUSTOMER,
    _CUSTOMER: _PROVIDER,
    _RS: _RS_CLIENT,
    _RS_CLIENT: _RS,
    _PEER: _PEER,
}

# Neighbours that section 3.1 lets an AS send only Customer-learned and locally originated routes.
_UPWARD = frozenset({_PROVIDER, _PEER, _RS})

Relationships = Mapping[tuple[int, int], int]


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


class LeakState(enum.Enum):
    """What `check_path` could establish from the evidence it was given."""

    LEAK = "leak detected"
    NO_LEAK_EVIDENT = "no leak evident"
    CANNOT_TELL = "cannot tell"


@dataclass(frozen=True, slots=True)
class LeakVerdict:
    """The outcome with the evidence that decided it.

    ``path`` is the AS_PATH with consecutive duplicates removed, in wire order (the origin last).
    ``suspects`` is set for a leak: the ASes, origin side first, of which at least one broke the
    rules; one member names the leaker. ``unknown_hops`` lists, as (sender, receiver) from the
    origin side, every hop with no declared Role, whatever the state.
    """

    state: LeakState
    path: tuple[int, ...]
    reason: str
    suspects: tuple[int, ...] = ()
    unknown_hops: tuple[tuple[int, int], ...] = ()


def _neighbor_role(relationships: Relationships, local: int, remote: int) -> int | None:
    """What ``remote`` is to ``local``, from either direction of the mapping, or None."""
    direct = relationships.get((local, remote))
    reverse = relationships.get((remote, local))
    if direct is not None:
        _role(direct)
    if reverse is None:
        return direct
    implied = _PAIR[_role(reverse)]
    if direct is not None and direct != implied:
        raise ValueError(
            f"the Roles declared for AS {local} and AS {remote} do not correspond "
            "(RFC 9234 Table 2)"
        )
    return implied


def check_path(
    asn_path: Sequence[int],
    relationships: Relationships,
    *,
    local_asn: int | None = None,
    otc: int | None = None,
    afi: int = 1,
    safi: int = 1,
) -> LeakVerdict:
    """Look for a route leak in an AS path, from declared Roles and the OTC attribute (RFC 9234).

    ``asn_path`` is the AS_PATH as received, neighbour first and origin last. It holds single AS
    numbers only: AS_SET and confederation segments have no place in it and must not be flattened
    into it. ``relationships[(a, b)]`` is the Table 1 Role value ``b`` holds as seen from ``a``
    (``b`` is a's Customer, Peer, and so on); one direction per pair is enough, the other follows
    from Table 2. Leave out a pair whose Role is not known, including a Complex relationship, for
    which section 6 forbids Roles. ``local_asn``, when given, adds the hop from the neighbour to
    this AS. ``otc`` is the received OTC value or None; it is ignored unless ``afi`` and ``safi``
    are 1 or 2 and 1 (section 5).

    The rules applied:

    * section 3.1: a route that did not come from a Customer (and was not originated) MUST NOT go
      to a Provider, Peer or RS. A hop that did this anywhere before an upward or lateral hop
      means a leak, even if hops between the two are unknown; then ``suspects`` has several ASes;
    * section 5: the AS named by OTC sent the route to a Customer, Peer or RS-Client, so it must
      not later go to a Provider, Peer or RS; with ``local_asn``, ingress steps 1 and 2 apply.
      OTC is also taken as evidence that an undeclared hop of that AS was not to a Provider or RS.

    The result is ``LEAK`` when the known hops and OTC show one, ``NO_LEAK_EVIDENT`` when no Role
    the unknown hops could have would make one, and ``CANNOT_TELL`` otherwise, and also for an
    empty path or when the OTC AS is not in the path and some hop may be upward or lateral.
    ``NO_LEAK_EVIDENT`` is not proof: it trusts the path and the declared Roles, and a route server
    that leaves its ASN out of the path shows as a hop between its clients. The confederation and
    private-ASN rules of section 5 are not applied.

    Raises:
        ValueError: an ASN is out of range, a consulted Role is unassigned or the two directions
            of a pair do not correspond, or ``local_asn`` is the neighbour's ASN.
    """
    _asn(local_asn, "local_asn")
    _asn(otc, "otc")
    path = compress_path(asn_path)
    if not path:
        return LeakVerdict(LeakState.CANNOT_TELL, path, "empty AS_PATH")
    chain = path[::-1]
    if local_asn is not None:
        if local_asn == path[0]:
            raise ValueError(f"local_asn {local_asn} is the neighbour's ASN: not an eBGP hop")
        chain = (*chain, local_asn)
    if not applicable(afi, safi):
        otc = None

    # hops[i] goes from chain[i] to chain[i + 1]; its value is what the receiver is to the sender.
    hops = [_neighbor_role(relationships, a, b) for a, b in itertools.pairwise(chain)]
    unknown = tuple((chain[i], chain[i + 1]) for i, role in enumerate(hops) if role is None)
    # The hop the OTC AS sent, taking the occurrence nearest to us if the path repeats it.
    marked = max((i for i in range(len(hops)) if chain[i] == otc), default=None)

    def verdict(state: LeakState, reason: str, suspects: tuple[int, ...] = ()) -> LeakVerdict:
        return LeakVerdict(state, path, reason, suspects, unknown)

    # The latest hop known to leave the route fit for Customers only.
    restricted: int | None = None
    for j, role in enumerate(hops):
        if role in _UPWARD:
            if j == marked and role != _PEER:
                return verdict(
                    LeakState.LEAK,
                    f"OTC names AS {otc}, which sent the route to a Provider or RS (section 5)",
                    (chain[j],),
                )
            if restricted is not None:
                return verdict(
                    LeakState.LEAK,
                    f"AS {chain[j]} sent to a Provider, Peer or RS a route that was already "
                    "restricted to Customers (sections 3.1 and 5)",
                    chain[restricted + 1 : j + 1],
                )
        if j == marked or (role is not None and role != _PROVIDER):
            restricted = j

    if local_asn is not None:
        role = _neighbor_role(relationships, local_asn, path[0])
        if role is not None:
            ingress = otc_check_ingress(role, path[0], otc)
            if ingress.ineligible:
                return verdict(LeakState.LEAK, ingress.reason, chain[:-1])

    # Could any Role for the unknown hops complete a leak?
    may_be_restricted = False
    for j, role in enumerate(hops):
        upward = role is None or role in _UPWARD
        if upward and may_be_restricted:
            return verdict(LeakState.CANNOT_TELL, "an undeclared Role could make this a leak")
        if role is None or role != _PROVIDER or j == marked:
            may_be_restricted = True

    elsewhere = otc is not None and otc not in path
    if elsewhere and any(role is None or role in _UPWARD for role in hops):
        return verdict(
            LeakState.CANNOT_TELL,
            f"OTC AS {otc} is not in the path, so where it was set is unknown",
        )
    return verdict(LeakState.NO_LEAK_EVIDENT, "no hop breaks the rules of sections 3.1 and 5")
