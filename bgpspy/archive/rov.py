"""The validation state joined onto RIB rows (RFC 6480, RFC 6811).

RFC 6480 section 3 is the architecture behind the data: a ROA authorises one AS to originate
routes to a set of prefixes, optionally up to a maximum length. RFC 6811 section 2 says how a
route is classified against the Validated ROA Payloads (VRPs) taken from such objects.

That classification is defined once in this package, ``bgpspy.validate.origin.rov_state``, and
``bgpspy.archive`` may not import ``bgpspy.validate`` (``tests/test_layers.py``). So
:func:`annotate` takes the classifier as an argument and holds no copy of the rule: it derives
each row's origin (:func:`bgpspy.archive.rib.origin_of`), narrows the VRPs to those whose prefix
is the route prefix or contains it, so that a whole RIB is not scanned against every VRP, and
reports what the classifier returns. It fetches nothing: the VRPs are the caller's, and
``bgpspy.validate.origin.vrp_feed`` converts rpkit output or an rtrkit payload into them.

    from bgpspy.archive import annotate, iter_rib_entries
    from bgpspy.validate import rov_state

    for item in annotate(iter_rib_entries(dump), vrps, rov_state):
        print(item.row.prefix, item.origin.asn, item.rov.state)
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from bgpspy.codec import BgpError
from bgpspy.codec.aspath import SegmentType, parse_as_path

from .rib import AsPathError, Origin, RibRow, origin_of

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

__all__ = [
    "Annotation",
    "annotate",
]

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class HasPrefix(Protocol):
    """What :func:`annotate` itself reads of a VRP; the rest is the classifier's business."""

    @property
    def prefix(self) -> Network: ...


@dataclass(frozen=True)
class Annotation[R]:
    """One RIB row with its origin and the classifier's answer for it.

    ``as_set`` is True when an AS_SET segment appears anywhere in the AS_PATH. RFC 9774 section 4
    says origin validation never allows such a route to be considered Valid, while RFC 6811
    section 2 looks only at the final segment, so a set earlier in the path can still classify as
    Valid. ``rov`` is left as the classifier said, as ``bgpspy.validate.origin.check_origin``
    leaves it, and this field is how a caller sees the disagreement.
    """

    row: RibRow
    origin: Origin
    rov: R
    as_set: bool


def annotate[V: HasPrefix, R](
    entries: Iterable[RibRow],
    vrps: Iterable[V],
    classify: Callable[[Network, int | None, Iterable[V]], R],
    *,
    on_skip: Callable[[RibRow, str], None] | None = None,
) -> Iterator[Annotation[R]]:
    """Yield an :class:`Annotation` per RIB row: its RFC 6811 state against ``vrps`` (RFC 6480).

    ``classify(route_prefix, origin_asn, candidates)`` is ``bgpspy.validate.origin.rov_state``;
    its result is reported unchanged as ``Annotation.rov``. ``origin_asn`` is ``None`` for RFC
    6811's "NONE" (the final segment is an AS_SET). For an empty AS_PATH or a final confederation
    segment it is the peer's AS, as :meth:`RibRow.origin` has it. ``candidates`` holds the VRPs of
    the route's address family whose prefix equals or contains the route prefix, which are the
    ones that can Cover it (RFC 6811 section 2); maximum length and ASN are left to ``classify``.

    ``vrps`` is read once, before the first row, and held in memory; ``entries`` is streamed. A
    row whose origin cannot be read (no AS_PATH, or one that does not decode) raises
    ``AsPathError``, or with ``on_skip`` is passed to ``on_skip(row, reason)`` and not yielded: it
    is never reported as NotFound.
    """
    index: dict[tuple[int, int, int], list[V]] = {}
    lengths: dict[int, set[int]] = {4: set(), 6: set()}
    for vrp in vrps:
        prefix = vrp.prefix
        key = (prefix.version, prefix.prefixlen, int(prefix.network_address))
        index.setdefault(key, []).append(vrp)
        lengths[prefix.version].add(prefix.prefixlen)

    for row in entries:
        try:
            if row.as_path is None:
                raise AsPathError(row.framing_error or "no AS_PATH attribute in the entry")
            try:
                # RFC 6396 section 4.3.4: AS numbers in a stored AS_PATH are four octets.
                segments = parse_as_path(row.as_path, True)
            except BgpError as error:
                raise AsPathError(str(error)) from error
        except AsPathError as error:
            if on_skip is None:
                raise
            on_skip(row, str(error))
            continue
        origin = origin_of(segments, speaker_as=row.peer.asn)
        route = row.prefix
        address = int(route.network_address)
        candidates: list[V] = []
        for length in lengths[route.version]:
            if length <= route.prefixlen:
                shift = route.max_prefixlen - length
                key = (route.version, length, address >> shift << shift)
                candidates.extend(index.get(key, ()))
        yield Annotation(
            row,
            origin,
            classify(route, origin.asn, candidates),
            any(segment.type == SegmentType.AS_SET for segment in segments),
        )
