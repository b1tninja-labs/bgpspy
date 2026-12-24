"""One BGP UPDATE as :class:`bgpspy.model.Event` values: the mapping bgpspy.feeds and bgpspy.bmp share.

Only ``bgpspy.codec`` and ``bgpspy.model`` are imported. An UPDATE gives a WITHDRAW event per
withdrawn prefix (Withdrawn Routes and MP_UNREACH_NLRI) and an ANNOUNCE event per announced prefix
(NLRI and MP_REACH_NLRI), the latter with the raw AS_PATH of the UPDATE. Under treat-as-withdraw
(RFC 7606 section 2) the announced prefixes are WITHDRAW events too, with the reason
``"treat-as-withdraw"``. An End-of-RIB UPDATE has no prefix and gives no event.

Where the two sources differ, the caller says which it wants: see :func:`update_events`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .codec.attribute import Action, AttrType
from .model import Event, EventKind

if TYPE_CHECKING:
    import datetime
    from collections.abc import Callable, Iterator

    from .codec.message import Update
    from .codec.nlri import MpReach, MpUnreach
    from .model import Network, Peer, RibView

__all__ = ["UntrustedUpdateError", "update_events"]


class UntrustedUpdateError(ValueError):
    """The UPDATE's verdict is AFI/SAFI disable or session reset, so its NLRI are not trusted."""

    def __init__(self, action: Action) -> None:
        super().__init__(f"UPDATE needs {action.name}")
        self.action = action


def update_events(
    update: Update,
    *,
    time: datetime.datetime | None,
    source: str,
    peer: Peer,
    four_octet_as: bool,
    mp_reach: MpReach | None,
    mp_unreach: MpUnreach | None,
    view: RibView | None = None,
    mp_in_wire_order: bool,
    on_undecoded: Callable[[int, int], None] | None = None,
) -> Iterator[Event]:
    """Yield the events of ``update`` (see the module docstring).

    ``mp_reach`` and ``mp_unreach`` are the decoded values of its multiprotocol attributes. The
    Withdrawn Routes come first and the NLRI field second. With ``mp_in_wire_order`` the two
    multiprotocol attributes follow in the order the UPDATE carries them (MRT); without it
    MP_UNREACH_NLRI comes before MP_REACH_NLRI (BMP). ``on_undecoded`` is called with the AFI and
    SAFI of a multiprotocol attribute whose NLRI the codec does not decode, which gives no event.
    Raises :class:`UntrustedUpdateError` on the first iteration, before any event.
    """
    if update.action >= Action.AFI_SAFI_DISABLE:
        raise UntrustedUpdateError(update.action)
    treat = update.action == Action.TREAT_AS_WITHDRAW
    as_path = next((a.value for a in update.attributes if a.type_code == AttrType.AS_PATH), None)

    def withdraw(prefix: Network, path_id: int | None, reason: str = "") -> Event:
        return Event(
            time,
            source,
            peer,
            EventKind.WITHDRAW,
            prefix=prefix,
            path_id=path_id,
            four_octet_as=four_octet_as,
            reason=reason,
            view=view,
        )

    def announce(prefix: Network, path_id: int | None) -> Event:
        if treat:
            return withdraw(prefix, path_id, "treat-as-withdraw")
        return Event(
            time,
            source,
            peer,
            EventKind.ANNOUNCE,
            prefix=prefix,
            path_id=path_id,
            as_path=as_path,
            four_octet_as=four_octet_as,
            view=view,
        )

    for index, prefix in enumerate(update.withdrawn):
        yield withdraw(
            prefix, update.withdrawn_path_ids[index] if update.withdrawn_path_ids else None
        )
    for index, prefix in enumerate(update.nlri):
        yield announce(prefix, update.nlri_path_ids[index] if update.nlri_path_ids else None)

    order: list[int] = [AttrType.MP_UNREACH_NLRI, AttrType.MP_REACH_NLRI]
    if mp_in_wire_order:
        order = [a.type_code for a in update.attributes if a.type_code in order]
    for code in order:
        reach = code == AttrType.MP_REACH_NLRI
        attribute = mp_reach if reach else mp_unreach
        if attribute is None:
            continue
        if attribute.nlri is None:
            if on_undecoded is not None:
                on_undecoded(attribute.afi, attribute.safi)
            continue
        for entry in attribute.nlri:
            if reach:
                yield announce(entry.prefix, entry.path_id)
            else:
                yield withdraw(entry.prefix, entry.path_id)
