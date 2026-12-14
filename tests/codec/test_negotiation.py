# ruff: noqa: PT011
"""Capability helpers, AS4 attribute flags, RFC 8950 next hops, parsed MP attributes on Update.

Vectors are built by hand from the sections cited in each test.
"""

from __future__ import annotations

import ipaddress

import pytest

from bgpspy.codec import message as wire
from bgpspy.codec.attribute import Action, RawAttribute, decode_attributes, walk
from bgpspy.codec.errors import BgpError, ErrorCode, OpenSubcode
from bgpspy.codec.nlri import MpError, MpReach, Nlri, encode_mp_reach, parse_mp_reach

h = bytes.fromhex
V6_NH = ipaddress.IPv6Address("2001:db8::1").packed


def opened(*capabilities: wire.Capability) -> wire.Open:
    value = b"".join(bytes([c.code, len(c.value)]) + c.value for c in capabilities)
    return wire.Open(
        4,
        65000,
        90,
        ipaddress.IPv4Address("192.0.2.1"),
        (wire.OptionalParameter(2, value),) if capabilities else (),
    )


def reach(next_hop: bytes, afi: int = 1, prefix: str = "198.51.100.0/24") -> RawAttribute:
    nlri = (Nlri(ipaddress.ip_network(prefix)),)
    value = encode_mp_reach(MpReach(afi, 1, next_hop, nlri, b""))
    return RawAttribute(0x80, 14, value)


@pytest.mark.parametrize("code", [17, 18])
@pytest.mark.parametrize("flags", [0x00, 0x40, 0x80])
def test_as4_attribute_flags_are_judged(code, flags):
    # RFC 6793 section 3: both optional transitive; RFC 7606 section 3 (c): treat-as-withdraw.
    value = h("0201 00010000") if code == 17 else h("00010000 c0000201")
    raw = RawAttribute(flags, code, value).encode()
    walked = walk(raw, four_octet_as=False, internal=False)
    assert walked.action is Action.TREAT_AS_WITHDRAW
    good = RawAttribute(0xC0, code, value).encode()
    assert walk(good, four_octet_as=False, internal=False).action is Action.NONE
    # From a NEW speaker the attribute is discarded whatever its flags (RFC 6793 section 6).
    assert walk(raw, four_octet_as=True, internal=False).action is Action.ATTRIBUTE_DISCARD


def test_send_hold_timer_expired_code():
    # RFC 9687 sections 6 and 9: code 8, subcode 0, no data.
    assert ErrorCode.SEND_HOLD_TIMER_EXPIRED == 8
    assert wire.encode(wire.Notification(ErrorCode.SEND_HOLD_TIMER_EXPIRED, 0))[16:] == h(
        "0015 03 08 00"
    )


def test_multiprotocol_capability():
    # RFC 4760 section 8: code 1, length 4, AFI, Reserved, SAFI.
    built = wire.multiprotocol_capability(2, 1)
    assert built == wire.Capability(1, h("0002 00 01"))
    peer = opened(built, wire.Capability(1, h("0001 ff 01")))  # Reserved is ignored
    assert wire.multiprotocol_families(peer) == {(2, 1), (1, 1)}
    assert wire.multiprotocol_families(opened()) == frozenset()


def test_extended_message_capability():
    # RFC 8654 section 3: code 6, length 0.
    assert wire.extended_message_capability() == wire.Capability(6, b"")
    assert wire.supports_extended_message(opened(wire.extended_message_capability()))
    assert not wire.supports_extended_message(opened())


def test_extended_next_hop_capability():
    # RFC 8950 section 4: code 5, triples of NLRI AFI, NLRI SAFI, next hop AFI.
    built = wire.extended_next_hop_capability([(1, 1)])
    assert built == wire.Capability(5, h("0001 0001 0002"))
    peer = opened(wire.Capability(5, h("0001 0001 0002 0002 0001 0001")))
    assert wire.extended_next_hop_families(peer) == {(1, 1)}
    with pytest.raises(ValueError):
        wire.extended_next_hop_capability([(2, 1)])
    with pytest.raises(ValueError):
        wire.extended_next_hop_capability([])


@pytest.mark.parametrize(
    ("helper", "capability"),
    [
        (wire.multiprotocol_families, wire.Capability(1, h("000100"))),
        (wire.supports_extended_message, wire.Capability(6, b"\x00")),
        (wire.extended_next_hop_families, wire.Capability(5, h("00010001"))),
    ],
)
def test_malformed_capability_is_open_unspecific(helper, capability):
    with pytest.raises(BgpError) as info:
        helper(opened(capability))
    assert (info.value.code, info.value.subcode) == (ErrorCode.OPEN_MESSAGE, OpenSubcode.UNSPECIFIC)


@pytest.mark.parametrize("next_hop", [V6_NH, V6_NH * 2])
def test_ipv6_next_hop_for_ipv4_needs_rfc_8950(next_hop):
    # RFC 7606 section 7.11 and RFC 8950 section 4.
    attribute = reach(next_hop)
    negotiated = frozenset({(1, 1)})
    with pytest.raises(MpError):
        parse_mp_reach(attribute.value)
    with pytest.raises(MpError):
        parse_mp_reach(attribute.value, extended_next_hop=frozenset({(1, 2)}))
    parsed = parse_mp_reach(attribute.value, extended_next_hop=negotiated)
    assert parsed.next_hops[0] == ipaddress.IPv6Address("2001:db8::1")

    refused = decode_attributes([attribute])
    assert refused.mp_reach is None
    assert refused.undecodable[0].action is Action.AFI_SAFI_DISABLE
    assert decode_attributes([attribute], extended_next_hop=negotiated).mp_reach == parsed

    octets = wire.encode(wire.Update(attributes=(attribute,)))
    update = wire.decode(octets)
    assert update.action is Action.AFI_SAFI_DISABLE
    assert update.mp_reach is None
    (streamed,), _ = wire.decode_stream(octets, extended_next_hop=negotiated)
    assert streamed.mp_reach == parsed
    assert wire.decode(octets, extended_next_hop=negotiated).mp_reach == parsed


@pytest.mark.parametrize(
    ("safi", "plain", "negotiated"),
    [(4, 4, (16, 32)), (128, 12, (24, 48)), (129, 12, (24, 48))],
)
def test_next_hop_length_of_ipv4_families_kept_raw(safi, plain, negotiated):
    # RFC 8950 section 3 gives the lengths, section 4 the capability, RFC 7606 section 7.11 the
    # verdict; an NLRI format this library does not decode does not excuse the next hop.
    def value(length: int) -> bytes:
        return encode_mp_reach(MpReach(1, safi, bytes(length), None, h("00")))

    family = frozenset({(1, safi)})
    assert parse_mp_reach(value(plain)).next_hops == ()
    assert parse_mp_reach(value(plain), extended_next_hop=family).nlri is None
    for length in negotiated:
        with pytest.raises(MpError):
            parse_mp_reach(value(length))
        assert parse_mp_reach(value(length), extended_next_hop=family).next_hop == bytes(length)
    for length in sorted({0, 4, 12, 16, 24, 32, 48} - {plain, *negotiated}):
        with pytest.raises(MpError):
            parse_mp_reach(value(length), extended_next_hop=family)
    octets = wire.encode(wire.Update(attributes=(RawAttribute(0x80, 14, value(negotiated[0])),)))
    assert wire.decode(octets).action is Action.AFI_SAFI_DISABLE
    assert wire.decode(octets, extended_next_hop=family).action is not Action.AFI_SAFI_DISABLE


def test_extended_next_hop_families_leaves_out_safis_section_4_does_not_allow():
    # RFC 8950 section 4: NLRI SAFI 1, 2, 4, 128 or 129 only.
    allowed = (1, 2, 4, 128, 129)
    triples = b"".join(
        h("0001") + s.to_bytes(2, "big") + h("0002") for s in (0, *allowed, 133, 257)
    )
    peer = opened(wire.Capability(5, triples))
    assert wire.extended_next_hop_families(peer) == {(1, safi) for safi in allowed}


def test_update_carries_the_parsed_mp_attributes():
    announce = reach(V6_NH, afi=2, prefix="2001:db8:1::/48")
    withdraw = RawAttribute(0x80, 15, h("0002 01 30 20010db80002"))
    sent = wire.Update(attributes=(announce, withdraw))
    got = wire.decode(wire.encode(sent))
    assert got.mp_reach is not None
    assert got.mp_reach.nlri == (Nlri(ipaddress.ip_network("2001:db8:1::/48")),)
    assert got.mp_unreach is not None
    assert got.mp_unreach.nlri == (Nlri(ipaddress.ip_network("2001:db8:2::/48")),)
    assert wire.encode(got) == wire.encode(sent)
    empty = wire.decode(wire.encode(wire.Update()))
    assert (empty.mp_reach, empty.mp_unreach) == (None, None)


def test_update_refuses_to_drop_a_parsed_mp_attribute():
    parsed = parse_mp_reach(reach(V6_NH, afi=2, prefix="2001:db8::/32").value)
    with pytest.raises(ValueError, match="MP_REACH_NLRI"):
        wire.encode(wire.Update(mp_reach=parsed))


def test_effective_as_path_follows_the_aggregator_rule():
    # RFC 6793 section 4.2.3: a non-AS_TRANS AGGREGATOR beside AS4_AGGREGATOR voids AS4_PATH.
    as_path = RawAttribute(0x40, 2, h("0202 fbf4 5ba0"))
    as4_path = RawAttribute(0xC0, 17, h("0201 00010000"))
    as4_aggregator = RawAttribute(0xC0, 18, h("00010001 c0000202"))

    def aggregator(asn: int) -> RawAttribute:
        return RawAttribute(0xC0, 7, asn.to_bytes(2, "big") + h("c0000201"))

    def path(*attributes: RawAttribute) -> list[int]:
        decoded = decode_attributes([as_path, as4_path, *attributes], four_octet_as=False)
        assert decoded.effective_as_path is not None
        return [asn for segment in decoded.effective_as_path for asn in segment.asns]

    assert path(aggregator(64500), as4_aggregator) == [64500, 23456]
    assert path(aggregator(23456), as4_aggregator) == [64500, 65536]
    assert path(aggregator(64500)) == [64500, 65536]  # the rule needs both attributes
    assert path(as4_aggregator) == [64500, 65536]


@pytest.mark.parametrize(
    "capability",
    [
        wire.Capability(1, h("000100")),
        wire.Capability(5, h("00010001")),
        wire.Capability(6, b"\x00"),
    ],
)
def test_validate_open_refuses_a_malformed_recognized_capability(capability):
    # RFC 4271 section 6.2: a recognized but malformed optional parameter is subcode 0.
    with pytest.raises(BgpError) as info:
        wire.validate_open(opened(capability))
    assert (info.value.code, info.value.subcode) == (ErrorCode.OPEN_MESSAGE, OpenSubcode.UNSPECIFIC)


@pytest.mark.parametrize("code", [14, 15])
def test_update_withholds_an_mp_attribute_whose_flags_are_wrong(code):
    # RFC 7606 section 5.3: flags that conflict with RFC 4760 make the attribute incorrect.
    good = reach(V6_NH, afi=2, prefix="2001:db8:1::/48").value
    value = good if code == 14 else h("0002 01 30 20010db80002")
    update = wire.decode(wire.encode(wire.Update(attributes=(RawAttribute(0xC0, code, value),))))
    assert update.action is Action.AFI_SAFI_DISABLE
    assert (update.mp_reach, update.mp_unreach) == (None, None)
    assert update.attributes[0].value == value


def test_capability_builders_refuse_what_does_not_fit_with_value_error():
    for afi, safi in ((65536, 1), (-1, 1), (1, 256), (1, -1)):
        with pytest.raises(ValueError):
            wire.multiprotocol_capability(afi, safi)
    # RFC 8950 section 4: the builder takes only the SAFIs listed there.
    with pytest.raises(ValueError):
        wire.extended_next_hop_capability([(1, 133)])


def test_extended_next_hop_families_needs_an_ipv6_next_hop_afi():
    # RFC 8950 section 4: Nexthop AFI 2 only.
    peer = opened(wire.Capability(5, h("0001 0001 0001")))
    assert wire.extended_next_hop_families(peer) == frozenset()


def test_update_refuses_to_drop_a_parsed_mp_unreach():
    update = wire.decode(
        wire.encode(wire.Update(attributes=(RawAttribute(0x80, 15, h("0002 01")),)))
    )
    with pytest.raises(ValueError, match="MP_UNREACH_NLRI"):
        wire.encode(wire.Update(mp_unreach=update.mp_unreach))
