# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

### Added

- `bgpspy codec decode`: BGP messages in hex or from a file of raw messages (at most 16 MiB) as JSON lines. It reads
  no MRT. It replaces the command line that only said it was not written.
- `OpenPolicy.local_role` and `OpenPolicy.strict_role`: `message.validate_open` applies the RFC 9234
  section 4.2 Role checks when a local Role is set. Off by default.
- `as_set_withdraw` on `attribute.walk`, `message.decode` and `message.decode_stream`: an AS_SET or
  AS_CONFED_SET in AS_PATH or AS4_PATH is treat-as-withdraw (RFC 9774 section 3), reported as an
  `Issue` with the new `policy` field True. Off by default.

## 0.0.1 - 2026-12-14

### Added

- Attribute value decoding (`attribute.decode_attributes`), AS_PATH and the RFC 6793 AS4_PATH merge
  (`aspath`), communities, large and extended communities (`communities`), MP_REACH_NLRI and
  MP_UNREACH_NLRI with ADD-PATH (`nlri`, `addpath`), OPEN policy (`message.validate_open`),
  ROUTE-REFRESH with RFC 7313 subtypes, the hostile-input budget (`limits.check`) and an IANA
  attribute-name extract (`registry`).
- `walk` now applies RFC 7607 (AS 0), RFC 6793 section 6 (AS4_PATH and AS4_AGGREGATOR) and RFC 8092
  section 6 (LARGE_COMMUNITY).
- RFC 9234: the BGP Role capability (`roles.peer_role`, `role_from_open`, `check_roles`), Role
  Mismatch (`OpenSubcode.ROLE_MISMATCH`), the OTC attribute (`Attributes.otc`, judged by `walk`)
  and the ingress and egress procedures (`roles.otc_ingress`, `roles.otc_egress`).
- RFC 5701: attribute 25 decoded (`communities.decode_ipv6_extended`,
  `Attributes.ipv6_extended_communities`) and judged by `walk` under RFC 7606 section 7.15.
- Tests pinning that VPN, labeled, EVPN, flowspec and BGP-LS NLRI are kept raw.
- `ErrorCode.SEND_HOLD_TIMER_EXPIRED` (RFC 9687).
- Capability helpers for Multiprotocol (RFC 4760), Extended Message (RFC 8654) and Extended Next
  Hop Encoding (RFC 8950) in `message`.
- `Update.mp_reach` and `Update.mp_unreach`, the parsed multiprotocol attributes.

### Changed

- Message type 5 is ROUTE-REFRESH, no longer Bad Message Type.
- A 16 or 32 octet next hop for IPv4 NLRI is AFI/SAFI disable unless the family is named in
  `extended_next_hop` (`decode`, `decode_stream`, `decode_attributes`, `parse_mp_reach`), as
  RFC 8950 and RFC 7606 section 7.11 require.
- `validate_open` judges the BGP Identifier by RFC 6286: any non-zero value, and not
  `OpenPolicy.local_bgp_id` from a peer in `OpenPolicy.local_as`.
- An MP_REACH_NLRI that announces nothing no longer counts as reachable NLRI for RFC 7606 section 5.2.
- `roles.role_from_open` raises `BgpError` (Role Mismatch) for an unassigned Role value instead of
  `ValueError`; `addpath.receive_families` and `send_families` raise `BgpError` (OPEN Message Error,
  Unspecific) for a malformed ADD-PATH capability in an OPEN instead of `ValueError`; `roles.otc_ingress`
  and `roles.otc_egress` raise `ValueError` for a `remote` that is not a `Role` value instead of treating
  it as a Provider. `peer_role` and `parse_capability` are unchanged. Callers that caught `ValueError`
  around the OPEN helpers must catch `BgpError`.

### Fixed

- `walk` judges the Optional and Transitive bits of AS4_PATH and AS4_AGGREGATOR.
- The next hop length of <1/4>, <1/128> and <1/129> is judged by RFC 8950 section 3 although their
  NLRI is kept raw: 4 for SAFI 4 and 12 for SAFI 128 and 129, or the IPv6 lengths when the family
  is named in `extended_next_hop`; anything else is AFI/SAFI disable.
- `validate_open` refuses a Multiprotocol, Extended Next Hop Encoding or Extended Message
  capability of a wrong length with OPEN Message Error subcode 0 (RFC 4271 section 6.2).
- `Update.mp_reach` and `Update.mp_unreach` are None for an attribute whose issue is AFI/SAFI
  disable or session reset, wrong flags included (RFC 7606 section 5.3).
- `message.measure` counts the multiprotocol prefixes `decode` parsed, with or without the
  `decoded` argument.
- `multiprotocol_capability` raises `ValueError`, not `OverflowError`, for an AFI out of range.
- `extended_next_hop_families` leaves out an NLRI SAFI that RFC 8950 section 4 does not allow.
- `Attributes.effective_as_path` ignores AS4_PATH when AGGREGATOR names an AS other than AS_TRANS
  beside AS4_AGGREGATOR (RFC 6793 section 4.2.3).

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for pathattr.
- `bgpspy.codec.apps` namespace reserved for composition that is not protocol behaviour.
