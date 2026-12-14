# Changelog

## Unreleased

- The passive, receive-only session state machine (RFC 4271 section 8), an asyncio listener and
  `bgpspy listen`.
- IPv4 and IPv6 unicast through the Multiprotocol Extensions (RFC 4760), with AFI/SAFI disable
  (RFC 7606) instead of a session reset, and BGP Extended Messages (RFC 8654).
- The BGP Identifier rule of RFC 6286, the Shutdown Communication of RFC 9003, the BGP Role of RFC 9234
  section 4 and a maximum prefix count (RFC 4271 section 6.7, RFC 4486).
- The RFC 9234 section 5 ingress procedure for a configured Role: a route leak is withdrawn and listed in
  `Received.leaked`, never announced, and `Received.otc` has the OTC each announced route ends with.
- `bgpspy.events`, behind the `events` extra: session outputs as `bgpfeed.model.Event`.
- `Received` says the width of the AS numbers in its AS_PATH (`four_octet_as`).
- `--gtsm` / `Listener(gtsm=True)`: the RFC 5082 TTL check for a directly connected peer, on Linux only.
- Treat-as-withdraw for AS_SET (RFC 9774), Unrecognized Well-known Attribute, FSM errors before
  Established, duplicate and multicast prefixes, KEEPALIVE jitter and Cease, Connection Rejected.
- A failed write no longer loses the events of the same step.
