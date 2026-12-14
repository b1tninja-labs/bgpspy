# Changelog

## Unreleased

- The passive, receive-only session state machine (RFC 4271 section 8), an asyncio listener and
  `bgpspy listen`.
- IPv4 and IPv6 unicast through the Multiprotocol Extensions (RFC 4760), with AFI/SAFI disable
  (RFC 7606) instead of a session reset, and BGP Extended Messages (RFC 8654).
- The BGP Identifier rule of RFC 6286, the Shutdown Communication of RFC 9003, the BGP Role of RFC 9234
  section 4 and a maximum prefix count (RFC 4271 section 6.7, RFC 4486).
- `bgpspy.events`, behind the `events` extra: session outputs as `bgpfeed.model.Event`.
- `Received` says the width of the AS numbers in its AS_PATH (`four_octet_as`).
- `--gtsm` / `Listener(gtsm=True)`: the RFC 5082 TTL check for a directly connected peer, on Linux only.
- Treat-as-withdraw for AS_SET (RFC 9774), Unrecognized Well-known Attribute, FSM errors before
  Established, duplicate and multicast prefixes, KEEPALIVE jitter and Cease, Connection Rejected.
- A failed write no longer loses the events of the same step.
- After a NOTIFICATION Unsupported Optional Parameter, the next connection's OPEN has no Capabilities
  parameter (RFC 5492 section 3), unless a Role is configured (`Session(omit_capabilities=True)`).
- The Send Hold Timer (RFC 9687), `SessionConfig(send_hold_time=...)`. A caller of `Session` must now
  report what has gone with `Session.transmitted`. It replaces the listener's 30 second write timeout.
