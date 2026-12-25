# Changelog

## Unreleased

## 0.0.1 - 2026-12-14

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
- The semantic NEXT_HOP checks of RFC 4271 section 6.3: `SessionConfig.interfaces`, `--interface`,
  `Session.connected(local_address=..., peer_address=...)` and `Received.next_hop_ignored`.
- The same checks on the next hop of MP_REACH_NLRI (RFC 4760 section 3, RFC 2545 section 3), with
  `Received.mp_next_hop_fault`; `interfaces` and `--interface` take IPv6 subnets.
- A malformed UPDATE that resets the session is kept on `Down` (`update_raw`, `nlri`); `Received`
  has `faults` and `nlri`, and the CLI logs AS_SET and disabled-family NLRI too (RFC 7606 section 6).
- `Received.as_information` rebuilds the AS path and aggregator of a two-octet peer (RFC 6793
  section 4.2.3) for `bgpspy.events` and the CLI, which now prints `as_path` and its width.
- After a NOTIFICATION Unsupported Optional Parameter, the next connection's OPEN has no Capabilities
  parameter (RFC 5492 section 3), unless a Role is configured (`Session(omit_capabilities=True)`).
- The Send Hold Timer (RFC 9687), `SessionConfig(send_hold_time=...)`. A caller of `Session` must now
  report what has gone with `Session.transmitted`. It replaces the listener's 30 second write timeout.
- On Windows too the listener reports only what the peer's TCP has acknowledged (`SIO_TCP_INFO`), and an
  expired Send Hold Timer resets the connection instead of leaving what was queued to be sent.
- A large UPDATE no longer stalls the session, nor do prefixes chosen to collide in a set. Any socket
  error ends the session properly, AS4 attributes with wrong flags are treat-as-withdraw, and the
  count of unused families in `bgpspy.events` is bounded.
- Needs `pathattr` at c777385 or later, whose AS4 flag, BGP Identifier, IPv4 next hop and capability
  handling replaces the copies that were here.
- One connection reset before it is accepted no longer stops the listener on Windows, a socket timeout
  ends the session instead of spinning the event loop, and Ctrl-C or cancelling `serve_forever` sends
  Cease to a connected peer. `serve_forever` now returns when the listener is closed.
- A faulty UPDATE with colliding IPv6 prefixes is listed in linear time, and `bgpspy listen` exits
  when its output cannot be written.
- With pathattr c777385 or later, an IPv4 MP_REACH_NLRI with an IPv6 next hop and no NLRI disables
  IPv4 and keeps the session.
