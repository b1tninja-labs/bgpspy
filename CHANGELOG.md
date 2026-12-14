# Changelog

## Unreleased

- The passive, receive-only session state machine (RFC 4271 section 8), an asyncio listener and
  `bgpspy listen`.
- `bgpspy.events`, behind the `events` extra: session outputs as `bgpfeed.model.Event`.
- `Received` says the width of the AS numbers in its AS_PATH (`four_octet_as`).
