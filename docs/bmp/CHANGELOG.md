# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

### Added

- `server.serve(idle_timeout=..., on_timeout=...)`: closes a session from which nothing has arrived for that many
  seconds. Off by default, because RFC 7854 has no keepalive and a quiet session is legitimate; the `bgpspy` command
  has no option for it.
- `bgpspy bmp decode FILE` (and `python -m bgpspy.bmp`): a file of BMP messages, or a `store` capture, as JSON lines.
  It replaces a command that only said it was not written. The file is read as one session, so it must begin with
  Initiation; decoding stops at the first message that cannot be decoded. No command listens for BMP.
- `messages.session_is_internal` and `messages.PeerSessions`: IBGP or EBGP from the Peer Up OPENs, for decoding Route
  Monitoring. Opt-in: `decode_route_monitoring` still assumes internal unless told, as does `PeerSessions` for a peer
  it cannot tell about.

### Changed

- The mapping of an UPDATE to events is now `bgpspy.updates`, shared with `bgpspy.feeds`. It is meant to give the same
  events as before.

### Fixed

- `store.read_capture` reads a record in pieces. A damaged or crafted length can no longer make it allocate up to
  4 GiB before reporting the capture as truncated. `max_length`, off by default, refuses longer records outright.

## 0.0.1 - 2026-12-14

### Fixed

- Route Monitoring keeps IPv4 routes that have an IPv6 next hop (RFC 8950), which pathattr now refuses unless told
  the capability was negotiated. Needs pathattr at d1eae56 or later.

### Added

- `server.Admission` forgets an address whose last admission left the rate window and remembers at
  most `Limits.max_tracked_addresses` (16,384) addresses, and takes an optional `allow=` source
  allow-list of addresses and networks (RFC 7854 section 11). The default is still no list.
- `header`: the BMP common header (version 3, unknown message types returned rather than raised),
  `frame`, and the per-peer header with the RFC 8671 O flag and the RFC 9069 Loc-RIB peer type and F flag.
- `messages`: Information TLVs, Initiation, Termination and Peer Up, with the RFC 9736 Initiation and
  Peer Up TLV namespaces. BGP OPEN messages are returned as bytes.
- `messages`: Peer Down (RFC 7854 section 4.9 with errata 4830 and 7194, RFC 9069 reason 6), Route
  Monitoring and Route Mirroring, with the BGP PDUs decoded by pathattr (a sibling path dependency),
  per-family End-of-RIB, ADD-PATH families from the Peer Up OPENs; `mirror.extract_bgp_message`.

### Changed

- `tests/` is a package, so a sibling checkout on the path cannot shadow it.

The rest of the public surface (Statistics Reports, the collector, the RIB view labels, events, the capture format and
replay) is implemented too, and no function in `bgpspy.bmp` is a stub. The `bgpspy bmp` command line is not written.
[ROADMAP.md](../../ROADMAP.md) lists what is still owed.

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for bmpkit.
- `bgpspy.bmp.apps` namespace reserved for composition that is not protocol behaviour.
