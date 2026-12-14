# Specification completeness -- and the roadmap it implies

Every protocol obligation bgpspy has taken on or could plausibly take on, with an honest status against
the code at `HEAD`.

**The honesty rule:** a row may read `[ok]` only when a named test would fail if the behaviour regressed.

Legend: `[ok]` implemented and pinned by a named test -- `[part]` partial, with what is missing stated --
`[ ]` not implemented -- `[no]` deliberate non-goal.

A Where cell marked `(to be written)` names the test that will pin the row once it exists. Update the affected
row in the same commit that changes the behaviour.

## 1. Obligations

| Obligation | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `session.passive-open` | RFC 4271 section 8.2.2: ManualStart with passive TCP establishment to Active, OPEN on connection, large Hold Timer, OpenSent; OPEN accepted to OpenConfirm; KEEPALIVE to Established | `[ok]` | `tests/test_session.py::test_passive_start_then_open_is_sent_with_the_four_octet_as_capability`, `tests/test_session.py::test_open_then_keepalive_establishes` | M1 |
| `session.open-checks` | RFC 4271 section 6.2 through `pathattr.message.validate_open`, with the BGP Identifier judged by RFC 6286 instead; the NOTIFICATION it prescribes is sent | `[ok]` | `tests/test_session.py::test_faults_while_waiting_for_open`, `tests/test_session.py::test_identifier_rfc_6286` | M1 |
| `session.timers` | RFC 4271 sections 4.4, 6.5 and 8.2.2: negotiated Hold Time, KEEPALIVE at a third of it and never more than one a second, none when it is zero, Hold Timer Expired | `[ok]` | `tests/test_session.py::test_keepalives_are_sent_on_the_timer`, `tests/test_session.py::test_a_hold_time_of_zero_runs_no_timers`, `tests/test_session.py::test_no_open_in_time_expires_the_large_hold_timer` | M1 |
| `session.fsm-errors` | RFC 4271 section 8.2.2 unexpected events, with the RFC 6608 section 3 subcodes | `[ok]` | `tests/test_session.py::test_unexpected_messages_in_open_confirm`, `tests/test_session.py::test_a_second_open_when_established_is_an_fsm_error`, `tests/test_session.py::test_a_notification_in_open_sent_is_an_fsm_error_unless_it_names_the_version` | M1 |
| `session.teardown` | RFC 4271 section 8.2.2: a peer's NOTIFICATION is not answered; a lost connection returns to Active from OpenSent and to Idle otherwise; ManualStop sends Cease, Administrative Shutdown (RFC 4486 section 3) | `[ok]` | `tests/test_session.py::test_a_notification_from_the_peer_is_not_answered`, `tests/test_session.py::test_a_lost_connection_returns_to_listening_only_from_open_sent`, `tests/test_session.py::test_stop_sends_cease_administrative_shutdown` | M1 |
| `session.four-octet-as` | RFC 6793 sections 4.1 and 4.2.1: the capability is sent, AS_TRANS in My AS for a large local AS, and a peer without the capability is read with two-octet AS numbers | `[ok]` | `tests/test_session.py::test_a_four_octet_local_as_is_sent_as_as_trans`, `tests/test_session.py::test_without_the_capability_the_as_path_is_read_as_two_octet` | M1 |
| `session.update-verdicts` | RFC 7606 section 2: treat-as-withdraw is delivered with its verdict and never reported as an announcement; session reset sends an UPDATE Message Error | `[ok]` | `tests/test_session.py::test_a_treat_as_withdraw_update_is_delivered_with_its_verdict`, `tests/test_session.py::test_an_unframeable_update_resets_the_session`, `tests/test_cli.py::test_treat_as_withdraw_is_never_reported_as_an_announcement` | M1 |
| `session.route-refresh-ignored` | RFC 2918 section 4: the Route Refresh capability is not advertised and the Adj-RIB-Out is empty, so every ROUTE-REFRESH is ignored in Established | `[ok]` | `tests/test_session.py::test_route_refresh_is_ignored_when_established_only` | M1 |
| `transport.listener` | RFC 4271 section 8.2.1 over asyncio TCP: passive only, one peer, loopback by default, a non-loopback bind needs the peer's address | `[ok]` | `tests/test_transport.py::test_a_peer_establishes_and_its_update_is_delivered`, `tests/test_transport.py::test_only_one_connection_at_a_time`, `tests/test_transport.py::test_a_non_loopback_bind_needs_an_allowed_peer` | M1 |
| `session.bgp-identifier-6286` | RFC 6286 sections 2.1 and 2.2: the Identifier is a non-zero four-octet integer; zero is refused locally and from a peer, and the local value only from an internal peer. This replaces the RFC 4271 section 6.2 host-address rule, which `pathattr` still applies and the session works around. Uniqueness within the AS (section 2.1) is the operator's | `[ok]` | `tests/test_session.py::test_identifier_rfc_6286`, `tests/test_session.py::test_a_zero_identifier_is_refused_from_the_peer_and_locally`, `tests/test_session.py::test_the_local_identifier_is_refused_only_from_an_internal_peer` | M2 |
| `session.shutdown-communication` | RFC 9003 sections 2 to 4: the peer's text (up to 255 octets, subcodes 2 and 4) is on `Down` and in the CLI output; a bad one is not interpreted and is reported with its octets. Sent with the Cease of ManualStop (subcode 2), at most 128 octets: the MAY of 129 to 255 for a peer known to support it is not offered. Reporting is standard output, not syslog | `[ok]` | `tests/test_session.py::test_shutdown_communication`, `tests/test_session.py::test_a_bad_shutdown_communication_is_reported_and_not_interpreted`, `tests/test_session.py::test_stop_sends_the_shutdown_communication`, `tests/test_session.py::test_a_shutdown_communication_over_128_octets_is_not_sent`, `tests/test_cli.py::test_a_peers_shutdown_communication_cannot_forge_an_output_line` | M2 |
| `session.multiprotocol` | RFC 4760 section 8 capability for IPv4 and IPv6 unicast; a family is used only when both ends advertise it (RFC 5492 section 3); MP_REACH_NLRI and MP_UNREACH_NLRI reported, with treat-as-withdraw covering them; the RFC 2545 section 3 next hop read | `[ok]` | `tests/test_session.py::test_the_open_advertises_both_unicast_families`, `tests/test_session.py::test_multiprotocol_ipv6`, `tests/test_session.py::test_treat_as_withdraw_covers_the_mp_routes`, `tests/test_session.py::test_a_family_the_peer_did_not_advertise_is_not_reported`, `tests/test_session.py::test_the_ipv4_fields_need_no_multiprotocol_capability`, `tests/test_session.py::test_a_malformed_multiprotocol_capability_is_refused`, `tests/test_cli.py::test_mp_routes_and_a_disabled_family_are_described` | M2 |
| `session.afi-safi-disable` | RFC 4760 section 7 and RFC 7606 sections 3 (g), 3 (j), 5.3 and 7.11: a bad MP attribute disables its family for the session and the consumer is told to drop its routes; the session is reset only when the family cannot be read, an MP attribute cannot be framed or one is repeated | `[ok]` | `tests/test_session.py::test_a_bad_mp_attribute_disables_its_family_and_keeps_the_session`, `tests/test_session.py::test_an_ipv6_next_hop_for_ipv4_disables_ipv4_without_rfc_8950`, `tests/test_session.py::test_a_disabled_family_is_forgotten_with_the_session`, `tests/test_session.py::test_mp_faults_that_reset_the_session`, `tests/test_session.py::test_an_overrunning_mp_attribute_resets_the_session_even_beside_ipv4_nlri` | M2 |
| `session.malformed-update-log` | RFC 7606 section 6: log the NLRI involved and the entire malformed UPDATE. Delivered updates carry the octets and `bgpspy listen` prints them; an UPDATE that resets the session is not kept, and the NLRI are listed only where they could be parsed | `[part]` | `tests/test_cli.py::test_mp_routes_and_a_disabled_family_are_described` | M3 |
| `session.extended-message` | RFC 8654: advertise the capability and, having advertised it, accept up to 65,535 octets for every message but OPEN and KEEPALIVE whether or not the peer advertises it; refuse over 4096 when configured off; what bgpspy sends stays within 4096 | `[ok]` | `tests/test_session.py::test_extended_message`, `tests/test_session.py::test_extended_message_not_advertised_is_refused`, `tests/test_session.py::test_extended_message_is_not_advertised_when_configured_off`, `tests/test_session.py::test_extended_message_never_covers_open_or_keepalive` | M2 |
| `session.capability-fallback` | RFC 5492 section 3: after a NOTIFICATION Unsupported Optional Parameter, the next connection SHOULD be made without the Capabilities parameter; bgpspy sends it again | `[ ]` | `tests/test_session.py::test_capability_fallback (to be written)` | M3 |
| `session.role` | RFC 9234 sections 4.1 and 4.2: the Role capability is sent when a Role is configured for an external peer, a peer's Role must correspond (Role Mismatch), differing Roles are refused, and strict mode is an option | `[ok]` | `tests/test_session.py::test_role_capability`, `tests/test_session.py::test_a_role_that_does_not_correspond_is_rejected`, `tests/test_session.py::test_a_peer_without_a_role_is_refused_only_in_strict_mode`, `tests/test_session.py::test_without_a_local_role_only_differing_roles_are_refused` | M2 |
| `session.otc` | RFC 9234 section 5 ingress procedure on received IPv4 and IPv6 unicast routes, by the configured Role whether or not the peer sent one (section 4.2): a route with OTC from a Customer or RS-Client, or with another AS's OTC from a Peer, is a leak, is never announced and is listed as leaked and withdrawn; OTC is added, as `Received.otc`, to a route from a Provider, Peer or RS that has none. Without a Role nothing is applied. A `bgpfeed` Event has no place for OTC, so ANNOUNCE events do not carry it. The egress procedure waits for announcing (M4) | `[ok]` | `tests/test_session.py::test_otc_ingress`, `tests/test_session.py::test_otc_ingress_covers_ipv6_unicast`, `tests/test_session.py::test_a_malformed_otc_is_treat_as_withdraw`, `tests/test_session.py::test_route_leaks_count_against_maximum_prefixes`, `tests/test_events.py::test_a_route_leak_is_a_withdrawal_and_never_an_announcement`, `tests/test_cli.py::test_a_route_leak_is_described_and_never_as_an_announcement` | M3 |
| `events.bgpfeed` | emit `bgpfeed.model.Event` for each announced and withdrawn prefix, as an extra, with state changes as PEER_STATE | `[ok]` | `tests/test_events.py::test_bgpfeed_events`, `tests/test_events.py::test_multiprotocol_routes_become_events`, `tests/test_events.py::test_treat_as_withdraw_announces_nothing`, `tests/test_events.py::test_an_announced_prefix_is_not_also_withdrawn`, `tests/test_events.py::test_a_two_octet_peer_gets_the_rebuilt_as_path`, `tests/test_events.py::test_session_up_and_down`, `tests/test_events.py::test_bgpspy_imports_without_bgpfeed` | M3 |
| `session.limits` | RFC 4271 section 6.7 and RFC 4486 section 4: a bound on the prefixes announced at once in each address family; passing it sends Cease subcode 1 with the AFI, SAFI and bound, and the UPDATE is not delivered. The other choice of section 6.7, discarding new prefixes, is not offered; route leaks are counted, being received; families `pathattr` does not decode are not counted | `[ok]` | `tests/test_session.py::test_maximum_prefixes`, `tests/test_session.py::test_withdrawn_prefixes_no_longer_count`, `tests/test_session.py::test_multiprotocol_prefixes_are_counted_by_family`, `tests/test_session.py::test_the_count_starts_again_with_the_next_connection` | M3 |
| `session.as-set` | RFC 9774 section 3: an AS_SET or AS_CONFED_SET in AS_PATH or AS4_PATH is treat-as-withdraw; no option turns this off | `[ok]` | `tests/test_session.py::test_as_sets_are_treated_as_withdrawn` | M2 |
| `session.unrecognized-well-known` | RFC 4271 section 6.3: an unrecognized attribute without the Optional bit sends Unrecognized Well-known Attribute with the attribute | `[ok]` | `tests/test_session.py::test_an_unrecognized_well_known_attribute_resets` | M2 |
| `session.early-messages` | RFC 4271 section 8.2.2: a bad OPEN in OpenConfirm is reported as itself; an UPDATE before Established, well formed or not, is an FSM Error | `[ok]` | `tests/test_session.py::test_a_bad_open_reports_its_own_error`, `tests/test_session.py::test_an_update_before_established_is_an_fsm_error` | M2 |
| `session.duplicate-prefix` | RFC 4271 section 4.3: a prefix both withdrawn and announced is treated as announced | `[ok]` | `tests/test_session.py::test_a_prefix_both_withdrawn_and_announced_is_announced` | M2 |
| `session.multicast-prefix` | RFC 4271 section 6.3: a multicast prefix in the announcement is ignored and listed apart | `[ok]` | `tests/test_session.py::test_a_multicast_prefix_is_ignored` | M2 |
| `session.keepalive-jitter` | RFC 4271 section 10: the KeepaliveTimer is multiplied by a random factor from 0.75 to 1.0 each time it is set | `[ok]` | `tests/test_session.py::test_keepalive_jitter` | M2 |
| `session.next-hop-semantics` | RFC 4271 section 6.3: a NEXT_HOP that is the receiver's address, or off the shared subnet from a one-hop external peer, SHOULD be logged and the route ignored | `[ ]` | `tests/test_session.py::test_next_hop_semantics` (to be written) | M3 |
| `session.as4-reconstruction` | RFC 6793 section 4.2.3: the path of a two-octet peer is rebuilt in `bgpspy.events` only; `Received` and the CLI give AS_PATH as received and the CLI does not say its width | `[part]` | `tests/test_events.py::test_a_two_octet_peer_gets_the_rebuilt_as_path` | M3 |
| `session.send-hold-timer` | RFC 9687 Send Hold Timer, which covers KEEPALIVE too; today only a 30 second write timeout in the listener | `[ ]` | `tests/test_session.py::test_send_hold_timer` (to be written) | M3 |
| `transport.connection-rejected` | RFC 4486 section 4: a second connection, or one from a source not allowed, gets Cease, Connection Rejected before it is closed | `[ok]` | `tests/test_transport.py::test_only_one_connection_at_a_time`, `tests/test_transport.py::test_a_source_that_is_not_allowed_is_closed` | M2 |
| `transport.gtsm` | RFC 5082 for a directly connected peer: opt-in, TTL and Hop Limit 255 sent and less than 255 discarded, on Linux only and refused elsewhere. Missing: the TTL of ICMP errors sent and received (section 3) is neither set nor verified; no multi-hop TTL (Appendix A, non-normative); no Windows or other platform | `[part]` | `tests/test_transport.py::test_gtsm` (skips off Linux), `tests/test_transport.py::test_gtsm_is_refused_where_it_is_not_enforced`, `tests/test_cli.py::test_main_refuses_gtsm_it_cannot_enforce` | M3 |
| `transport.tcp-ao` | RFC 5925 TCP-AO. Not offered: Python's `socket` module exposes no TCP-AO option, and no kernel with it was available to verify one (the WSL2 6.6 kernel tried has no `CONFIG_TCP_AO`) | `[ ]` | `tests/test_transport.py::test_tcp_ao (to be written)` | M3 |
| `fsm.active-open` | RFC 4271 section 8.2.2 Connect state, ConnectRetryTimer and collision detection (section 6.8, with the RFC 6286 section 2.3 tie-break for equal Identifiers), and the reconnect damping RFC 4486 section 4 RECOMMENDS, for a speaker that dials | `[ ]` | `tests/test_session.py::test_collision_detection (to be written)` | M4 |
| `announce.default-deny` | sending UPDATE at all, with RFC 8212 default behaviour | `[ ]` | `tests/test_announce.py::test_default_deny (to be written)` | M4 |

## 2. Milestones

- M1 a passive, receive-only session with one peer on loopback
- M2 the capabilities a current router expects
- M3 running it beside a real router: events, limits, TCP protection
- M4 dialling and announcing, which the owner approves before work starts

Every milestone is accepted by its rows above flipping to `[ok]` with a named test.

## 3. Errata watch

- RFC 4271 verified erratum 4493: subcode 0 (Unspecific) exists for every Error Code.
- RFC 4271 verified erratum 2838: Hold Timer expiry in Established also deletes the peer's routes. bgpspy holds
  none; a consumer drops them on `Down`.

## 4. Deliberate non-goals

| Non-goal | Status | Revisit when |
|---|---|---|
| a routing daemon: best path selection, a policy engine, installing routes | `[no]` | a named document requires it |
| a message or attribute codec of our own, which is pathattr | `[no]` | a named document requires it |
| collector archives and live feeds, which are asnkit and bgpfeed | `[no]` | a named document requires it |
| BMP, which is bmpkit | `[no]` | a named document requires it |

## 5. Open questions

- Whether `pathattr`'s and `asnkit`'s ROADMAPs should now name bgpspy in their "a BGP speaker" non-goals.
- M4 changes what the project can do to a neighbour. It waits for the owner.

## 6. Publication checklist

- A PyPI name check is not a reservation: `bgpspy` was free on 2026-12-13; it was first scaffolded as bgppeer and renamed by the owner that day.
- `pathattr` must be published first, or the dependency cannot resolve from an index.
- No GitHub repository exists yet, so CI has never run.
