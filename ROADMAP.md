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
| `session.open-checks` | RFC 4271 section 6.2 through `pathattr.message.validate_open`; the NOTIFICATION it prescribes is sent | `[ok]` | `tests/test_session.py::test_faults_while_waiting_for_open` | M1 |
| `session.timers` | RFC 4271 sections 4.4, 6.5 and 8.2.2: negotiated Hold Time, KEEPALIVE at a third of it and never more than one a second, none when it is zero, Hold Timer Expired | `[ok]` | `tests/test_session.py::test_keepalives_are_sent_on_the_timer`, `tests/test_session.py::test_a_hold_time_of_zero_runs_no_timers`, `tests/test_session.py::test_no_open_in_time_expires_the_large_hold_timer` | M1 |
| `session.fsm-errors` | RFC 4271 section 8.2.2 unexpected events, with the RFC 6608 section 3 subcodes | `[ok]` | `tests/test_session.py::test_unexpected_messages_in_open_confirm`, `tests/test_session.py::test_a_second_open_when_established_is_an_fsm_error`, `tests/test_session.py::test_a_notification_in_open_sent_is_an_fsm_error_unless_it_names_the_version` | M1 |
| `session.teardown` | RFC 4271 section 8.2.2: a peer's NOTIFICATION is not answered; a lost connection returns to Active from OpenSent and to Idle otherwise; ManualStop sends Cease, Administrative Shutdown (RFC 4486 section 3) | `[ok]` | `tests/test_session.py::test_a_notification_from_the_peer_is_not_answered`, `tests/test_session.py::test_a_lost_connection_returns_to_listening_only_from_open_sent`, `tests/test_session.py::test_stop_sends_cease_administrative_shutdown` | M1 |
| `session.four-octet-as` | RFC 6793 sections 4.1 and 4.2.1: the capability is sent, AS_TRANS in My AS for a large local AS, and a peer without the capability is read with two-octet AS numbers | `[ok]` | `tests/test_session.py::test_a_four_octet_local_as_is_sent_as_as_trans`, `tests/test_session.py::test_without_the_capability_the_as_path_is_read_as_two_octet` | M1 |
| `session.update-verdicts` | RFC 7606 section 2: treat-as-withdraw is delivered with its verdict and never reported as an announcement; session reset sends an UPDATE Message Error | `[ok]` | `tests/test_session.py::test_a_treat_as_withdraw_update_is_delivered_with_its_verdict`, `tests/test_session.py::test_an_unframeable_update_resets_the_session`, `tests/test_cli.py::test_treat_as_withdraw_is_never_reported_as_an_announcement` | M1 |
| `session.route-refresh-ignored` | RFC 2918 section 4: a ROUTE-REFRESH for a family never advertised is ignored in Established | `[ok]` | `tests/test_session.py::test_route_refresh_is_ignored_when_established_only` | M1 |
| `transport.listener` | RFC 4271 section 8.2.1 over asyncio TCP: passive only, one peer, loopback by default, a non-loopback bind needs the peer's address | `[ok]` | `tests/test_transport.py::test_a_peer_establishes_and_its_update_is_delivered`, `tests/test_transport.py::test_only_one_connection_at_a_time`, `tests/test_transport.py::test_a_non_loopback_bind_needs_an_allowed_peer` | M1 |
| `session.bgp-identifier-6286` | RFC 6286: a non-zero four-octet Identifier, unique within the AS; `pathattr` still applies the RFC 4271 host-address rule | `[ ]` | `tests/test_session.py::test_identifier_rfc_6286 (to be written)` | M2 |
| `session.shutdown-communication` | RFC 9003: read and send the Administrative Shutdown Communication | `[ ]` | `tests/test_session.py::test_shutdown_communication (to be written)` | M2 |
| `session.multiprotocol` | RFC 4760 capability, so IPv6 unicast can be received; MP_REACH and MP_UNREACH reported; AFI/SAFI disable instead of reset | `[ ]` | `tests/test_session.py::test_multiprotocol_ipv6 (to be written)` | M2 |
| `session.extended-message` | RFC 8654: advertise and accept messages up to 65,535 octets | `[ ]` | `tests/test_session.py::test_extended_message (to be written)` | M2 |
| `session.role` | RFC 9234 Role capability and Role Mismatch | `[ ]` | `tests/test_session.py::test_role_capability (to be written)` | M2 |
| `events.bgpfeed` | emit `bgpfeed.model.Event` for each announced and withdrawn prefix, as an extra | `[ ]` | `tests/test_events.py::test_bgpfeed_events (to be written)` | M3 |
| `session.limits` | RFC 4271 section 6.7 and RFC 4486: a maximum prefix count with Cease subcode 1 | `[ ]` | `tests/test_session.py::test_maximum_prefixes (to be written)` | M3 |
| `transport.gtsm` | RFC 5082 for a directly connected peer: opt-in, TTL and Hop Limit 255 sent and less than 255 discarded, on Linux only and refused elsewhere. Missing: the TTL of ICMP errors sent and received (section 3) is neither set nor verified; no multi-hop TTL (Appendix A, non-normative); no Windows or other platform | `[part]` | `tests/test_transport.py::test_gtsm` (skips off Linux), `tests/test_transport.py::test_gtsm_is_refused_where_it_is_not_enforced`, `tests/test_cli.py::test_main_refuses_gtsm_it_cannot_enforce` | M3 |
| `transport.tcp-ao` | RFC 5925 TCP-AO. Not offered: Python's `socket` module exposes no TCP-AO option, and no kernel with it was available to verify one (the WSL2 6.6 kernel tried has no `CONFIG_TCP_AO`) | `[ ]` | `tests/test_transport.py::test_tcp_ao (to be written)` | M3 |
| `fsm.active-open` | RFC 4271 section 8.2.2 Connect state, ConnectRetryTimer and collision detection (section 6.8), for a speaker that dials | `[ ]` | `tests/test_session.py::test_collision_detection (to be written)` | M4 |
| `announce.default-deny` | sending UPDATE at all, with RFC 8212 default behaviour and the RFC 9687 Send Hold Timer | `[ ]` | `tests/test_announce.py::test_default_deny (to be written)` | M4 |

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
