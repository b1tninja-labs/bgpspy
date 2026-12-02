# Specification completeness -- and the roadmap it implies

This is the project's north star: every protocol obligation rpslkit could plausibly take on,
with an honest status against the code at `HEAD`. It is blunt about gaps on purpose. A
roadmap that overstates its coverage is not a plan, it is marketing.

**The honesty rule:** a row may read `[ok]` only when a named test would fail if the
behaviour regressed. Reading the code and agreeing with it is not enough. That is how
"decoded but never sent" quietly becomes "implemented".

Legend: `[ok]` implemented and pinned by a named test -- `[part]` partial, with what is
missing stated -- `[ ]` not implemented -- `[no]` deliberate non-goal.

A Where cell marked `(to be written)` names the test that will pin the row once it exists; no
such test has been written yet, and the row cannot leave `[ ]` until it has. The Milestone
column places the row on the ladder in section 2, and `-` means it is not placed yet.

Update the affected row in the same commit that changes the behaviour. A row and its test
drift apart within one release, and the document becomes useless exactly when it is needed.

## 1. Obligations

| Obligation | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `parser.parse()` | RFC 2622 section 2 | `[ok]` | `tests/test_parser.py::test_parse_route_objects_from_rfc_section_4_figure_8`, `tests/test_parser.py::test_continuation_space_tab_plus`, `tests/test_parser.py::test_raw_is_the_exact_input_slice_and_not_rebuilt` | M1 |
| `parser.parse_lenient()` | RFC 2622 section 2 | `[ok]` | `tests/test_parser.py::test_no_colon_line_is_syntax_error_strict_and_issue_lenient`, `tests/test_parser.py::test_non_ascii_in_value_strict_refuses_lenient_keeps_with_issue` | M1 |
| `ranges.parse_prefix_range()` | RFC 2622 section 2; RFC 4012 section 2.4 | `[ok]` | `tests/test_ranges.py::test_published_member_examples`, `tests/test_ranges.py::test_operator_on_operator_is_error` | M4 |
| `ranges.apply_operator()` | RFC 2622 section 2 | `[ok]` | `tests/test_ranges.py::test_published_set_equivalence`, `tests/test_ranges.py::test_published_equivalence_with_empty_result` | M4 |
| `ranges.contains()` | RFC 2622 section 2 | `[ok]` | `tests/test_ranges.py::test_member_must_lie_inside_the_network`, `tests/test_ranges.py::test_ipv4_range_applied_to_ipv6_prefix_never_matches` | M4 |
| `parser.parse-bytes` | RFC 2622 section 2 (ASCII only) | `[ ]` | `tests/test_parser.py::test_parse_bytes` (to be written) | M1 |
| `parser.class-first` | RFC 2622 section 2 ("should be specified first") | `[ ]` | `tests/test_parser.py::test_class_attribute_first` (to be written) | M1 |
| `names.validate` | RFC 2622 section 2 (object names, reserved words), section 5 paragraphs 2 and 3 and Appendix B TKN_*NAME (set and hierarchical names) | `[ok]` | `tests/test_names.py::test_validate`, `tests/test_names.py::test_validate_refuses`, `tests/test_names.py::test_every_reserved_word_is_refused_as_an_object_name` | M3 |
| `objects.matches_prefix()` | RFC 2622 | `[ ]` | `tests/test_obligations.py::test_matches_prefix` (to be written) | M4 |
| `sets.expand()` | RFC 2622 section 5: as-set and route-set; an rtr-set raises `NotImplementedError` (row `sets.expand-rtr-set`) | `[part]` | `tests/test_sets.py::test_figure_10_as_set_nesting`, `tests/test_sets.py::test_figure_13_route_set_nesting`, `tests/test_sets.py::test_wrong_class_names_are_refused` | M3 |
| `client.query()` | RFC 3912 section 2 over a `bgpfeed.budget.Gate`; `%` server messages split off, the rest through `parse_lenient` | `[ok]` | `tests/test_client.py::test_query_splits_server_messages_and_parses_objects`, `tests/test_client.py::test_non_utf8_reply_falls_back_to_latin_1_and_is_reported` | M2 |
| `resolve.origins()` | RFC 2622 | `[ ]` | `tests/test_obligations.py::test_origins` (to be written) | M4 |
| `compare.conflicts()` | design | `[ ]` | `tests/test_obligations.py::test_conflicts` (to be written) | M5 |
| `objects.route-view` | RFC 2622 section 4 Figure 7 and 8; RFC 4012 section 3 (`route_view`, `aut_num_view`) | `[ok]` | `tests/test_objects.py::test_route_view_figure_8`, `tests/test_objects.py::test_route6_view_rfc_4012_section_3`, `tests/test_objects.py::test_route_view_refuses` | M4 |
| `objects.set-views` | RFC 2622 section 5.1, 5.2, 5.5; RFC 4012 section 4.2 and 4.6 (`mp-members`), `set_view` | `[ok]` | `tests/test_objects.py::test_as_set_view_figure_10_with_hierarchical_member`, `tests/test_objects.py::test_route_set_mp_members_rfc_4012_section_4_2`, `tests/test_objects.py::test_double_operator_is_an_issue_not_a_member` | M3 |
| `sets.expand-flat` | RFC 2622 section 5.1 Figures 10 and 11: nesting, `mbrs-by-ref` by maintainer and `ANY`, cycles reported, depth and missing sets reported | `[ok]` | `tests/test_sets.py::test_figure_10_as_set_nesting`, `tests/test_sets.py::test_figure_11_mbrs_by_ref_admits_only_the_listed_maintainer`, `tests/test_sets.py::test_as_set_cycle_terminates_and_is_reported_but_complete`, `tests/test_sets.py::test_depth_bounds_the_nesting_and_marks_the_result_incomplete` | M3 |
| `sets.expand-route-set` | RFC 2622 sections 5.2, 5.3 and errata 8243 (editorial: the 5.3 heading is misplaced, no behaviour changes); Figures 13 to 15, range operators over named sets, `mp-members` of RFC 4012 section 4.2, cycles solved as the least fixed point | `[ok]` | `tests/test_sets.py::test_figure_13_route_set_nesting`, `tests/test_sets.py::test_section_5_2_range_operators_distribute_over_a_named_set`, `tests/test_sets.py::test_figure_14_mbrs_by_ref_on_route_sets`, `tests/test_sets.py::test_figure_15_as_numbers_and_as_sets_in_a_route_set`, `tests/test_sets.py::test_route_set_cycle_reaches_a_fixed_point_of_the_membership_equations` | M3 |
| `sets.report` | design: every issue is listed, none trimmed; `complete` false for `missing`, `depth`, `universe`, `peeras`, `unreadable`, `ambiguous`; two definitions are unioned and reported `ambiguous` | `[ok]` | `tests/test_sets.py::test_report_lists_every_issue_in_order`, `tests/test_sets.py::test_two_definitions_are_unioned_and_reported_as_ambiguous`, `tests/test_sets.py::test_predefined_sets_are_never_expanded_and_are_reported` | M3 |
| `sets.complete-ambiguous` | review-F finding 4 (round 18): a set with conflicting definitions, and an unreadable `member-of` or `mnt-by` of a joining route or aut-num, make `Expansion.complete` false | `[ok]` | `tests/test_sets.py::test_conflicting_definitions_make_the_expansion_incomplete`, `tests/test_sets.py::test_unreadable_member_of_and_mnt_by_reach_the_expansion` | M3 |
| `sets.expand-linear` | review-F finding 3 (round 18): issue de-duplication is a set lookup (20 000 unreadable members took 19.8 s, now milliseconds) and the as-set members of one route-set share a walk per remaining depth and operator, so K as-sets reaching a chain of L cost K + L opens; route-sets that each reach the same chain are still walked once per route-set | `[part]` | `tests/test_sets.py::test_unreadable_members_cost_linear_time`, `tests/test_sets.py::test_route_set_members_sharing_an_as_set_chain_open_it_once`, `tests/test_sets.py::test_shared_walk_keeps_each_members_operator_and_depth` | M3 |
| `client.whois-query` | RFC 3912 section 2: request ended CR LF, read until the server closes, bounded by size and time; a request holding a line break or control character is refused before connecting; IRRd query interface is operational practice | `[ok]` | `tests/test_client.py::test_request_is_the_needle_then_cr_lf_and_the_reply_is_read_to_close`, `tests/test_client.py::test_reply_holding_cr_and_lf_is_read_whole_not_to_the_first_line`, `tests/test_client.py::test_oversize_reply_is_refused`, `tests/test_client.py::test_server_that_never_closes_times_out` | M2 |
| `client.source-allow-list` | `client.SourcePolicy`, round 20: a caller may pass an allow-list of hosts (the default is no list, so no existing caller breaks: no project document names a server, and which hosts to default to is the owner's decision; an empty set, `NO_HOSTS`, refuses all); a query reaches port 43 unless the caller lists others, and never an IP literal (addresses, bracketed IPv6 and the numeric shorthands) unless the caller allows literals; checked before the gate slot and before any connection; RFC 3912 sections 4 and 5 say the protocol has no security, which is why the policy sits in the client (not re-read this round: the RFC library was empty) | `[ok]` | `tests/test_client.py::test_the_default_policy_has_no_host_list_and_still_refuses_literals_and_other_ports`, `tests/test_client.py::test_an_empty_host_list_refuses_every_host_before_connecting`, `tests/test_client.py::test_an_unlisted_host_is_refused_before_connecting`, `tests/test_client.py::test_a_port_other_than_43_is_refused_unless_the_caller_allows_it`, `tests/test_client.py::test_an_ip_literal_is_refused_even_when_listed_unless_the_caller_allows_literals`, `tests/test_client.py::test_query_applies_the_policy_to_the_parsed_source` | M2 |
| `client.rate-policy` | design, decided 2026-11-13: one implementation of politeness, `bgpfeed.budget` (`policy`, `Gate`); this project sets no default rate | `[ok]` | `tests/test_client.py::test_rate_policy_concurrency_cap_holds_across_queries`, `tests/test_client.py::test_rate_policy_spacing_is_taken_from_the_gate_not_this_module`, `tests/test_client.py::test_slot_is_released_when_the_query_fails` | M2 |
| `parser.signature-preserved` | RFC 7909 | `[ ]` | `tests/test_parser.py::test_signature_attribute_preserved` (to be written) | M1 |
| `parser.geofeed-preserved` | RFC 9632 section 3 | `[ ]` | `tests/test_parser.py::test_geofeed_attribute_preserved` (to be written) | M1 |
| `corpus.fixtures` | design | `[ ]` | `tests/test_corpus.py::test_fixture_provenance` (to be written) | M1 |
| `sets.expand-rtr-set` | RFC 2622 section 5.5 Figures 18 to 20, RFC 4012 section 4.6: members are inet-rtr names, addresses and rtr-set names; `mbrs-by-ref` through inet-rtr `member-of`. `set_view` reads the members, `expand` refuses the class | `[ ]` | `tests/test_sets.py::test_expand_rtr_set` (to be written) | M3 |
| `objects.filter-peering-set-views` | RFC 2622 sections 5.4 and 5.6 and RFC 4012 sections 4.3, 4.4 (`mp-filter`, `mp-peering`; a filter-set with both `filter` and `mp-filter` should be rejected). Erratum 7564 changes the section 5.6 peering-set example from `AS1 at 9.9.9.1` to `AS3 at 9.9.9.1`; the Appendix B grammar is the source for the filter and peering syntax | `[ ]` | `tests/test_objects.py::test_filter_and_peering_set_views` (to be written) | M4 |
| `client.http` | the roadmap milestone says whois and HTTP clients for four IRR databases; neither IRRd's HTTP interface nor the RIPE REST API is an RFC, so each needs its own recorded source before a row can claim anything | `[ ]` | `tests/test_client.py::test_http_query` (to be written) | M2 |
| `sets.store-over-whois` | a `Store` that answers `set_views`, `aut_nums_referring`, `routes_referring` and `routes_originated_by` by IRRd or RIPE queries through `client.query`, so expansion can run against a live database without a dump | `[ ]` | `tests/test_sets.py::test_whois_store` (to be written) | M2 |
| `names.hierarchical-authority` | RFC 2622 section 5 paragraph 4: only the maintainer of `AS1` can create `AS1:AS-FOO`. This is registry authorisation (RFC 2725), a non-goal here; `expand` treats a hierarchical name as an opaque set name and does not check who created it | `[no]` | `tests/test_names.py::test_validate` | M3 |
| `deps.bgpfeed-import-chain` | `client` imports `bgpfeed.budget`, and `bgpfeed/__init__.py` imports every bgpfeed module, which now imports asnkit and pathattr; the sibling-path setup therefore lists `../bgpfeed`, `../asnkit` and `../pathattr`. A leaf module for the budget, or a lazy `bgpfeed/__init__`, would end the chain: an owner call | `[ ]` | `pyproject.toml` pythonpath and mypy_path | - |

## 2. Milestones

- M1 RPSL parser with round trip preserving comments and source
- M2 whois and HTTP clients for the four major databases (do after M3 and M4: most of the evidence is offline; `parser` and `ranges` need no network)
- M3 set expansion with cycle detection and ambiguity output
- M4 prefix origin resolution with provenance per answer
- M5 the IRR against RPKI against observed comparison
- M6 publication: 0.1.0

Every milestone is accepted by its rows above flipping to `[ok]` with a named test, not by
the code existing. Coverage in `pyproject.toml` ratchets in the same commit.

## 3. Errata watch

- RFC 2622 carries 3 verified errata and is updated by RFC 4012 and RFC 7909; RFC 4012 adds the IPv6 and multicast policy extensions and RFC 7909 adds a signature attribute validated against the RPKI (rfclib, 2026-11-07). Verify both before M2.
- RFC 2622 verified errata, read 2026-11-13: 6588 (typo "authenticaiton", editorial); 7564 (technical, section 5.6: the peering-set example has `AS3 at 9.9.9.1` where the text printed `AS1 at 9.9.9.1`; matters only to a test built on that example, none exists yet); 8243 (editorial, the section 5.3 heading is misplaced inside 5.2 and the `rs-any` sentences belong to 5.3). Section 2, which the parser and ranges implement, has none.
- RFC 4012 and RFC 2725 and RFC 7909 have no errata (rfclib, 2026-11-13). RFC 4012 section 2.4 cites RFC 3513 for IPv6 text forms; RFC 3513 is obsolete, replaced by RFC 4291.
- The four large IRRs differ in practice on comments, mangling and mirroring latency. Treat divergence as data and record which database answered.
- Set expansion read 2026-11-13: RFC 2622 section 5 in full and Appendix B (the grammar) through rfclib. Errata 7564 (peering-set example, section 5.6) and 8243 (heading placement, section 5.3) do not change any behaviour implemented so far; 6588 is a typo in section 3. Appendix B writes the set-name tokens (`TKN_ASNAME` and the rest) with `PeerAS` allowed as a hierarchical component, and the grammar writes a route-set member as `TKN_PRFXV4`, `TKN_PRFXV4RNG` and the name and AS tokens each with an optional `OP_MS`, which is what `objects._member` reads.
- RFC 2622 section 5.3 says the set `rs-any` holds all routes registered in the IRR and `as-any` all ASes. They are reserved words (section 2), so no object carries them as its name; expansion reports them as `universe` and never enumerates them.

## 4. Deliberate non-goals

| Non-goal | Status | Revisit when |
|---|---|---|
| generating router configuration from RPSL | `[no]` | a named document requires it |
| being an IRR server or handling maintainer authentication and object updates | `[no]` | a named document requires it |
| validating route authorisation policy, which is rpkit | `[no]` | a named document requires it |

## 5. Open questions

- **IPv6 range maximum.** RFC 4012 section 2.4 says the IPv6 range operator is that of RFC 2622 section 2 and does not state the maximum length; `ranges` uses 128. Owner or IRRd documentation to confirm.
- **Whitespace-only line.** RFC 2622 section 2 says a blank line ends an object and a space starts a continuation; a line of only spaces is both. The parser treats it as blank (dumps carry such lines). Compare with IRRd and RIPE behaviour on a real dump before M2.
- **Non-ASCII text.** The RFC allows ASCII only; IRR dumps carry Latin-1 and UTF-8 in free text. `parse` refuses, `parse_lenient` keeps and reports. Whether `parse_bytes` decodes Latin-1 is undecided.
- **Prefix ranges that select nothing** (`^8-12` on a /16, `^-` on a /32) are refused by `ranges.parse_prefix_range`; the RFC does not call them errors. Refused so far because a silent empty range hides a typo; reconsider against real dumps.
- **Plan statement.** `docs/plan.md` says "Depends on: None". True for M1 to M4; M5 (IRR against RPKI against observed) consumes rpkit and routevalid data shapes, and M2 `client.whois_query` overlaps the RFC 3912 client already in registrata. The plan is generated; the correction belongs in PORTFOLIO.md.
- **One budget implementation: decided 2026-11-13.** `client.rate_policy` and bgpfeed's per-source budget are the same design; bgpfeed's `budget` module is the one, and `client.query` takes a `bgpfeed.budget.Gate`. The import chain it creates is row `deps.bgpfeed-import-chain`.
- **RFC 7909 `signature:`** is parse-and-preserve only in 0.1 unless the owner accepts a CMS and RPKI validation dependency on signeddata and rpkit.

## 6. Publication checklist

- [ ] every `[ ]` row above either `[ok]` or moved to a named later milestone
- [ ] `docs/research.md` claims re-verified and the dated ones either promoted or deleted
- [ ] interoperability evidence recorded in `docs/` against a non-Python implementation
- [ ] `tools/check_dist.py` proves the wheel ships the fixtures the README promises
- [ ] version 0.1.0 tagged, trusted publisher configured, README badges uncommented
