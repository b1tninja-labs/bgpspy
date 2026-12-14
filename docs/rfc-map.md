# Where every claim in this repository comes from

Read through the `primarysource` `rfc_*` tools on 2026-12-13.

| Document | Status | Used for |
|---|---|---|
| RFC 4271 | Draft Standard; updated by RFC 4724, 6286, 6608, 6793, 7606, 7607, 7705, 8212, 8654, 9072, 9687, 9774; 9 verified errata | sections 4, 6 and 8: messages, error handling, the state machine |
| RFC 2918 | Proposed Standard | section 4: ignoring a ROUTE-REFRESH for an unadvertised family |
| RFC 4486 | Proposed Standard, updated by RFC 9003 (RFC 8203 is obsolete) | section 3: Cease subcodes |
| RFC 5492 | Draft Standard | capabilities in OPEN |
| RFC 6608 | Proposed Standard | section 3: FSM Error subcodes |
| RFC 6793 | Proposed Standard | sections 4.1 and 4.2: four-octet AS numbers and AS_TRANS; section 4.2.3: the rebuilt path in `bgpspy.events` |
| RFC 6396 | Proposed Standard | section 4.4.1: FSM state numbers on events |
| RFC 7606 | Proposed Standard | section 2: the approaches to a bad UPDATE |
| RFC 7607 | Proposed Standard | AS 0 is refused |
| RFC 4760 | Draft Standard | sections 3, 4 and 6: `bgpspy.events` reports MP routes; the capability is not implemented (session.multiprotocol) |
| RFC 5082 | Proposed Standard | not implemented (transport.gtsm-and-auth) |
| RFC 5925 | Proposed Standard, obsoletes RFC 2385 | not implemented (transport.gtsm-and-auth) |
| RFC 6286 | Proposed Standard | not implemented (session.bgp-identifier-6286) |
| RFC 8212 | Proposed Standard | not implemented (announce.default-deny) |
| RFC 8654 | Proposed Standard | not implemented (session.extended-message) |
| RFC 9003 | Proposed Standard | not implemented (session.shutdown-communication) |
| RFC 9072 | Proposed Standard | decoding only, in pathattr |
| RFC 9234 | Proposed Standard | not implemented (session.role) |
| RFC 9687 | Proposed Standard | not implemented (announce.default-deny) |
