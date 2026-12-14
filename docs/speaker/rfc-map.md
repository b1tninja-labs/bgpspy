# Where every claim in this repository comes from

Read through the `primarysource` `rfc_*` tools on 2026-12-13; statuses, updates and errata checked again on 2026-12-14.

| Document | Status | Used for |
|---|---|---|
| RFC 4271 | Draft Standard; updated by RFC 4724, 6286, 6608, 6793, 7606, 7607, 7705, 8212, 8654, 9072, 9687, 9774; 9 verified errata | sections 4, 6 and 8: messages, error handling, the state machine; section 10: KEEPALIVE jitter; sections 5.1.3, 6.3 and 9: the semantic next-hop checks and what an ignored route replaces |
| RFC 2545 | Proposed Standard | sections 2 and 3: the 16 or 32 octet IPv6 next hop, global then link-local |
| RFC 2918 | Proposed Standard, updated by RFC 7313 | section 4: ignoring a ROUTE-REFRESH |
| RFC 4486 | Proposed Standard, updated by RFC 9003 (RFC 8203 is obsolete) | section 3: Cease subcodes; section 4: the maximum prefix Cease and its Data field |
| RFC 5492 | Draft Standard, updated by RFC 8810 | sections 3 and 4: capabilities in OPEN, and leaving them out after a rejection; one erratum, rejected |
| RFC 6608 | Proposed Standard | section 3: FSM Error subcodes |
| RFC 6793 | Proposed Standard; no verified errata | sections 4.1 and 4.2: four-octet AS numbers and AS_TRANS; section 4.2.3: the rebuilt path and aggregator (`Received.as_information`); section 6: AS4_PATH and AS4_AGGREGATOR errors |
| RFC 7606 | Proposed Standard, no verified errata | sections 2 to 7: the approaches to a bad UPDATE; section 6: what is logged about one |
| RFC 7607 | Proposed Standard | AS 0 is refused |
| RFC 4724 | Proposed Standard, updated by RFC 8538; 1 verified erratum (metadata: it updates RFC 4271) | not implemented: section 2's End-of-RIB marker is delivered as an empty update |
| RFC 4760 | Draft Standard; updated by RFC 7606; verified erratum 1573 | sections 3, 4, 7 and 8: the MP attributes, the rules of their next hop, error handling and the capability |
| RFC 6396 | Proposed Standard; 2 verified errata, both in Appendix A | section 4.4.1: FSM state numbers on events |
| RFC 5082 | Proposed Standard, obsoletes RFC 3682; no errata | sections 2.2 and 3: TTL 255 sent and required, off by default (transport.gtsm, Linux only) |
| RFC 5925 | Proposed Standard, obsoletes RFC 2385; 4 verified errata | not implemented (transport.tcp-ao) |
| RFC 6286 | Proposed Standard; one erratum held, editorial | sections 2.1 and 2.2: the BGP Identifier |
| RFC 8212 | Proposed Standard | not implemented (announce.default-deny) |
| RFC 8654 | Proposed Standard, no errata | sections 3 to 6: the Extended Message capability and the receive limit |
| RFC 8950 | Proposed Standard | section 4: not advertised, so an IPv4 next hop is 4 octets |
| RFC 9003 | Proposed Standard | sections 2 to 4: the Shutdown Communication |
| RFC 9072 | Proposed Standard | decoding only, in pathattr |
| RFC 9234 | Proposed Standard | section 4: the Role capability and Role Mismatch; section 5: the OTC ingress procedure, not the egress one |
| RFC 9687 | Proposed Standard, no errata | sections 4 to 6: the Send Hold Timer (session.send-hold-timer) |
| RFC 9774 | Proposed Standard | section 3: AS_SET and AS_CONFED_SET are treat-as-withdraw |
