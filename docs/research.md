# Research notes

These notes quote other projects' release records and trackers, which age faster than the other documents here, so read each with its date. Anything that survives gets promoted into README.md or ROADMAP.md, and the citation rules in rfc-map.md apply before any of it reaches code. The first section is `pathattr`'s; the others name the project they came from.

## PyPI landscape, collected 2026-11-05

Method: `pypi.org/simple/{name}/` for existence and `pypi.org/pypi/{name}/json` for version, summary and last release date. Both signals matter, and neither alone is sufficient:

- A name can be registered with no files at all. That reads as an error from the  JSON API and as a success from the index. It is a squat, and it is just as  unavailable as a released project. `tr069` is one such name.
- A delisted project disappears from search while its name stays reserved, so  absence from search is not an invitation.

| Project | Version | Last release | Finding |
|---|---|---|---|
| exabgp | 5.0.15 | 2026-10-17 | a BGP daemon with an external process API, not an importable codec |
| pybgp3 | - | - | stale; absent from PyPI as a maintained project |
| bgpkit, bgpspy, ribkit, pathattr | - | - | all free on PyPI (2026-11-05); bgpkit and bgpspy collide with tool and service brands |

## Names rejected as confusable

PyPI's squatting policy can block a name one edit away from a live project, and an admin transfer later costs more than picking a distinct name on day one. The obvious names in this space were checked and, where they sat near a live project, passed over in favour of something self-describing.

## Follow up

- Re-run the survey before the first release. The field moved twice during the  original pass, with two neighbouring projects shipping within five days of it.
- Confirm the scope of any project noted as unverified above before repeating the  claim that a corner of PyPI is empty.


---

# Research notes: asnkit

## PyPI landscape, collected 2026-11-05

Method: `pypi.org/simple/{name}/` for existence and `pypi.org/pypi/{name}/json` for version, summary and last release date. Both signals matter, and neither alone is sufficient:

- A name can be registered with no files at all. That reads as an error from the  JSON API and as a success from the index. It is a squat, and it is just as  unavailable as a released project. `tr069` is one such name.
- A delisted project disappears from search while its name stays reserved, so  absence from search is not an invitation.

| Project | Version | Last release | Finding |
|---|---|---|---|
| pyasn | 1.6.2 | 2023-09-01 | the incumbent: C extension, no typing, no ROV, a build-a-db step |
| netflow | 0.12.2 | 2023-08-20 | flow export codecs, adjacent rather than overlapping |
| py-radix | - | - | a trie primitive; no MRT, no history |

## Names rejected as confusable

PyPI's squatting policy can block a name one edit away from a live project, and an admin transfer later costs more than picking a distinct name on day one. The obvious names in this space were checked and, where they sat near a live project, passed over in favour of something self-describing.

## Follow up

- Re-run the survey before the first release. The field moved twice during the  original pass, with two neighbouring projects shipping within five days of it.
- Confirm the scope of any project noted as unverified above before repeating the  claim that a corner of PyPI is empty.


---

# Research notes: bgpfeed

## PyPI landscape, collected 2026-11-05

Method: `pypi.org/simple/{name}/` for existence and `pypi.org/pypi/{name}/json` for version, summary and last release date. Both signals matter, and neither alone is sufficient:

- A name can be registered with no files at all. That reads as an error from the  JSON API and as a success from the index. It is a squat, and it is just as  unavailable as a released project. `tr069` is one such name.
- A delisted project disappears from search while its name stays reserved, so  absence from search is not an invitation.

| Project | Version | Last release | Finding |
|---|---|---|---|
| bgpstream | - | - | the C library everyone wraps; absent from PyPI (2026-11-05) |
| ris, routeviews, bgpfeed | - | - | all free on PyPI (2026-11-05) |
| exabgp rib scripts | - | - | ad hoc pollers, not a resumable client |

## Names rejected as confusable

PyPI's squatting policy can block a name one edit away from a live project, and an admin transfer later costs more than picking a distinct name on day one. The obvious names in this space were checked and, where they sat near a live project, passed over in favour of something self-describing.

## Follow up

- Re-run the survey before the first release. The field moved twice during the  original pass, with two neighbouring projects shipping within five days of it.
- Confirm the scope of any project noted as unverified above before repeating the  claim that a corner of PyPI is empty.


---

# Research notes: bmpkit

## PyPI landscape, collected 2026-11-05

Method: `pypi.org/simple/{name}/` for existence and `pypi.org/pypi/{name}/json` for version, summary and last release date. Both signals matter, and neither alone is sufficient:

- A name can be registered with no files at all. That reads as an error from the  JSON API and as a success from the index. It is a squat, and it is just as  unavailable as a released project. `tr069` is one such name.
- A delisted project disappears from search while its name stays reserved, so  absence from search is not an invitation.

| Project | Version | Last release | Finding |
|---|---|---|---|
| bmp | 0.2.8 | 2026-10-16 | block-max learned sparse retrieval, unrelated |
| pybmp | 1.0.1 | 2016-11-05 | a BMP image handler |
| GoBGP and HurricanE Electric BMP tooling | - | - | Go and C; no importable Python consumer |

## Names rejected as confusable

PyPI's squatting policy can block a name one edit away from a live project, and an admin transfer later costs more than picking a distinct name on day one. The obvious names in this space were checked and, where they sat near a live project, passed over in favour of something self-describing.

## Follow up

- Re-run the survey before the first release. The field moved twice during the  original pass, with two neighbouring projects shipping within five days of it.
- Confirm the scope of any project noted as unverified above before repeating the  claim that a corner of PyPI is empty.


---

# Research notes: routevalid

## PyPI landscape, collected 2026-11-05

Method: `pypi.org/simple/{name}/` for existence and `pypi.org/pypi/{name}/json` for version, summary and last release date. Both signals matter, and neither alone is sufficient:

- A name can be registered with no files at all. That reads as an error from the  JSON API and as a success from the index. It is a squat, and it is just as  unavailable as a released project. `tr069` is one such name.
- A delisted project disappears from search while its name stays reserved, so  absence from search is not an invitation.

| Project | Version | Last release | Finding |
|---|---|---|---|
| STEAL-179 and similar research tools | - | - | research artefacts, not maintained libraries |
| hosted monitoring dashboards | - | - | BGPStream based services: useful, but not something you can embed |
| routevalid, leakkit, stealer, bgp-hijack | - | - | all free on PyPI (2026-11-05) |

## Names rejected as confusable

PyPI's squatting policy can block a name one edit away from a live project, and an admin transfer later costs more than picking a distinct name on day one. The obvious names in this space were checked and, where they sat near a live project, passed over in favour of something self-describing.

## Follow up

- Re-run the survey before the first release. The field moved twice during the  original pass, with two neighbouring projects shipping within five days of it.
- Confirm the scope of any project noted as unverified above before repeating the  claim that a corner of PyPI is empty.


---

# Research notes: rpslkit

## PyPI landscape, collected 2026-11-05

Method: `pypi.org/simple/{name}/` for existence and `pypi.org/pypi/{name}/json` for version, summary and last release date. Both signals matter, and neither alone is sufficient:

- A name can be registered with no files at all. That reads as an error from the  JSON API and as a success from the index. It is a squat, and it is just as  unavailable as a released project. `tr069` is one such name.
- A delisted project disappears from search while its name stays reserved, so  absence from search is not an invitation.

| Project | Version | Last release | Finding |
|---|---|---|---|
| irrtree | 1.4.0 | 2021-06-24 | the working solution, four years without a release, no asyncio |
| rpsl | 0.1.dev1 | 2019-11-30 | a Raspberry Pi sensor library squatting the acronym |
| irr | 0.2 | 2021-09-28 | a numpy joke |

## Names rejected as confusable

PyPI's squatting policy can block a name one edit away from a live project, and an admin transfer later costs more than picking a distinct name on day one. The obvious names in this space were checked and, where they sat near a live project, passed over in favour of something self-describing.

## Follow up

- Re-run the survey before the first release. The field moved twice during the  original pass, with two neighbouring projects shipping within five days of it.
- Confirm the scope of any project noted as unverified above before repeating the  claim that a corner of PyPI is empty.
