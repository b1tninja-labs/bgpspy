# Plan: merge the BGP projects into one

Drafted 2026-12-14 and carried out the same day. For step 10 the owner had the six old directories and GitHub
repositories deleted, not archived, on 2026-12-14; their history is in this repository. Two differences from the
draft: the `asnkit` module is `bgpspy.archive`, and each module's documents are under `docs/<module>/`. `rpslkit`,
which the draft did not list, was merged later the same day as `bgpspy.irr`. The name `bgpy` was considered: PyPI
has it (an unrelated package), and `bgpy-pkg`, a BGP simulator, installs a module called `bgpy`.

## Proposal

One repository and one package for the six BGP projects. Each project becomes a module.

## What exists today (measured 2026-12-14)

| Project | Lines | Uses | Tests passed / skipped | Roadmap ok / part / open | Unpushed commits |
|---|---|---|---|---|---|
| `pathattr` | 3,257 | nothing | 213 / 13 | 34 / 1 / 9 | 6 |
| `asnkit` | 1,369 | pathattr | 249 / 6 | 20 / 2 / 9 | 3 |
| `bgpfeed` | 1,469 | asnkit, pathattr | 150 / 4 | 19 / 4 / 9 | 5 |
| `bmpkit` | 1,774 | bgpfeed, pathattr | 193 / 11 | 26 / 2 / 6 | 4 |
| `routevalid` | 1,323 | pathattr | 165 / 7 | 22 / 1 / 19 | 3 |
| `bgpspy` | 1,910 | pathattr, bgpfeed | 274 / 3 | 31 / 4 / 4 | no remote |

None declares a third-party runtime dependency. None has a release tag. Whether any name is on PyPI was not checked.

Code outside the six that uses them: `rpslkit` (`bgpfeed.budget`, plus paths to `asnkit` and `pathattr`) and
`lgc` (an optional `pathattr` extra).

## Name (owner's decision)

Recommended: `bgpspy`. It has no GitHub repository yet, and it follows the "spy" naming for tools that inspect.
The other candidate is `pathattr`, which already has a repository but names only the codec.

## Layout

| New module | Comes from |
|---|---|
| `bgpspy.codec` | `pathattr` |
| `bgpspy.archive` | `asnkit` (MRT, RIB, longest-prefix match, history) |
| `bgpspy.feeds` | `bgpfeed` (RIS, RouteViews, MRT events, budget, state) |
| `bgpspy.model` | `bgpfeed.model`, the event model several modules share |
| `bgpspy.bmp` | `bmpkit` |
| `bgpspy.validate` | `routevalid` |
| `bgpspy.speaker` | today's `bgpspy` (session, transport, events) |

- One command, `bgpspy`, with subcommands in place of six programs.
- The base install needs nothing outside the standard library. The only extra left is `rpki`, for the outside
  libraries `rpkit` and `rtrkit`. The `mrt`, `feeds`, `codec`, `paths` and `events` extras disappear.
- The codec stays free of networking and imports no other module. A test enforces this, so the separation that a
  repository boundary gave is not lost.

## Steps

Each step is one or more commits and ends with every gate green. The old directories are not changed until step 8,
so stopping at any point loses nothing.

1. Record the baseline above again, including which tests are skipped and why.
2. Bring each repository's history into `bgpspy` (move its files into place on a temporary clone, then
   `git merge --allow-unrelated-histories`), so blame and the unpushed commits survive. Order, by dependency:
   codec, mrt, feeds and model, bmp, validate.
3. Move today's `bgpspy` modules into `speaker`.
4. Rewrite imports and the lazy-import and declared-dependency tests.
5. Put tests under `tests/<module>/` and keep one `test_roadmap_rows.py`.
6. Join the six `ROADMAP.md` files (152 ok, 14 part, 56 open, with row ids prefixed by module), RFC maps,
   changelogs and agent notes. No row changes status in the move.
7. One command line and one CI workflow, run on Linux, Windows and Python 3.12.
8. Point `rpslkit` and `lgc` at the new modules.
9. Update `projecthub` (registry and generated files, in its own worktree) and `PORTFOLIO.md`.
10. Retire the old directories and repositories.

Done means: every test from the baseline is present and passing or skipped for the same reason, ruff and mypy are
clean, and `projecthub shells verify` passes for the new project.

## Left out

`rpkit`, `rtrkit` and `rpslkit` are related to routing but stay separate: they are about RPKI, the RTR protocol
and IRR data, not BGP itself. M4 (dialling and announcing) is unaffected and still waits for the owner.

## Risks

- Import names change everywhere. With no release tags this should break only the two users above.
- A large move makes other work on these six conflict. Do it while no other session is writing to them.
- One version number and one release for everything.

## Decisions needed

1. The name.
2. Whether `routevalid` is part of the merge (recommended: yes).
3. What happens to the five GitHub repositories: archive with a pointer (recommended), or delete. Decided: deleted.
4. Whether to push the unpushed commits to the old repositories first. Not needed for the merge.
