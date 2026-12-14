> Notes of the `bgpfeed` project before the merge. Where they differ from the root AGENTS.md, that one holds.

# Instructions for coding agents

Live and archive upstream feeds: RIPE RIS websocket streaming and RouteViews BGP2K MRT deltas, with checkpointing and a normalised event model shared with bmpkit.

Primary documents are listed in `docs/rfc-map.md` with statuses and known errata.
The obligation table in `ROADMAP.md` records what is owed, and `README.md` explains
what the library is for. Read those three before changing anything.

## Finding work

If the person gave you a task, do that task.

If you arrived with nothing to do, run this from this directory:

    python -m projecthub pickup --who <your name> --project bgpfeed

Its output is your assignment: one row, already claimed for you, with what to build, the commands that prove
it and the ways to end it. The board decides the order of work, so the row it gives you is the row to work,
even if it is in another project. `NO WORK` is a real answer: ask the person what to work on.

Without the workspace beside this repository, read `.projecthub/packet.md` if it exists. If it does not, ask what
to work on.

## Commands

    python -m pip install -e ".[dev]"
    python -m pytest -q
    python -m pytest -q tests/test_roadmap_rows.py
    python -m pytest -q tests/test_public_api.py::test_stubs_are_loud
    python -m ruff check .
    python -m ruff format --check .
    python -m mypy bgpfeed tests

The first line installs the dev extras. The six commands after it are the gates,
and all six must pass before a change is finished. CI runs the same set on Linux
and Windows, plus the suite under `python -O`.

## Invariants

These are the points where a plausible-looking change makes the project wrong
rather than merely incomplete.

1. **Roadmap honesty.** Never change a `ROADMAP.md` row from `[ ]` to `[ok]` unless
   the test named in its `Where` cell exists, passes, and would fail if the behaviour
   regressed. A Where cell marked `(to be written)` names a test nobody has written:
   write it, then drop the marker in the same commit that flips the row.
   `tests/test_roadmap_rows.py` checks only that every row names a callable the
   package defines; it cannot tell a passing test from a missing one, so this rule
   is the check. Do not weaken that test, skip it, or delete it to get a green run.
2. **No silent stubs.** Code that is not implemented raises `NotImplementedError`.
   Never return an empty value, an empty collection, or a result object that reports
   success. A protocol library that answers nothing is worse than one that refuses
   to answer, and `tests/test_public_api.py` enforces that every stub is loud.
3. **Normative text is never paraphrased from memory.** Fetch it with the `rfc_*`
   tools and cite the section. If the text you fetch does not say what the obligation claims,
   the obligation is wrong: fix the roadmap row and say so in the commit.
4. **Dependencies.** `pyproject.toml` here declares no runtime dependencies. Standard library
   only, except that the `cryptography` package may be used for cryptographic primitives (none are
   needed here). Everything else, including a WebSocket client, is ours or a sibling by path; the
   WebSocket question is an owner decision in ROADMAP.md section 5. The MRT codec is `asnkit` and the BGP
   codec is `pathattr`, both resolved from `../asnkit` and `../pathattr` through pytest's `pythonpath` and
   mypy's `mypy_path`; `rpslkit` imports `bgpfeed.budget` the same way, and the package namespace is lazy (PEP 562) so that import loads neither sibling. Real archive data is never vendored: `tools/fetch_corpus.py` fetches the pinned files of `tools/corpus.json` into a cache outside the tree (`BGPFEED_CORPUS_DIR`, else the user cache directory), one request per second, and the tests skip loudly without them. Files are found by SHA-256, so pointing `BGPFEED_CORPUS_DIR` and `ASNKIT_CORPUS_DIR` at one directory shares the updates files. The corpus tests take about 12 seconds and run with the default gates; fetch first with `python tools/fetch_corpus.py`.
5. **Scope.** What is deliberately absent is listed under Non-goals in `README.md`.
   An agent that "helpfully" implements a non-goal has expanded the API surface that
   has to be supported forever.

## Read before implementing

- RFC 6396 carries 2 verified errata (Appendix A bytes); RFC 8050 adds the ADD-PATH subtypes and is in the spine.
- RIS and RouteViews are operational services, not specifications: pin the endpoint and message version in tests and expect change without notice.

## Protocol work

`.clinerules/10-rfclib.md` describes the `rfc_*` tool calls to make for each obligation
and lists the section refs for this project. If you are not running in Cline, the
same procedure applies: confirm the document, read its errata, pull the normative
statements, then write code.
