"""deterministic re-evaluation of history against a rule set.

`fixture_loader` reads a recorded observation set from disk or memory, so a replay is a fixture and not a network call. `reevaluate` is a placeholder until the milestone named in ROADMAP.md lands: it raises instead of returning a plausible empty value.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

from .observe import Observation

if TYPE_CHECKING:
    from datetime import datetime
    from typing import Any

    Rules = Any  # placeholder: give it a real type in the milestone that needs it
    Store = Any  # placeholder: give it a real type in the milestone that needs it

__all__ = [
    "fixture_loader",
    "reevaluate",
]


def fixture_loader(recorded: bytes | str | os.PathLike[str]) -> tuple[Observation, ...]:
    """Load a recorded observation set (design), in the order recorded.

    ``recorded`` is the set itself as ``bytes``, or the path of a file holding it: the concatenated `observe.Observation.to_bytes` lines, so writing the result back gives the same bytes. An empty set gives an empty tuple; it says nothing about what was consulted (see `visibility.Consultation`). The whole set is read into memory.

    Raises:
        OSError: the file cannot be read.
        ValueError: a line is not a stored observation, or the last one is cut short.
    """
    data = recorded if isinstance(recorded, bytes) else Path(recorded).read_bytes()
    *lines, rest = data.split(b"\n")
    if rest:
        raise ValueError(f"record {len(lines) + 1}: cut short, no newline at its end")
    found = []
    for number, line in enumerate(lines, start=1):
        try:
            found.append(Observation.from_bytes(line + b"\n"))
        except ValueError as error:
            raise ValueError(f"record {number}: {error}") from error
    return tuple(found)


def reevaluate(store: Store, rules: Rules, since: datetime) -> list:
    """Pending behaviour defined by RFC 9324.

    Not implemented yet. See the ``replay.reevaluate()`` row in ROADMAP.md; this stub
    raises on purpose so nothing downstream mistakes it for working code.
    """
    raise NotImplementedError("reevaluate() is not implemented: RFC 9324")
