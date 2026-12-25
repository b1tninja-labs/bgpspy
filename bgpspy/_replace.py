"""Waiting out a Windows sharing conflict on an atomically replaced file.

Windows refuses to rename over a file that any handle has open, and refuses to rename a file
that a handle holds without delete sharing; ``open`` shares no delete. A concurrent reader, a
virus scanner or an indexer therefore makes ``os.replace`` raise ``PermissionError`` until it
closes its handle, and a read that meets a replacement can fail the same way. The conflict is
retried for about a second and then raised. Elsewhere the error is raised at once.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable

__all__ = ["retry_denied"]

_DELAYS = (0.001, 0.002, 0.004, 0.008, 0.016, 0.032) + (0.05,) * 19


def retry_denied[T](action: Callable[[], T]) -> T:
    """Call ``action``; on Windows, call it again while it raises ``PermissionError``.

    ``action`` must have no effect when it raises. The last error propagates.
    """
    if sys.platform == "win32":
        for delay in _DELAYS:
            try:
                return action()
            except PermissionError:
                time.sleep(delay)
    return action()
