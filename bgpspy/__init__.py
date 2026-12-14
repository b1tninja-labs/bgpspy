"""bgpspy: BGP in pure Python.

``codec`` reads and writes messages, ``speaker`` holds a session, ``archive`` reads MRT files, ``feeds``
follows public route feeds, ``bmp`` reads BGP Monitoring Protocol and ``validate`` judges routes. Importing
``bgpspy`` loads none of them.
"""

from __future__ import annotations

__version__ = "0.0.1"

__all__ = ["__version__"]
