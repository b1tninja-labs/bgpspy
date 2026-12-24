"""bgpspy.archive -- prefix to ASN, current and historical.

pyasn is the tool everyone uses and it stopped moving in 2023: 1.6.2, 2023-09-01, a C
extension out of a Python 2 lineage with no type hints, no async and no ROV state.
"""

from __future__ import annotations

from .. import __version__
from . import apps, cli, history, indexfile, lpm, mrt, rib, rov
from .history import Archive, lookup, lookup_asn
from .lpm import build_radix, longest_match
from .mrt import iter_bgp4mp, iter_records
from .rib import iter_rib_entries, origin_of
from .rov import Annotation, annotate

__all__ = [
    "Annotation",
    "Archive",
    "__version__",
    "annotate",
    "apps",
    "build_radix",
    "cli",
    "history",
    "indexfile",
    "iter_bgp4mp",
    "iter_records",
    "iter_rib_entries",
    "longest_match",
    "lookup",
    "lookup_asn",
    "lpm",
    "mrt",
    "origin_of",
    "rib",
    "rov",
]
