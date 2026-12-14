"""The package namespace is lazy (PEP 562): ``import bgpspy.feeds.budget`` pulls in neither sibling.

PORTFOLIO section 9 item 15 ("RPKI and BGP data, round 2"): rpslkit, now bgpspy.irr, imports only the budget, so
loading the budget must not import bgpspy.archive or bgpspy.codec. The check runs in a fresh interpreter with
both siblings importable, so their absence from ``sys.modules`` is the namespace's doing and not a
missing path.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys

import pytest

import bgpspy.feeds

ROOT = pathlib.Path(__file__).resolve().parents[2]

PROBE = """
import sys
import bgpspy.feeds.budget
heavy = sorted(m for m in sys.modules if m.split(".")[0] in ("bgpspy.archive", "bgpspy.codec"))
others = sorted(m for m in sys.modules if m.startswith("bgpspy.feeds.") and m != "bgpspy.feeds.budget")
import bgpspy.archive, bgpspy.codec  # importable: the absence above is not a missing path
print(heavy, others)
"""


def test_import_budget_loads_neither_asnkit_nor_pathattr():
    paths = [str(ROOT), str(ROOT.parent / "bgpspy.archive"), str(ROOT.parent / "bgpspy.codec")]
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(paths))
    result = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
        [sys.executable, "-c", PROBE], capture_output=True, text=True, env=env, check=True
    )
    assert result.stdout.strip() == "[] []"


def test_public_names_resolve_on_first_access():
    assert bgpspy.feeds.iter_updates is bgpspy.feeds.mrt.iter_updates
    assert bgpspy.feeds.policy is bgpspy.feeds.budget.policy
    assert set(bgpspy.feeds.__all__) <= set(dir(bgpspy.feeds))


def test_an_unknown_name_is_an_attribute_error():
    with pytest.raises(AttributeError, match="no_such_name"):
        bgpspy.feeds.no_such_name  # noqa: B018
