"""The same input gives the same report, whatever order Python's hash seed puts sets in."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"


def _report(seed: str) -> list:
    env = {**os.environ, "PYTHONHASHSEED": seed, "ACTAUDIT_SERIAL": "1"}
    out = subprocess.run([sys.executable, "-m", "actaudit", str(FIXTURES), "--no-config", "--fail-on", "none",
                          "-f", "json"], capture_output=True, text=True, env=env, check=True).stdout
    return [(f["path"], f["line"], f["column"], f["rule_id"], f["severity"], f["message"], f.get("flow"))
            for f in json.loads(out)["findings"]]


def test_reports_do_not_depend_on_the_hash_seed():
    assert _report("1") == _report("2")


def test_ties_between_exposures_are_broken_the_same_way_every_time():
    from actaudit.taint import Taint, Trust, rank

    # a composite action's input: one caller passes its own workflow_call input, another a workflow_dispatch input
    caller = Taint("inputs.version", "version input", Trust.CALLER)
    dispatch = Taint("inputs.version", "version input", Trust.COLLABORATOR, frozenset({"workflow_dispatch"}))
    assert rank([caller, dispatch], None) == rank([dispatch, caller], None)
