"""A finished ingest's suggest_tools hint names the same example on every run.

The example artifact type was the first match found while walking a set of
the artifacts done, so it followed the interpreter's hash seed: the same
ingest could suggest prefetch on one run and amcache or event logs on the
next. Each seed runs in its own interpreter, since the seed is fixed at start;
one interpreter per seed serves every row.
"""

from __future__ import annotations

import functools
import json
import os
import re
import subprocess
import sys

DONE = ["evtx", "prefetch", "amcache", "mft", "shimcache", "registry"]
SEEDS = range(8)
# each ingest's artifacts and the example its hint names: evtx, then
# prefetch, then amcache, then the default
ORDER = [
    (DONE, "event_logs_security"),
    (["amcache", "prefetch", "mft"], "prefetch"),
    (["amcache", "mft", "shimcache"], "amcache"),
    (["mft", "shimcache"], "event_logs_security"),
    # pecmd counts as prefetch, and evtx still comes first
    (["pecmd", "amcache"], "prefetch"),
    (["evtx", "pecmd"], "event_logs_security"),
]
HINT_START = "sift-mcp's suggest_tools lists the tools for "
HINT_TAIL = "for deep analysis beyond OpenSearch queries."

_CHILD = """
import json, sys
from unittest.mock import patch
from opensearch_mcp import server as srv

ingests = json.loads(sys.argv[1])
steps = []
for done in ingests:
    run = {
        "case_id": "c1",
        "status": "complete",
        "pid": 1,
        "run_id": "r1",
        "totals": {"indexed": 6, "hosts_total": 1},
        "hosts": [
            {
                "hostname": "HOST1",
                "artifacts": [{"name": n, "status": "complete", "indexed": 1} for n in done],
            }
        ],
    }
    with (
        patch("opensearch_mcp.ingest_status.read_active_ingests", return_value=[run]),
        patch.object(srv, "invalidate_index_cache"),
    ):
        (status,) = srv.idx_ingest_status(case_id="c1")["ingests"]
    steps.append(status["next_steps"])
print(json.dumps({"order": list(set(ingests[0])), "steps": steps}))
"""


@functools.cache
def _run(seed: int) -> dict:
    env = dict(os.environ, PYTHONHASHSEED=str(seed))
    out = subprocess.run(
        [sys.executable, "-c", _CHILD, json.dumps([done for done, _ in ORDER])],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


def _hint(steps: list[str]) -> list[str]:
    return [s for s in steps if s.startswith(HINT_START)]


def test_the_seed_reaches_each_run_and_changes_set_order():
    # the control: without this, one example on every seed would prove nothing
    runs = [_run(seed) for seed in SEEDS]
    assert len({tuple(r["order"]) for r in runs}) > 1
    for r in runs:
        (line,) = _hint(r["steps"][0])
        assert line.endswith(HINT_TAIL)


def test_the_same_ingest_names_the_same_example_under_every_seed():
    hints = {seed: _hint(_run(seed)["steps"][0])[0] for seed in SEEDS}
    assert len(set(hints.values())) == 1, hints


def test_the_example_follows_evtx_then_prefetch_then_amcache_then_the_default():
    picks: dict[tuple, set] = {}
    for seed in SEEDS:
        for (done, _), steps in zip(ORDER, _run(seed)["steps"]):
            (line,) = [s for s in steps if "suggest_tools" in s]
            kind = re.search(r"event_logs_security|prefetch|amcache", line)[0]
            picks.setdefault(tuple(done), set()).add(kind)
    assert picks == {tuple(done): {want} for done, want in ORDER}


def test_the_hint_names_the_tool_and_where_it_lives_with_no_call_form():
    steps = _run(0)["steps"][0]
    assert not [s for s in steps if "suggest_tools(" in s], steps
    (line,) = [s for s in steps if "suggest_tools" in s]
    assert "sift-mcp" in line
