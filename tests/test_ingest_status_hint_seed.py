"""A finished ingest's suggest_tools hint names the same example on every run.

The example artifact type was the first match found while walking a set of
the artifacts done, so it followed the interpreter's hash seed: the same
ingest could suggest prefetch on one run and amcache or event logs on the
next. Each seed runs in its own interpreter, since the seed is fixed at start.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

DONE = ["evtx", "prefetch", "amcache", "mft", "shimcache", "registry"]
SEEDS = range(8)

_CHILD = """
import json, sys
from unittest.mock import patch
from opensearch_mcp import server as srv

done = json.loads(sys.argv[1])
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
hint = [s for s in status["next_steps"] if s.startswith("Call suggest_tools(")]
print(json.dumps({"order": list(set(done)), "hint": hint}))
"""


def _run(seed: int) -> dict:
    env = dict(os.environ, PYTHONHASHSEED=str(seed))
    out = subprocess.run(
        [sys.executable, "-c", _CHILD, json.dumps(DONE)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_the_seed_reaches_each_run_and_changes_set_order():
    # the control: without this, one example on every seed would prove nothing
    runs = [_run(seed) for seed in SEEDS]
    assert len({tuple(r["order"]) for r in runs}) > 1
    for r in runs:
        (line,) = r["hint"]
        assert line.endswith("on sift-mcp for deep analysis tools beyond OpenSearch queries")


def test_the_same_ingest_names_the_same_example_under_every_seed():
    hints = {seed: _run(seed)["hint"][0] for seed in SEEDS}
    assert len(set(hints.values())) == 1, hints
