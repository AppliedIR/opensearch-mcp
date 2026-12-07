"""An ingest worker runs once, in a scope when a user systemd manager starts one,
else as a bare process; the choice never rests on how long systemd-run has run.

Was: the launch waited 0.3 s for `systemd-run --user --scope` to fail. One that
failed later (no user bus, a loaded host) was kept as the worker, so the worker
never ran and the sweep marked the run process_died_unexpectedly. One that
failed sooner, after a probe scope had started, wasn't run again either.
"""

from __future__ import annotations

import json
import sys
import time

import pytest
from test_child_exit_status import _SCOPE_STUB, _launches, _stub
from test_failed_ingest_status import FAKE_WORKER, case  # noqa: F401

from opensearch_mcp import server as srv

LATE = (0.5, 1.5)  # seconds a failing systemd-run takes: past the old 0.3 s wait


@pytest.mark.parametrize("late", LATE)
def test_a_systemd_run_that_fails_late_leaves_the_worker_run_once_bare(tmp_path, late):
    """No user manager answers: systemd-run fails, after `late` seconds."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(bindir, "systemd-run", f"sleep {late}; exit 1")
    _stub(bindir, "systemctl", "exit 0")
    runs = _launches(tmp_path, {"PATH": f"{bindir}:/usr/bin:/bin"}, exit_code=0)
    assert [len(r) for r in runs] == [1, 1, 1], runs
    assert not any(r[0].startswith("vhir-ingest-") for r in runs), runs


@pytest.mark.parametrize("late", (0,) + LATE)
def test_a_scope_that_starts_but_never_runs_the_worker_leaves_it_run_once_bare(tmp_path, late):
    """A scope for `true` starts, then the worker's own scope fails, at once or
    late, before it runs anything: the worker still runs, once, outside it."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    body = f'for a; do last=$a; done\n[ "$last" = true ] && exit 0\nsleep {late}; exit 1'
    _stub(bindir, "systemd-run", body)
    _stub(bindir, "systemctl", "exit 0")
    runs = _launches(tmp_path, {"PATH": f"{bindir}:/usr/bin:/bin"}, exit_code=0)
    assert [len(r) for r in runs] == [1, 1, 1], runs


def test_a_user_manager_that_starts_scopes_still_gets_the_worker(tmp_path):
    """The control: systemd-run that starts scopes (runs its command in place)
    is used for the worker, which runs once, through it."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "calls"
    _stub(bindir, "systemd-run", f'echo "$*" >> {calls}\n{_SCOPE_STUB}')
    _stub(bindir, "systemctl", "exit 0")
    runs = _launches(tmp_path, {"PATH": f"{bindir}:/usr/bin:/bin"}, exit_code=0)
    assert [len(r) for r in runs] == [1, 1, 1], runs
    workers = [c for c in calls.read_text().splitlines() if "--unit=vhir-ingest-" in c]
    assert len(workers) == 3 and all("/proc/self/cgroup" in c for c in workers), workers


@pytest.mark.parametrize("late", LATE)
def test_an_ingest_whose_systemd_run_fails_late_completes(case, monkeypatch, tmp_path, late):  # noqa: F811
    """End to end: the run goes running, then complete, never failed."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(bindir, "systemd-run", f"sleep {late}; exit 1")
    _stub(bindir, "systemctl", "exit 0")
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    worker = tmp_path / "worker.py"
    worker.write_text(FAKE_WORKER)
    spawn = srv._spawn_ingest
    monkeypatch.setattr(
        srv, "_spawn_ingest", lambda cmd, *a: spawn([sys.executable, str(worker), "0.5"], *a)
    )
    srv.idx_ingest_memory(path=str(case / "mem.raw"), hostname="h1", dry_run=False)
    seen, deadline = [], time.monotonic() + 30
    while time.monotonic() < deadline:
        ingests = srv.idx_ingest_status(case_id="c1").get("ingests", [])
        status = ingests[0]["status"] if ingests else None
        if not seen or seen[-1] != status:
            seen.append(status)
        if status in ("complete", "failed"):
            break
        time.sleep(0.1)
    assert seen[-1] == "complete" and "failed" not in seen, json.dumps([seen, ingests])
