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
from test_child_exit_status import _SCOPE_STUB, _launches, _run, _stub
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
    workers = [c for c in calls.read_text().splitlines() if "/proc/self/cgroup" in c]
    assert len(workers) == 3 and all("--unit=vhir-ingest-" in c for c in workers), workers


# -- one bound on the scope: past it the worker runs bare, and only once --------

BOUND = 2  # the scope check and launch's bound, scaled down from 30 s
HANG = 8  # a systemd-run that doesn't answer: well past BOUND
CHECK_PASSES = 'for a; do last=$a; done\n[ "$last" = true ] && exit 0\n'


def _bounded(tmp_path, bindir, runs=2) -> list[dict]:
    """Each run: how long the launch took, and how many times the worker ran,
    counted once anything started late could have run too."""
    path = f"{bindir}:/usr/bin:/bin"
    return _run(
        tmp_path,
        f"""
        import time, uuid
        server._SCOPE_LIMIT = {BOUND}
        r = []
        for i in range({runs}):
            log = {str(tmp_path)!r} + f"/launches-{{i}}"
            open(log, "w").close()
            cmd = ["/bin/sh", "-c", f"/usr/bin/tail -1 /proc/self/cgroup >> {{log}}"]
            t = time.monotonic()
            proc = server._spawn_ingest(
                cmd, {{"PATH": {path!r}}}, subprocess.DEVNULL, str(uuid.uuid4())
            )
            took = time.monotonic() - t
            proc.wait()
            time.sleep(max(0, t + {BOUND} + {HANG} + 1 - time.monotonic()))
            r.append({{"took": took, "launches": len(open(log).read().splitlines())}})
        print(json.dumps(r))
        """,
        bindir,
    )


@pytest.mark.parametrize("hangs", ["the check", "the launch"])
def test_a_systemd_run_that_hangs_leaves_the_worker_run_once_bare_within_the_bound(
    tmp_path, hangs
):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    first = CHECK_PASSES if hangs == "the launch" else ""
    _stub(bindir, "systemd-run", f"{first}exec sleep {HANG}")
    _stub(bindir, "systemctl", "exit 0")
    runs = _bounded(tmp_path, bindir)
    assert [r["launches"] for r in runs] == [1, 1], runs
    assert all(r["took"] <= BOUND + 1.5 for r in runs), runs


@pytest.mark.parametrize("near", (-0.3, -0.1, 0.0, 0.1))
def test_a_scope_that_answers_as_the_bound_is_reached_leaves_one_worker(tmp_path, near):
    """The worker's scope starts its command `near` seconds either side of the
    bound: the worker runs in it or bare, never both, never neither."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(bindir, "systemd-run", f"{CHECK_PASSES}sleep {BOUND + near}\n{_SCOPE_STUB}")
    _stub(bindir, "systemctl", "exit 0")
    runs = _bounded(tmp_path, bindir)
    assert [r["launches"] for r in runs] == [1, 1], runs
    assert all(r["took"] <= BOUND + 1.5 for r in runs), runs


@pytest.mark.parametrize(
    "gives_up, systemd_run, suffix",
    [
        ("the launch fails", f"{CHECK_PASSES}exit 1", ".scope"),
        ("the launch hangs", f"{CHECK_PASSES}exec sleep {HANG}", ".scope"),
        ("the check hangs", f"exec sleep {HANG}", "-check.scope"),
    ],
    ids=["launch-fails", "launch-hangs", "check-hangs"],
)
def test_a_scope_given_up_on_is_stopped_and_cleared_by_its_unit_name(
    tmp_path, gives_up, systemd_run, suffix
):
    """systemd-run --scope makes "<name>.scope"; systemctl given the bare name
    reads it as "<name>.service" and reaches nothing."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "systemctl-calls"
    _stub(bindir, "systemd-run", systemd_run)
    _stub(bindir, "systemctl", f'echo "$*" >> {calls}')
    path = f"{bindir}:/usr/bin:/bin"
    r = _run(
        tmp_path,
        f"""
        import threading, uuid
        server._SCOPE_LIMIT = {BOUND}
        run_id = str(uuid.uuid4())
        proc = server._spawn_ingest(["true"], {{"PATH": {path!r}}}, subprocess.DEVNULL, run_id)
        proc.wait()
        for t in threading.enumerate():
            if t is not threading.main_thread():
                t.join(10)
        print(json.dumps(f"vhir-ingest-{{run_id[:12]}}"))
        """,
        bindir,
    )
    name = r + suffix
    said = calls.read_text().splitlines() if calls.exists() else []
    assert said == [f"--user stop {name}", f"--user reset-failed {name}"], (gives_up, said)


def test_a_server_holding_over_1024_files_still_launches_its_worker_in_a_scope(tmp_path):
    """The wait for the starter's answer takes any descriptor number: a server
    with many files open gets pipes numbered past 1024, which select() refuses."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(bindir, "systemd-run", _SCOPE_STUB)
    _stub(bindir, "systemctl", "exit 0")
    path = f"{bindir}:/usr/bin:/bin"
    r = _run(
        tmp_path,
        f"""
        import logging, os, uuid
        said = []
        handler = logging.Handler()
        handler.emit = lambda record: said.append(record.getMessage())
        logging.getLogger("opensearch_mcp.server").addHandler(handler)
        held = [os.open("/dev/null", os.O_RDONLY) for _ in range(1100)]
        log = {str(tmp_path)!r} + "/launches"
        open(log, "w").close()
        cmd = ["/bin/sh", "-c", f"/usr/bin/tail -1 /proc/self/cgroup >> {{log}}"]
        run_id = str(uuid.uuid4())
        proc = server._spawn_ingest(cmd, {{"PATH": {path!r}}}, subprocess.DEVNULL, run_id)
        proc.wait()
        print(json.dumps({{"top": max(held), "launches": len(open(log).read().splitlines()),
                          "said": said}}))
        """,
        bindir,
    )
    assert r["top"] > 1024 and r["launches"] == 1, r
    assert not any("runs outside a scope" in s for s in r["said"]), r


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
