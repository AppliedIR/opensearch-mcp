"""A worker the launcher has just started is alive to the sweep, even before it
has become its own program.

Was: right after the launch, the worker's /proc entry can still show the
launcher's image, environ included (measured: 131 of 200 launches under
vfork). Its run id isn't there yet, so the sweep read it as another process
that had reused the pid and marked the run process_died_unexpectedly while the
worker ran on. A process that only reused the pid is still not the run's.
"""

from __future__ import annotations

import json
import os
import subprocess

from opensearch_mcp import ingest_status


def _launchers_child():
    """A child of this process that hasn't exec'd: the launcher's image, and
    its environ, which holds no run id. It runs until the pipe closes."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child
        os.close(w)
        os.read(r, 1)
        os._exit(0)
    os.close(r)
    return pid, w


def test_a_worker_still_in_the_launchers_image_is_alive():
    pid, w = _launchers_child()
    try:
        assert ingest_status._is_process_alive(pid, "run-mid-exec")
    finally:
        os.close(w)
        os.waitpid(pid, 0)


def test_the_sweep_keeps_its_run_live(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "ingest-status")
    pid, w = _launchers_child()
    try:
        ingest_status.write_status("c1", pid, "run-mid-exec", "starting", [], {"indexed": 0}, "t0")
        (path,) = ingest_status._STATUS_DIR.glob("*.json")
        [run] = [r for r in ingest_status.read_active_ingests() if r["pid"] == pid]
        assert run["status"] == "starting", run
        assert json.loads(path.read_text())["status"] == "starting"
    finally:
        os.close(w)
        os.waitpid(pid, 0)


def test_a_process_that_only_reused_the_pid_is_not_the_run(tmp_path):
    """The guard: another program, with an environ of its own, isn't the run's.
    Its "ready" line comes once it runs as itself, never in this process's image."""
    other = subprocess.Popen(
        ["sh", "-c", "echo ready; exec sleep 30"],
        env={"PATH": "/usr/bin:/bin"},
        stdout=subprocess.PIPE,
    )
    assert other.stdout.readline() == b"ready\n"
    try:
        assert not ingest_status._is_process_alive(other.pid, "run-mid-exec")
    finally:
        other.kill()
        other.wait()
