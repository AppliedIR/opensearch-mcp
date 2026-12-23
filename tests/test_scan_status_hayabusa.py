"""An evtx scan says `running` until its hayabusa phase ends.

ingest() wrote the run's terminal `complete` before cmd_scan's hayabusa
phase, whose `running` write the status's monotonic guard then refused: for
the whole phase the status read `complete` with no hayabusa row, and a poll
that waits for `complete` stopped before any detection existed. Discovery,
preflight, the client and evtx parsing are stubbed; the hayabusa batch is a
stand-in that reads the status while it "runs".
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from opensearch_mcp import ingest as ing
from opensearch_mcp import ingest_cli as cli
from opensearch_mcp import ingest_status
from opensearch_mcp import server as srv
from opensearch_mcp.discover import DiscoveredHost

_REAL_IS_ALIVE = ingest_status._is_process_alive


def _status() -> dict:
    (status,) = srv.idx_ingest_status(case_id="c1")["ingests"]
    return status


@pytest.fixture
def scan(tmp_path, monkeypatch):
    """Runs cmd_scan on one host with an in-set evtx file; `batch` is what
    the hayabusa phase calls."""
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.setenv("VHIR_INGEST_RUN_ID", "run-hb")
    # A real worker is spawned with the run id in its environ, which is how
    # the status sweep knows it's alive; this process got it too late.
    monkeypatch.setattr(ingest_status, "_is_process_alive", lambda pid, run_id, start=None: True)
    evtx = tmp_path / "ev" / "evtx"
    evtx.mkdir(parents=True)
    (evtx / "Security.evtx").write_bytes(b"\0" * 70000)
    host = DiscoveredHost(hostname="HOST1", volume_root=tmp_path / "ev")
    host.evtx_dir = evtx
    monkeypatch.setattr(cli, "discover", lambda *a, **k: [host])
    monkeypatch.setattr(cli, "discover_artifacts", lambda *a, **k: [], raising=False)
    for name in ("_preflight_shard_capacity", "_ensure_case_active", "AuditWriter", "get_client"):
        monkeypatch.setattr(cli, name, MagicMock())
    monkeypatch.setattr(cli, "_resolve_case_id", lambda c: "c1")
    monkeypatch.setattr(ing, "parse_and_index", MagicMock(return_value=(500, 0, 0)))
    monkeypatch.setattr(ing, "sha256_file", lambda p: "h")
    monkeypatch.setattr(shutil, "which", lambda n: "/x/hayabusa")

    def run(batch, no_hayabusa=False, enrich=None):
        """`enrich`, when given, is the triage enrichment phase."""
        monkeypatch.setattr(ing, "run_hayabusa_batch", batch)
        if enrich is not None:
            from opensearch_mcp import triage_remote

            monkeypatch.setattr(triage_remote, "enrich_remote", enrich)
        args = argparse.Namespace(
            path=str(tmp_path / "ev"),
            case="c1",
            yes=True,
            hostname="HOST1",
            all_logs=False,
            no_hayabusa=no_hayabusa,
            skip_triage=enrich is None,
        )
        cli.cmd_scan(args)
        return _status()

    return run


def _hayabusa_row(status):
    return [c for c in status.get("checklist", []) if c["artifact"] == "hayabusa-detection"]


def test_the_status_says_running_until_hayabusa_ends(scan):
    seen = []

    def batch(*a, **k):
        seen.append(_status()["status"])  # read while detection "runs"
        return {}

    final = scan(batch)
    assert seen == ["running"]
    assert final["status"] == "complete"
    assert [c["status"] for c in _hayabusa_row(final)] == ["done"]


def test_without_a_hayabusa_phase_ingest_ends_complete(scan):
    batch = MagicMock()
    final = scan(batch, no_hayabusa=True)
    assert not batch.called
    assert final["status"] == "complete" and not _hayabusa_row(final)


def test_a_hayabusa_phase_that_raises_ends_failed(scan, monkeypatch):
    """The worker's excepthook turns a status still `running` into `failed`;
    one that already says `complete` it leaves."""
    import atexit

    monkeypatch.setattr(atexit, "register", lambda f: f)  # not this test process's exit
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    cli._install_terminal_status_guards()

    def batch(*a, **k):
        raise RuntimeError("hayabusa crashed")

    with pytest.raises(RuntimeError) as err:
        scan(batch)
    sys.excepthook(err.type, err.value, err.tb)
    final = _status()
    assert final["status"] == "failed", final
    assert "hayabusa crashed" in final["message"], final


# --- Triage enrichment runs after hayabusa, and last --------------------


@pytest.mark.parametrize("no_hayabusa", [False, True], ids=["hayabusa", "no hayabusa"])
def test_the_status_says_running_until_triage_ends(scan, no_hayabusa):
    seen = []

    def batch(*a, **k):
        seen.append(("hayabusa", _status()["status"]))
        return {}

    def enrich(**kw):
        seen.append(("triage", _status()["status"]))
        return {}

    final = scan(batch, no_hayabusa=no_hayabusa, enrich=enrich)
    phases = (
        [("triage", "running")]
        if no_hayabusa
        else [
            ("hayabusa", "running"),
            ("triage", "running"),
        ]
    )
    assert seen == phases
    assert final["status"] == "complete"
    assert bool(_hayabusa_row(final)) is not no_hayabusa


def test_a_triage_phase_that_fails_still_ends_complete(scan):
    """Enrichment failures are reported and the scan goes on, as before."""

    def enrich(**kw):
        raise RuntimeError("gateway down")

    assert scan(lambda *a, **k: {}, enrich=enrich)["status"] == "complete"


_UNCHECKED = "consecutive gateway call failures; windows-triage backend or gateway unavailable"


@pytest.mark.parametrize("no_hayabusa", [False, True], ids=["hayabusa", "no hayabusa"])
def test_triage_that_did_not_finish_is_a_warning_in_the_status(scan, no_hayabusa):
    """The worker prints its triage summary to its log, which an examiner
    polling the status never sees. The status names what didn't finish; the
    run stays complete and its checklist is unchanged."""

    def enrich(**kw):
        return {
            "tasks": {"status": "failed", "reason": _UNCHECKED, "enriched": 5000},
            "amcache": {"status": "complete", "enriched": 2},
        }

    final = scan(lambda *a, **k: {}, no_hayabusa=no_hayabusa, enrich=enrich)
    assert final["status"] == "complete", final
    want = f"triage: enrichment incomplete: tasks ({_UNCHECKED})"
    assert want in final.get("warnings", []), final
    assert [c for c in final["checklist"] if c["artifact"] == "triage"] == [], final
    assert "errors" not in final, final


def test_triage_that_finished_adds_no_warning(scan):
    final = scan(lambda *a, **k: {}, enrich=lambda **kw: {"tasks": {"status": "complete"}})
    assert final["status"] == "complete", final
    assert [w for w in final.get("warnings", []) if "triage" in w] == [], final


def test_finishing_leaves_a_failed_run_failed(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    ingest_status.write_status("c1", 7, "r", "failed", [], {}, "2026-10-02T00:00:00Z", error="x")
    ingest_status.finish_status("c1", 7, run_id="r")
    (path,) = (tmp_path / "status").glob("*.json")
    assert '"status": "failed"' in path.read_text()


# --- A CLI scan: its run id isn't in its environ, so the sweep misreads it -----


def test_a_cli_scan_polled_mid_run_reads_running_and_ends_complete(scan, monkeypatch):
    """No inherited VHIR_INGEST_RUN_ID: cmd_scan makes one, which isn't in its
    /proc/<pid>/environ. The sweep (real here) checked it there and marked
    the live scan failed on any poll; then the guard refused every later
    `running` write, so hayabusa's row never landed."""
    monkeypatch.delenv("VHIR_INGEST_RUN_ID")
    monkeypatch.setattr(ingest_status, "_is_process_alive", _REAL_IS_ALIVE)
    real_parse = ing.parse_and_index
    polled = []

    def parse(*a, **k):
        polled.append(_status()["status"])  # an examiner's poll mid-ingest
        return real_parse(*a, **k)

    monkeypatch.setattr(ing, "parse_and_index", parse)
    final = scan(lambda *a, **k: {}, enrich=lambda **kw: {})
    assert polled == ["running"]
    assert final["status"] == "complete", final
    assert [c["status"] for c in _hayabusa_row(final)] == ["done"]


def test_a_worker_with_an_inherited_run_id_that_died_is_failed(tmp_path, monkeypatch):
    """The sweep's own job is unchanged for launched workers."""
    import subprocess

    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    dead = subprocess.Popen(["true"])
    dead.wait()
    ingest_status.write_status("c1", dead.pid, "run-x", "running", [], {}, "2026-10-02T00:00:00Z")
    (status,) = srv.idx_ingest_status(case_id="c1")["ingests"]
    assert status["status"] == "failed", status


def _recorded_as(start):
    """The one status record, rewritten as recorded with `start` as its
    process's start time (None: an earlier version's, with none)."""
    (path,) = ingest_status._STATUS_DIR.glob("*.json")
    data = json.loads(path.read_text())
    data.pop("pid_start", None)
    if start is not None:
        data["pid_start"] = start
    path.write_text(json.dumps(data))


@pytest.mark.parametrize("recorded", ["an earlier process's start", "no start (earlier version)"])
def test_a_live_pid_without_its_inherited_run_id_is_still_failed(tmp_path, monkeypatch, recorded):
    """PID reuse: the pid is alive (this process), but it isn't the worker the
    status names: its recorded start time is an earlier process's, or, in an
    earlier version's record with none, its inherited run id isn't there."""
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.setenv("VHIR_INGEST_RUN_ID", "run-y")
    # recorded as inherited: the run id this process started with
    monkeypatch.setattr(ingest_status, "_in_own_environ", lambda run_id: True)
    ingest_status.write_status(
        "c1", os.getpid(), "run-y", "running", [], {}, "2026-10-02T00:00:00Z"
    )
    own = ingest_status._start_time(os.getpid())
    _recorded_as(own - 1 if recorded.startswith("an earlier") else None)
    (status,) = srv.idx_ingest_status(case_id="c1")["ingests"]
    assert status["status"] == "failed", status


@pytest.mark.parametrize("recorded", ["an earlier process's start", "no start (earlier version)"])
def test_a_launcher_record_for_a_pid_that_isnt_the_worker_is_failed(
    tmp_path, monkeypatch, recorded
):
    """Written by another process (the launcher) for a live pid that isn't
    the worker: its recorded start time is an earlier process's, or, in an
    earlier version's record with none, the run id check still applies."""
    import subprocess

    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.delenv("VHIR_INGEST_RUN_ID", raising=False)
    other = subprocess.Popen(["sleep", "30"], env={"PATH": "/usr/bin:/bin"})
    try:
        # until its exec ends its environ is empty, which reads as alive
        environ, deadline = Path(f"/proc/{other.pid}/environ"), time.monotonic() + 10
        while not environ.read_bytes() and time.monotonic() < deadline:
            time.sleep(0.01)
        ingest_status.write_status(
            "c1", other.pid, "run-z", "running", [], {}, "2026-10-02T00:00:00Z"
        )
        started = ingest_status._start_time(other.pid)
        _recorded_as(started - 1 if recorded.startswith("an earlier") else None)
        (status,) = srv.idx_ingest_status(case_id="c1")["ingests"]
        assert status["status"] == "failed", status
    finally:
        other.kill()
        other.wait()


# --- A worker caught mid-execve has an empty /proc/<pid>/environ -----------


def _environ(monkeypatch, content: bytes):
    """/proc/<pid>/environ reads as `content`; other reads are untouched."""
    from pathlib import Path

    real = Path.read_bytes

    def read_bytes(self):
        return content if self.name == "environ" else real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)


def test_an_empty_environ_is_alive(monkeypatch):
    _environ(monkeypatch, b"")
    assert _REAL_IS_ALIVE(os.getpid(), "run-e") is True


def test_an_environ_without_the_run_id_is_not_alive(monkeypatch):
    _environ(monkeypatch, b"PATH=/usr/bin\0HOME=/x\0")
    assert _REAL_IS_ALIVE(os.getpid(), "run-e") is False


def test_a_sweep_during_the_workers_exec_leaves_it_running(tmp_path, monkeypatch):
    """The launcher's `starting` record exists before the worker's exec ends;
    a poll in that window must not end the run as failed."""
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.setenv("VHIR_INGEST_RUN_ID", "run-e")  # an MCP-launched worker
    t0 = "2026-10-02T00:00:00Z"
    ingest_status.write_status("c1", os.getpid(), "run-e", "starting", [], {}, t0)
    _environ(monkeypatch, b"")  # mid-execve
    ingest_status.read_active_ingests()  # the sweep, from any status poll
    monkeypatch.undo()
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.setenv("VHIR_INGEST_RUN_ID", "run-e")
    hosts = [{"hostname": "h", "artifacts": [{"name": "evtx", "status": "complete"}]}]
    ingest_status.write_status("c1", os.getpid(), "run-e", "running", hosts, {}, t0)
    ingest_status.finish_status("c1", os.getpid(), run_id="run-e")
    (path,) = (tmp_path / "status").glob("*.json")
    data = json.loads(path.read_text())
    assert (data["status"], data["hosts"]) == ("complete", hosts), data
