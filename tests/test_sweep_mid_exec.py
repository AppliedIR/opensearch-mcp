"""The sweep knows a run's process by its pid and that process's start time.

Was: the sweep read a run's process from /proc/<pid>/environ. Right after the
launch, the worker's /proc entry can still show the launcher's image, environ
included (measured: 131 of 200 launches under vfork), so the sweep read the
live worker as another process that had reused the pid and marked the run
process_died_unexpectedly. Reading the launcher's environ as the worker's
then let a stale record pass for any child of a same-user process that kept
that environ (one forked without an exec, or one exec'd with it unchanged).
A start time stays the same from the fork through every exec, and a process
that later takes the pid has its own.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest
from test_child_exit_status import _SCOPE_STUB, _stub

from opensearch_mcp import ingest_status
from opensearch_mcp import server as srv


def _started(pid: int) -> int:
    """Field 22 of /proc/<pid>/stat, read here independently of the code."""
    stat = Path(f"/proc/{pid}/stat").read_bytes()
    return int(stat[stat.rindex(b")") + 2 :].split()[19])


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


def _stale_record(pid: int) -> None:
    """A run's live record, left by an earlier process that had `pid`."""
    ingest_status._STATUS_DIR.mkdir(parents=True, exist_ok=True)
    record = {"run_id": "run-stale", "pid": pid, "pid_start": _started(pid) - 1,
              "status": "running", "case_id": "c1", "hosts": [], "totals": {}}  # fmt: skip
    (ingest_status._STATUS_DIR / f"c1-{pid}-run-stale.json").write_text(json.dumps(record))


def _status_of(pid: int) -> str:
    [run] = [r for r in ingest_status.read_active_ingests() if r["pid"] == pid]
    return run["status"]


@pytest.fixture
def status_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "ingest-status")


def test_the_sweep_keeps_a_run_live_while_its_worker_is_in_its_launchers_image(status_dir):
    pid, w = _launchers_child()
    try:
        ingest_status.write_status("c1", pid, "run-mid-exec", "starting", [], {"indexed": 0}, "t0")
        assert _status_of(pid) == "starting"
    finally:
        os.close(w)
        os.waitpid(pid, 0)


def test_a_stale_record_whose_pid_a_fork_without_exec_took_is_not_live(status_dir):
    pid, w = _launchers_child()
    try:
        _stale_record(pid)
        assert _status_of(pid) == "failed"
    finally:
        os.close(w)
        os.waitpid(pid, 0)


def test_a_stale_record_whose_pid_an_exec_with_this_environ_took_is_not_live(status_dir):
    """A child that exec'd another program with this process's environ as it
    started, byte for byte."""
    raw = Path("/proc/self/environ").read_bytes()
    env = dict(e.split(b"=", 1) for e in raw.split(b"\0") if b"=" in e)
    other = subprocess.Popen(["/usr/bin/sleep", "30"], env=env)
    try:
        # Until its exec is through: the new program's name shows before its
        # environ does (that reads empty until the new stack is set up).
        deadline = time.monotonic() + 10
        while not (
            Path(f"/proc/{other.pid}/exe").resolve().name == "sleep"
            and Path(f"/proc/{other.pid}/environ").read_bytes() == raw
        ):
            assert time.monotonic() < deadline, Path(f"/proc/{other.pid}/environ").read_bytes()
            time.sleep(0.01)
        _stale_record(other.pid)
        assert _status_of(other.pid) == "failed"
    finally:
        other.kill()
        other.wait()


def test_a_write_takes_its_processs_start_time_not_a_stale_records(status_dir):
    """An earlier process with this pid left a live record at the same path
    (no run id, killed before its last write, never swept): this process's
    writes carry its own start time, and the sweep keeps its run live."""
    pid = os.getpid()
    path = ingest_status._status_path_safe("c1", pid, "")

    def stale():
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {"run_id": "", "pid": pid, "pid_start": _started(pid) - 1000,
                  "status": "running", "case_id": "c1", "hosts": [], "totals": {}}  # fmt: skip
        path.write_text(json.dumps(record))

    stale()
    ingest_status.write_status("c1", pid, "", "running", [], {}, "t0")
    assert json.loads(path.read_text())["pid_start"] == _started(pid)
    assert _status_of(pid) == "running"
    stale()
    ingest_status.mark_hosts_confirmed("c1", pid, "")
    assert json.loads(path.read_text())["pid_start"] == _started(pid)
    assert _status_of(pid) == "running"


def test_a_later_write_keeps_the_recorded_start_time(status_dir):
    pid, w = _launchers_child()
    try:
        ingest_status.write_status("c1", pid, "run-later", "starting", [], {}, "t0")
        ingest_status.write_status("c1", pid, "run-later", "running", [], {"indexed": 5}, "t0")
        ingest_status.mark_hosts_confirmed("c1", pid, "run-later")
        [record] = ingest_status._STATUS_DIR.glob("*.json")
        assert json.loads(record.read_text())["pid_start"] == _started(pid)
        assert _status_of(pid) == "running"
    finally:
        os.close(w)
        os.waitpid(pid, 0)


def test_a_pid_another_user_owns_with_another_start_time_is_not_the_run(monkeypatch):
    """Signalling it is refused (as for any pid another user owns), but its
    /proc/<pid>/stat is world-readable: another start time is another process.
    Named test limit: the box shows no other user's pids, so the refusal is
    patched in rather than met."""

    def refused(pid, sig):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(ingest_status.os, "kill", refused)
    assert not ingest_status._is_process_alive(1, "run-x", _started(1) + 1)
    assert ingest_status._is_process_alive(1, "run-x", _started(1))


def test_with_its_stat_unreadable_a_record_falls_back_to_the_pid(monkeypatch):
    monkeypatch.setattr(ingest_status, "_start_time", lambda pid: None)
    pid, w = _launchers_child()
    try:
        assert ingest_status._is_process_alive(pid, "run-x", 12345)
    finally:
        os.close(w)
        os.waitpid(pid, 0)
    assert not ingest_status._is_process_alive(pid, "run-x", 12345)  # reaped


def test_with_stat_unreadable_a_write_keeps_only_its_own_pids_start_time(status_dir, monkeypatch):
    pid = os.getpid()
    own = ingest_status._status_path_safe("c1", pid, "run-own")
    ingest_status.write_status("c1", pid, "run-own", "running", [], {}, "t0")
    assert json.loads(own.read_text())["pid_start"] == _started(pid)
    monkeypatch.setattr(ingest_status, "_start_time", lambda pid: None)
    ingest_status.write_status("c1", pid, "run-own", "running", [], {"indexed": 1}, "t0")
    assert json.loads(own.read_text())["pid_start"] == _started(pid)
    # a record at the path, written under another pid, lends this write nothing
    other = ingest_status._status_path_safe("c1", pid, "run-other")
    other.write_text(json.dumps({"run_id": "run-other", "pid": pid + 1, "pid_start": 777,
                                 "status": "running", "case_id": "c1"}))  # fmt: skip
    ingest_status.write_status("c1", pid, "run-other", "running", [], {}, "t0")
    record = json.loads(other.read_text())
    assert record["pid"] == pid and "pid_start" not in record, record


# -- the boot: start times count from boot, so a record kept across a reboot
# can name a pid and start time a process of this boot has too --------------

ANOTHER_BOOT = "00000000-0000-4000-8000-000000000000"


def _this_boot() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def _rewrite(**fields) -> None:
    """The one status record, with `fields` set (None: removed)."""
    (path,) = ingest_status._STATUS_DIR.glob("*.json")
    data = json.loads(path.read_text())
    for key, value in fields.items():
        data.pop(key, None)
        if value is not None:
            data[key] = value
    path.write_text(json.dumps(data))


def test_a_run_recorded_in_this_boot_is_live(status_dir):
    pid, w = _launchers_child()
    try:
        ingest_status.write_status("c1", pid, "run-boot", "running", [], {}, "t0")
        ingest_status.mark_hosts_confirmed("c1", pid, "run-boot")
        [record] = ingest_status._STATUS_DIR.glob("*.json")
        data = json.loads(record.read_text())
        assert (data["pid_start"], data["boot_id"]) == (_started(pid), _this_boot())
        assert _status_of(pid) == "running"
    finally:
        os.close(w)
        os.waitpid(pid, 0)


@pytest.mark.parametrize("status", ["running", "starting", ingest_status.AWAITING])
def test_a_record_from_another_boot_is_not_live_though_its_pid_and_start_match(status_dir, status):
    pid, w = _launchers_child()
    try:
        ingest_status.write_status("c1", pid, "run-boot", status, [], {}, "t0")
        _rewrite(boot_id=ANOTHER_BOOT)
        assert _status_of(pid) == "failed"
    finally:
        os.close(w)
        os.waitpid(pid, 0)


@pytest.mark.parametrize("start, live", [("its own", True), ("an earlier process's", False)])
def test_with_the_boot_id_unreadable_a_record_is_judged_by_its_start_time(
    status_dir, monkeypatch, start, live
):
    pid, w = _launchers_child()
    try:
        ingest_status.write_status("c1", pid, "run-boot", "running", [], {}, "t0")
        own = _started(pid)
        _rewrite(boot_id=ANOTHER_BOOT, pid_start=own if live else own - 1)
        monkeypatch.setattr(ingest_status, "_boot_id", lambda: None)
        assert _status_of(pid) == ("running" if live else "failed")
        ingest_status.write_status("c1", pid, "run-boot2", "running", [], {}, "t0")
        [later] = ingest_status._STATUS_DIR.glob("*run-boot2.json")
        data = json.loads(later.read_text())
        assert data["pid_start"] == own and "boot_id" not in data, data
    finally:
        os.close(w)
        os.waitpid(pid, 0)


def test_a_records_start_time_and_boot_id_are_kept_or_replaced_together(status_dir, monkeypatch):
    """Read fresh, both are this process's; with /proc unreadable, both are
    kept from its own record: never a fresh boot id beside a kept start time."""
    pid = os.getpid()
    ingest_status.write_status("c1", pid, "run-pair", "running", [], {}, "t0")
    _rewrite(pid_start=_started(pid) - 1, boot_id=ANOTHER_BOOT)
    ingest_status.write_status("c1", pid, "run-pair", "running", [], {"n": 1}, "t0")
    [record] = ingest_status._STATUS_DIR.glob("*.json")
    data = json.loads(record.read_text())
    assert (data["pid_start"], data["boot_id"]) == (_started(pid), _this_boot())
    _rewrite(pid_start=_started(pid) - 1, boot_id=ANOTHER_BOOT)
    monkeypatch.setattr(ingest_status, "_start_time", lambda pid: None)
    ingest_status.write_status("c1", pid, "run-pair", "running", [], {"n": 2}, "t0")
    ingest_status.mark_hosts_confirmed("c1", pid, "run-pair")
    data = json.loads(record.read_text())
    assert (data["pid_start"], data["boot_id"]) == (_started(pid) - 1, ANOTHER_BOOT)


@pytest.mark.parametrize("start, live", [("its own", True), ("an earlier process's", False)])
def test_a_record_with_no_boot_id_is_judged_by_its_start_time(status_dir, start, live):
    """Written before boot ids were kept: as before, by its start time."""
    pid, w = _launchers_child()
    try:
        ingest_status.write_status("c1", pid, "run-boot", "running", [], {}, "t0")
        own = _started(pid)
        _rewrite(boot_id=None, pid_start=own if live else own - 1)
        assert _status_of(pid) == ("running" if live else "failed")
    finally:
        os.close(w)
        os.waitpid(pid, 0)


def test_a_process_that_only_reused_the_pid_is_not_an_earlier_versions_run():
    """A record with no start time (an earlier version's) is matched by the run
    id in the environ. Checked once the other program runs as itself (sleep),
    its own environ in place: mid-exec that environ reads empty."""
    other = subprocess.Popen(["/usr/bin/sleep", "30"], env={"PATH": "/usr/bin:/bin"})
    try:
        deadline = time.monotonic() + 10
        while not (
            Path(f"/proc/{other.pid}/exe").resolve().name == "sleep"
            and Path(f"/proc/{other.pid}/environ").read_bytes() == b"PATH=/usr/bin:/bin\0"
        ):
            assert time.monotonic() < deadline, Path(f"/proc/{other.pid}/environ").read_bytes()
            time.sleep(0.01)
        assert not ingest_status._is_process_alive(other.pid, "run-mid-exec")
    finally:
        other.kill()
        other.wait()


@pytest.mark.parametrize("launch", ["bare", "scoped"])
def test_a_launched_worker_is_live_to_the_sweep_for_its_whole_life(status_dir, tmp_path, launch):
    """From the moment the launch returns until the worker exits, every sweep
    keeps the run live; the worker's own start time is the one recorded."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    if launch == "scoped":
        _stub(bindir, "systemd-run", _SCOPE_STUB)
        _stub(bindir, "systemctl", "exit 0")
    said = tmp_path / "worker-said"
    body = f"echo $$ $(cut -d' ' -f22 /proc/$$/stat) > {said}; sleep 1.5"
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "VHIR_INGEST_RUN_ID": "run-whole-life"}
    proc = srv._spawn_ingest(["/bin/sh", "-c", body], env, subprocess.DEVNULL, "run-whole-life")
    try:
        ingest_status.write_status(
            "c1", proc.pid, "run-whole-life", "starting", [], {"indexed": 0}, "t0"
        )
        seen = []
        while True:
            status = _status_of(proc.pid)
            done = proc.poll() is not None
            seen.append((status, done))
            if done:
                break
        assert all(s == "starting" for s, done in seen if not done), seen[:5]
        assert len(seen) > 1, seen
        [record] = ingest_status._STATUS_DIR.glob("*.json")
        recorded = json.loads(record.read_text())["pid_start"]
        assert said.read_text().split() == [str(proc.pid), str(recorded)]
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
