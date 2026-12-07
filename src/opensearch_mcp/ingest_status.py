"""Track ingest operation status for CLI and MCP visibility."""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from opensearch_mcp.paths import vhir_dir

AWAITING = "awaiting host confirmation"  # the run writes nothing until its hosts are confirmed
CANCELLED = "cancelled"  # by the examiner, while it waited
_LIVE = ("running", "starting", AWAITING)  # a worker owns these: the sweep checks it lives

_STATUS_DIR = vhir_dir() / "ingest-status"

MAX_RUNNING = 3  # ingests running at once; a run waiting for its hosts takes no place
SLOT_WAIT = (
    f"Its hosts are confirmed. It starts when one of the {MAX_RUNNING} running ingests ends."
)

# A run id names the run's status and log files, and is listed while the run waits for its
# hosts: 1 to 64 letters, digits, ".", "_" or "-", the first a letter or digit. A caller's id
# (the variable as the run starts) takes at most 56: an archive's images run as it, "-" and
# the image's number, of at most 7 digits
RUN_ID_VAR = "VHIR_INGEST_RUN_ID"
RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
CALLER_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,55}")
IMAGES_MAX = 9_999_999  # an archive's images, each numbered in its run id
_MADE: set[str] = set()  # the ids this process made from its caller's: its archive's images


def refuse_run_id(most: int) -> None:
    """Exit, saying what the variable takes and never echoing it."""
    print(
        f"Error: {RUN_ID_VAR} takes 1 to {most} letters, digits, '.', '_' or '-', the first a "
        "letter or digit; unset, the run takes an id of its own. Nothing was ingested.",
        file=sys.stderr,
    )
    sys.exit(2)


def env_run_id() -> str:
    """VHIR_INGEST_RUN_ID, or "" when unset: the one place the package takes it from the
    environment. A caller's id out of CALLER_RUN_ID's bounds exits here, before anything
    is recorded; an id this process made (an archive image's) is held to RUN_ID's."""
    run = os.environ.get(RUN_ID_VAR, "")
    if run in _MADE:
        if not RUN_ID.fullmatch(run):
            refuse_run_id(64)
    elif run and not CALLER_RUN_ID.fullmatch(run):
        refuse_run_id(56)
    return run


def set_image_run_id(run: str) -> None:
    """Run what follows as `run`, an archive image's id this process made."""
    _MADE.add(run)
    os.environ[RUN_ID_VAR] = run


def left_out(rows_skipped: int, files_not_read: int) -> str:
    """What a run left out, said apart: rows skipped inside files it read, and
    files it didn't read ("2 rows skipped, 1 file not read")."""
    rows = "row" if rows_skipped == 1 else "rows"
    files = "file" if files_not_read == 1 else "files"
    return f"{rows_skipped:,} {rows} skipped, {files_not_read:,} {files} not read"


def write_status(
    case_id: str,
    pid: int,
    run_id: str,
    status: str,
    hosts: list[dict],
    totals: dict,
    started: str,
    error: str = "",
    bulk_failed: int = 0,
    bulk_failed_reason: str = "",
    elapsed_seconds: float = 0.0,
    log_file: str = "",
    message: str = "",
) -> None:
    """Write ingest progress atomically. `message` is what the run asks of
    the examiner (while it waits for host confirmation).

    UAT 2026-04-23: terminal states (`complete`, `failed`) are
    monotonic and must not be downgraded by a later `running` or
    `starting` write. The specific race that surfaced this: a fast
    worker (empty-walk) writes its terminal `complete` before the
    MCP server's post-spawn `write_status(pid=proc.pid,
    status="running", ...)` lands — and that later write clobbered
    the terminal into `running`, after which the sweep saw a dead
    PID on a `running` record and stamped `failed:
    process_died_unexpectedly`. The guard below rejects any attempt
    to regress from a terminal state so Fix 3.1's worker-side
    terminal write always survives.
    """
    _STATUS_DIR.mkdir(parents=True, exist_ok=True)
    path = _status_path_safe(case_id, pid, run_id)
    # Monotonic transition guard: terminal → running/starting is not
    # a valid downgrade. Read-before-write is only best-effort (a
    # race between the read and the atomic replace still allows one
    # stale overwrite), but the window is orders of magnitude
    # narrower than the unguarded case and closes the observed bug.
    if status == "starting" and path.exists():
        return  # the launcher's record never replaces one the worker wrote
    confirmed = False
    # Read from /proc each write: a record an earlier process with this pid
    # left at this path never lends this one its start time. The record's own
    # is kept only when /proc can't be read. The boot goes with the start
    # time: start times count from boot, so they repeat across reboots.
    start = _start_time(pid)
    boot = _boot_id() if start is not None else None
    if path.exists():
        try:
            existing = json.loads(path.read_text())
            if status in _LIVE and existing.get("status") in ("complete", "failed", CANCELLED):
                return
            confirmed = existing.get("hosts_confirmed") is True
            if start is None and existing.get("pid") == pid:
                start = existing.get("pid_start")
                boot = existing.get("boot_id")
        except (json.JSONDecodeError, OSError):
            pass  # Unreadable existing file — fall through to write
    data = {
        "run_id": run_id,
        "pid": pid,
        "status": status,
        "case_id": case_id,
        "started": started,
        "updated": datetime.now(timezone.utc).isoformat(),
        "hosts": hosts,
        "totals": totals,
        "error": error,
        "bulk_failed": bulk_failed,
        "bulk_failed_reason": bulk_failed_reason,
        "elapsed_seconds": round(elapsed_seconds, 1),
    }
    if start is not None:  # the process's identity: see _is_process_alive
        data["pid_start"] = start
    if boot is not None:  # the boot that start time counts from: see _other_boot
        data["boot_id"] = boot
    if run_id and pid == os.getpid() and not _in_own_environ(run_id):
        # A run id the worker made itself (a CLI run, or one image of an
        # archive) isn't in its /proc/<pid>/environ, so the sweep can't
        # confirm it there.
        data["run_id_from_env"] = False
    if message:
        data["message"] = message
    if confirmed and status != AWAITING:  # kept: the launcher reads it once
        data["hosts_confirmed"] = True
    if not log_file and run_id:
        # The launcher writes the worker's log here; workers don't pass it.
        launched = _STATUS_DIR.parent / "ingest-logs" / f"{run_id}.log"
        if launched.is_file():
            log_file = str(launched)
    if log_file:
        data["log_file"] = log_file
    fd, tmp = tempfile.mkstemp(dir=str(_STATUS_DIR), suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def mark_hosts_confirmed(case_id: str, pid: int, run_id: str) -> None:
    """Note on the run's status that its hosts passed the gate, so the
    launcher can answer that the run started (rather than waits)."""
    path = _status_path_safe(case_id, pid, run_id)
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        data = {"run_id": run_id, "pid": pid, "status": "running", "case_id": case_id,
                "hosts": [], "totals": {}}  # fmt: skip
    if (start := _start_time(pid)) is not None:  # as write_status: from /proc
        data["pid_start"] = start
        data.pop("boot_id", None)
        if (boot := _boot_id()) is not None:
            data["boot_id"] = boot
    if data.get("status") == AWAITING:
        data["status"] = "running"
    data["hosts_confirmed"] = True
    _STATUS_DIR.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(_STATUS_DIR), suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def take_slot(case_id: str, pid: int, run_id: str, waiting) -> bool:
    """Start a run whose hosts passed the gate if fewer than MAX_RUNNING other
    runs are running, marking it confirmed; else call `waiting()`, which
    writes its waiting status. Both happen under one lock, so runs confirmed
    together never start past the cap. The lock goes with the process."""
    import fcntl

    _STATUS_DIR.mkdir(parents=True, exist_ok=True)
    with open(_STATUS_DIR / "slots.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        runs = active_runs()
        # One process holds at most one place: an image of an archive runs in
        # the archive run's process and uses its place, so it never waits
        if not _in_archive_run(pid, run_id, runs):
            holding = {r.get("pid") for r in runs
                       if r.get("status") != AWAITING and r.get("pid") != pid}  # fmt: skip
            if len(holding) >= MAX_RUNNING:
                waiting()
                return False
        mark_hosts_confirmed(case_id, pid, run_id)
        return True


def _in_archive_run(pid: int, run_id: str, runs: list[dict]) -> bool:
    """Whether `run_id` is an image of the archive run process `pid` started
    as: that run's id plus "-<n>", with a live record for that run under the
    same pid. The start comes from /proc/<pid>/environ, so a pid reused by
    another ingest doesn't qualify."""
    try:
        environ = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
    except OSError:
        return False
    prefix = b"VHIR_INGEST_RUN_ID="
    started = [v[len(prefix) :].decode(errors="replace") for v in environ if v.startswith(prefix)]
    if not started or not started[0]:
        return False
    parent = started[0]
    if not re.fullmatch(re.escape(parent) + r"-[0-9]+", run_id):
        return False
    return any(r.get("pid") == pid and r.get("run_id") == parent for r in runs)


def finish_status(
    case_id: str, pid: int, notes: list[tuple[str, str]] | None = None, run_id: str = ""
) -> None:
    """Write a run's own last status again as `complete`: the terminal write
    after a last phase that kept it `running`. Leaves any other state.
    Each `(label, note)` in `notes` (triage that didn't finish, a partition
    that didn't mount) is shown as a warning, not an artifact."""
    try:
        data = json.loads(_status_path_safe(case_id, pid, run_id).read_text())
    except (OSError, json.JSONDecodeError):
        return
    if data.get("status") != "running":
        return
    hosts = data.get("hosts", []) + _note_hosts(notes)
    write_status(
        case_id,
        pid,
        data.get("run_id", ""),
        "complete",
        hosts,
        data.get("totals", {}),
        data.get("started", ""),
        error=data.get("error", ""),
        bulk_failed=data.get("bulk_failed", 0),
        bulk_failed_reason=data.get("bulk_failed_reason", ""),
        elapsed_seconds=data.get("elapsed_seconds", 0.0),
        log_file=data.get("log_file", ""),
    )


def _note_hosts(notes: list[tuple[str, str]] | None) -> list[dict]:
    """Status entries that show each `(label, note)` as a warning."""
    return [
        {"hostname": label, "artifacts": [{"name": label, "note": note, "warnings_only": True}]}
        for label, note in notes or []
    ]


def add_notes(case_id: str, pid: int, notes: list[tuple[str, str]], run_id: str = "") -> None:
    """Add `notes` as warnings to a run's status that hasn't ended: a run that
    stops before its terminal write (an early exit or an exception) keeps
    them, and the terminal-status guard that then marks it failed leaves them.
    A run that has ended is left as it is."""
    if not notes:
        return
    path = _status_path_safe(case_id, pid, run_id)
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return
    if data.get("status") not in ("starting", "running"):
        return
    data["hosts"] = data.get("hosts", []) + _note_hosts(notes)
    data["updated"] = datetime.now(timezone.utc).isoformat()
    fd, tmp = tempfile.mkstemp(dir=str(_STATUS_DIR), suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.replace(tmp, str(path))
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass


# Error-prefix convention (replaces removed halt-state taxonomy).
# Refuse sites write status="failed" via write_status() with the
# error field prefixed by one of these tokens so the portal can
# startswith()-render the halt reason without a separate schema.
HALT_SHARD_CAPACITY = "shard_capacity_exhausted"
HALT_CIRCUIT_BREAKER = "circuit_breaker_tripped"
HALT_HAYABUSA_NO_RULES = "hayabusa_no_rules"
# Not a halt: the run finished, and OpenSearch rejected every record it sent.
ALL_RECORDS_REJECTED = "all_records_rejected"
# Not a halt either: the transport gave up, so nothing was delivered to reject.
TRANSPORT_FAILED = "transport_failed"
# Files were given and not one of them was read (each failed, or was refused).
NOTHING_READ = "no_file_read"
# A memory image where every Volatility plugin failed, so nothing was indexed.
ALL_PLUGINS_FAILED = "all_plugins_failed"


def read_active_ingests() -> list[dict]:
    """Read all ingest status files. Detects dead processes.

    UAT 2026-04-22 fixes applied:
    - Sweep inspects both "running" AND "starting" states (worker
      that crashes during the brief pre-running phase used to stay
      stuck forever and block the concurrency cap).
    - Dead-pid finding is now PERSISTED to the status file on disk,
      not just mutated in memory. External consumers (portal, CLI,
      `jq`) reading the disk state directly see the update.
    - `_is_process_alive` now detects zombie (Z-state) processes
      via `/proc/{pid}/status` — `os.kill(pid, 0)` passes for
      zombies and missed the exact UAT failure mode.
    - "killed" consolidated to "failed" with a prefixed error token
      (`process_died_unexpectedly:`) so portal/CLI don't juggle a
      third terminal state; diagnostic preserved via the prefix.
    """
    cleanup_old()
    if not _STATUS_DIR.exists():
        return []
    results = []
    for f in sorted(_STATUS_DIR.glob("*.json")):
        try:
            data = json.loads(f.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        # Skip orphaned PID-0 placeholders
        if data.get("pid") == 0:
            continue
        if data.get("status") in _LIVE:
            pid = data.get("pid", 0)
            # A self-made run id gets the PID-only check (alive, not a zombie).
            run_id = data.get("run_id", "") if data.get("run_id_from_env", True) else ""
            # The boot first: a record from before a reboot names no process
            # of this boot, whatever its pid and start time match now.
            if pid and (
                _other_boot(data.get("boot_id"))
                or not _is_process_alive(pid, run_id, data.get("pid_start"))
            ):
                data["status"] = "failed"
                prev_error = data.get("error") or ""
                data["error"] = "process_died_unexpectedly: " + (
                    prev_error or _log_cause(data.get("log_file")) or "detected by sweep"
                )
                # Persist the sweep finding so external consumers
                # reading the disk state directly see the update.
                try:
                    tmp = f.with_suffix(".json.tmp")
                    tmp.write_text(json.dumps(data))
                    os.replace(str(tmp), str(f))
                except OSError:
                    pass  # Best-effort — in-memory result is still correct
        results.append(data)
    return results


# a line that names an exception or an error: "PermissionError: …", "Error: …"
_CAUSE = re.compile(r"^(?:[A-Za-z_][\w.]*)?(?:Error|Exception): ")


def _log_cause(log_file) -> str:
    """The cause a worker that died before its status was written left in its
    own log: the last error line and up to 2 lines after it, to a blank line,
    at most 500 characters. Only a regular file in ingest-logs/ is read, and
    only its last 8 KiB."""
    logs = os.path.realpath(_STATUS_DIR.parent / "ingest-logs")
    real = os.path.realpath(str(log_file or ""))
    if not log_file or os.path.dirname(real) != logs or not os.path.isfile(real):
        return ""
    try:
        with open(real, "rb") as f:
            f.seek(max(0, os.path.getsize(real) - 8192))
            lines = f.read().decode(errors="replace").splitlines()
    except OSError:
        return ""
    at = [i for i, line in enumerate(lines) if _CAUSE.match(line)]
    cause: list[str] = []
    for line in lines[at[-1] : at[-1] + 3] if at else []:
        if not line.strip():  # a blank line ends it
            break
        cause.append(line)
    return "\n".join(cause)[:500]


def active_runs() -> list[dict]:
    """Every run a worker still owns: running, starting, or waiting for the
    examiner to confirm its hosts (it holds devices and a place in the queue)."""
    return [i for i in read_active_ingests() if i.get("status") in _LIVE]


def _in_own_environ(run_id: str) -> bool:
    """Whether this process started with `run_id`: what the sweep reads from
    /proc/<pid>/environ, which a change to os.environ doesn't reach."""
    try:
        return f"VHIR_INGEST_RUN_ID={run_id}".encode() in Path("/proc/self/environ").read_bytes()
    except OSError:
        return os.environ.get("VHIR_INGEST_RUN_ID") == run_id


def _status_path_safe(case_id: str, pid: int, run_id: str = "") -> Path:
    """Safe status path — sanitize case_id to prevent path traversal. One
    file per run: the runs one process makes (an archive's images) each
    keep their own."""
    safe_id = case_id.replace("/", "_").replace("\\", "_").replace("..", "_")
    run = re.sub(r"[^A-Za-z0-9_.-]", "_", run_id).replace("..", "_")[:80]
    return _STATUS_DIR / (f"{safe_id}-{pid}-{run}.json" if run else f"{safe_id}-{pid}.json")


def _start_time(pid: int) -> int | None:
    """When `pid` started, in clock ticks since boot (field 22 of
    /proc/<pid>/stat). It stays the same through the process's execs, and a
    later process that reuses the pid has its own. None if unreadable."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_bytes()
        return int(stat[stat.rindex(b")") + 2 :].split()[19])  # fields 3.. follow "comm) "
    except (OSError, ValueError, IndexError):
        return None


def _boot_id() -> str | None:
    """This boot's id (/proc/sys/kernel/random/boot_id): a new one each boot.
    None if unreadable."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip() or None
    except OSError:
        return None


def _other_boot(boot: str | None) -> bool:
    """Whether a record's `boot` is another boot's than this one. A record
    with none (written before boot ids were kept), or a boot id that can't be
    read now, is judged by its start time, else its run id, as before."""
    now = _boot_id() if boot is not None else None
    return now is not None and now != boot


def _is_process_alive(pid: int, run_id: str, start: int | None = None) -> bool:
    """Check if a process is alive AND is our ingest process (not PID reuse).

    The run's process is the one with the start time its record holds
    (`start`): from its fork on, whatever program it is running yet, and no
    process that later takes the pid. A record written before start times
    were kept is matched by the run id in the process's environ instead.

    UAT 2026-04-22: `os.kill(pid, 0)` succeeds for zombies (reparented
    processes awaiting reap), so the prior check returned True for
    crashed-but-not-yet-reaped workers. Now parses /proc/{pid}/status
    and returns False on `State: Z` so sweep correctly flags them.
    """
    # First, whoever owns the pid (/proc/<pid>/stat is world-readable): a
    # different start time is another process.
    now = _start_time(pid) if start is not None else None
    if now is not None and now != start:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # Process exists but belongs to another user — treat as alive
        # (conservative: don't report "killed" for a running process)
        return True
    # Zombie detection — os.kill(pid, 0) passes for Z-state processes.
    # Parse /proc/{pid}/status explicitly.
    try:
        with open(f"/proc/{pid}/status") as status_f:
            for line in status_f:
                if line.startswith("State:"):
                    # Format: "State:\tR (running)" / "State:\tZ (zombie)"
                    parts = line.split()
                    if len(parts) >= 2 and "Z" in parts[1]:
                        return False
                    break
    except OSError:
        # /proc not readable — fall through to existing run_id/PID logic.
        pass
    if start is not None:  # its start time matched, or /proc/<pid>/stat was unreadable: PID-only
        return True
    # PID exists (and isn't zombie) — verify it's our process via
    # /proc environ to guard against PID reuse.
    if run_id:
        try:
            environ = Path(f"/proc/{pid}/environ").read_bytes()
            if not environ:  # mid-execve: nothing to check yet, not a sign of death
                return True
            return f"VHIR_INGEST_RUN_ID={run_id}".encode() in environ
        except OSError:
            # /proc not readable — fall back to PID-only check
            pass
    return True


def cleanup_old(max_age_hours: int = 24) -> None:
    """Remove status files older than max_age_hours, logs older than 7 days."""
    if not _STATUS_DIR.exists():
        return
    cutoff = datetime.now(timezone.utc).timestamp() - (max_age_hours * 3600)
    for f in _STATUS_DIR.glob("*.json"):
        try:
            if f.stat().st_mtime < cutoff:
                f.unlink(missing_ok=True)
        except OSError:
            pass
    # Log file cleanup (7 days — longer retention for post-mortem)
    log_dir = _STATUS_DIR.parent / "ingest-logs"
    if log_dir.exists():
        log_cutoff = datetime.now(timezone.utc).timestamp() - (7 * 24 * 3600)
        for f in log_dir.glob("*.log"):
            try:
                if f.stat().st_mtime < log_cutoff:
                    f.unlink(missing_ok=True)
            except OSError:
                pass
