"""A disk image whose reading programs aren't installed: the ingest ends
failed with a reason naming each program and its package (and, for a .vhdx,
why it wasn't mounted with NBD), and the dry run lists them before
"Set dry_run=false", without refusing. Real workers in a scratch HOME, as in
test_failed_ingest_status; the cluster isn't used. The worker's PATH holds
only stand-ins: a sudo that runs its command unprivileged, and the programs
a row says are installed."""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest import mock

import pytest
from registry_rows import register

from opensearch_mcp import containers, ingest_status, shard_capacity
from opensearch_mcp import server as srv

IMAGES = ("disk.vhdx", "disk.vmdk", "disk.E01")


@pytest.fixture
def case(tmp_path, monkeypatch):
    """A scratch HOME with an active case and one image of each kind."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / ".vhir" / "ingest-status")
    case_dir = tmp_path / "cases" / "c1"
    case_dir.mkdir(parents=True)
    (case_dir / "CASE.yaml").write_text("case_id: c1\n")
    (tmp_path / ".vhir").mkdir()
    (tmp_path / ".vhir" / "active_case").write_text(str(case_dir))
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    for name in IMAGES:
        (evidence / name).write_bytes(b"\0" * 4096)
    register(case_dir, *(evidence / n for n in IMAGES))
    monkeypatch.setattr(shard_capacity, "check_shard_headroom", lambda *a, **k: (True, ""))
    monkeypatch.setattr(srv, "get_client", lambda: mock.MagicMock())
    monkeypatch.setattr(srv, "_get_os", lambda: mock.MagicMock())
    return evidence


def _path(tmp_path, monkeypatch, installed=(), sudo=True) -> None:
    """PATH: a sudo (passwordless, or asking for one) and stand-ins for the
    `installed` programs; nothing else."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    stub = '#!/bin/sh\n[ "$1" = "-n" ] && shift\nexec "$@"\n'
    if not sudo:
        stub = "#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n"
    ok = ("true", "#!/bin/sh\nexit 0\n")  # what the preview's sudo check runs
    for name, text in (("sudo", stub), ok, *((p, "#!/bin/sh\nexit 1\n") for p in installed)):
        (bindir / name).write_text(text)
        (bindir / name).chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir))


def _ended() -> dict:
    """The run's status record as the worker left it."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        ingests = srv.idx_ingest_status(case_id="c1").get("ingests", [])
        if ingests and ingests[0]["status"] in ("failed", "complete"):
            break
        time.sleep(0.25)
    [disk] = [json.loads(f.read_text()) for f in ingest_status._STATUS_DIR.glob("*.json")]
    return disk


ENDS = {
    "disk.vhdx": [
        "disk.vhdx: qemu-img not found: install qemu-utils; mmls not found: install "
        "sleuthkit; tsk_recover not found: install sleuthkit (not mounted with NBD: "
        "qemu-nbd not found: install qemu-utils)"
    ],
    "disk.vmdk": ["qemu-nbd not found: install qemu-utils"],
    "disk.E01": ["ewfmount not found: install ewf-tools"],
}


@pytest.mark.parametrize("image", IMAGES)
def test_a_missing_program_ends_the_run_with_its_package(case, monkeypatch, tmp_path, image):
    _path(tmp_path, monkeypatch)
    resp = srv.idx_ingest(path=str(case / image), hostname="h1", dry_run=False)
    assert resp["status"] in ("started", "failed"), resp
    status = _ended()
    assert status["status"] == "failed", status
    assert [status["error"]] == ENDS[image], status
    log = Path(status["log_file"]).read_text()
    assert "Traceback" not in log and f"Error: {ENDS[image][0]}" in log, log


PREVIEW = {  # (image, installed, sudo) -> what the preview lists
    ("disk.vhdx", (), True): ["qemu-nbd (qemu-utils)", "qemu-img (qemu-utils)",
                              "mmls (sleuthkit)", "tsk_recover (sleuthkit)"],
    ("disk.vhdx", ("qemu-nbd",), True): [],
    ("disk.vhdx", ("qemu-img", "mmls", "tsk_recover"), True): [],
    ("disk.vhdx", ("qemu-nbd", "qemu-img"), False): ["mmls (sleuthkit)",
                                                      "tsk_recover (sleuthkit)"],
    ("disk.vmdk", ("qemu-img", "mmls", "tsk_recover"), True): ["qemu-nbd (qemu-utils)"],
    ("disk.vmdk", ("qemu-nbd",), True): [],
    ("disk.E01", ("qemu-nbd",), True): ["ewfmount (ewf-tools)"],
    ("disk.E01", ("ewfmount",), True): [],
}  # fmt: skip


@pytest.mark.parametrize(("image", "installed", "sudo"), list(PREVIEW), ids=[
    f"{i}-{'+'.join(p) or 'none'}-{'sudo' if s else 'nosudo'}" for i, p, s in PREVIEW
])  # fmt: skip
def test_the_dry_run_lists_missing_programs(case, monkeypatch, tmp_path, image, installed, sudo):
    _path(tmp_path, monkeypatch, installed, sudo)
    want = PREVIEW[(image, installed, sudo)]
    assert containers.missing_programs(case / image, sudo) == want
    resp = srv.idx_ingest(path=str(case / image), hostname="h1", dry_run=True)
    assert resp.get("status") == "preview", resp  # a preview, never a refusal
    message = resp["message"]
    assert message.endswith("Set dry_run=false to mount and ingest."), message
    if want:
        listed = f"Programs reading this image needs are not installed: {', '.join(want)}."
        assert listed in message, message
        assert message.index(listed) < message.index("Set dry_run=false"), message
        assert resp["missing_programs"] == want
    else:
        assert "not installed" not in message and "missing_programs" not in resp


NO_PARTS = "nbd is loaded without partition support"


@pytest.fixture
def max_part_0(tmp_path, monkeypatch):
    """The nbd module loaded with max_part 0 (its sysfs file, stood in)."""
    from opensearch_mcp import containers

    f = tmp_path / "max_part"
    f.write_text("0\n")
    monkeypatch.setattr(containers, "NBD_MAX_PART", f)
    return f


def test_nbd_without_partition_support_attaches_nothing(case, monkeypatch, tmp_path, max_part_0):
    from opensearch_mcp import containers as C

    _path(tmp_path, monkeypatch, ("qemu-nbd", "modprobe"))
    ran = tmp_path / "ran"
    (tmp_path / "bin" / "qemu-nbd").write_text(f'#!/bin/sh\necho "$@" >> {ran}\n')
    with pytest.raises(C.NbdNoPartitions, match=NO_PARTS) as e:
        C.mount_image(case / "disk.vmdk", tmp_path / "dest", C.MountContext())
    assert str(max_part_0) in str(e.value) and not ran.exists()  # nothing attached


@pytest.mark.parametrize("max_part", ["8", None], ids=["max_part 8", "not loaded"])
def test_nbd_with_partition_support_says_nothing(tmp_path, monkeypatch, max_part):
    from opensearch_mcp import containers as C

    f = tmp_path / "max_part"
    if max_part:
        f.write_text(max_part + "\n")
    monkeypatch.setattr(C, "NBD_MAX_PART", f)
    assert C.nbd_without_partitions() == ""


def test_a_vmdk_run_without_nbd_partitions_ends_failed(case, monkeypatch, tmp_path, max_part_0):
    """In the worker's process (the sysfs file is stood in): the run ends
    failed with the reason, and the launcher's record is not left running."""
    import argparse
    import os

    import opensearch_mcp.containers as C
    from opensearch_mcp import ingest_cli as cli

    _path(tmp_path, monkeypatch, ("qemu-nbd", "modprobe"))
    monkeypatch.setenv("VHIR_INGEST_RUN_ID", "run-1")
    ingest_status.write_status(
        "c1", os.getpid(), "run-1", "starting", [], {}, "2026-12-10T00:00:00Z"
    )
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setattr(C, "make_ingest_tmpdir", lambda case_id: work)
    monkeypatch.setattr(C, "cleanup_orphaned_mounts", lambda: None)
    for name in ("_preflight_shard_capacity", "_ensure_case_active", "AuditWriter", "get_client"):
        monkeypatch.setattr(cli, name, mock.MagicMock())
    monkeypatch.setattr(cli, "_resolve_case_id", lambda c: "c1")
    args = argparse.Namespace(
        path=str(case / "disk.vmdk"), case="c1", yes=True, hostname="h1", vss=False,
        all_logs=False, no_hayabusa=True, skip_triage=True,
    )  # fmt: skip
    with pytest.raises(SystemExit):
        cli.cmd_scan(args)
    [disk] = [json.loads(f.read_text()) for f in ingest_status._STATUS_DIR.glob("*.json")]
    assert disk["status"] == "failed" and disk["error"].startswith(NO_PARTS), disk


@pytest.mark.parametrize("image", IMAGES)
def test_the_dry_run_says_nbd_lacks_partitions(case, monkeypatch, tmp_path, max_part_0, image):
    installed = ("qemu-nbd", "qemu-img", "mmls", "tsk_recover", "ewfmount")
    _path(tmp_path, monkeypatch, installed)
    resp = srv.idx_ingest(path=str(case / image), hostname="h1", dry_run=True)
    assert resp.get("status") == "preview", resp  # never a refusal
    message = resp["message"]
    if image == "disk.E01":  # read by ewfmount, never through NBD
        assert NO_PARTS not in message and "nbd" not in resp, resp
        return
    assert resp["nbd"].startswith(NO_PARTS) and str(max_part_0) in resp["nbd"]
    assert message.index(NO_PARTS) < message.index("Set dry_run=false"), message
