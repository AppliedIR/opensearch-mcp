"""A copy staged on the share for a Windows tool is readable by the group
Windows reaches it as, whatever the source's modes or the umask: a file needs
group read (group write when the tool writes to it), a folder group r-x (rwx
to create in). Only the copy changes: never the source, a link's target,
extractions/ or the case root. The fake tool records the modes at the moment it
runs."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from sift_common.audit import AuditWriter
from test_ingest_steps import _fake_wintools, case  # noqa: F401

from opensearch_mcp import ops, parse_csv, wintools
from opensearch_mcp.paths import share_staged


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


@pytest.fixture(params=[0o022, 0o077], ids=["umask022", "umask077"])
def umask(request):
    old = os.umask(request.param)
    yield request.param
    os.umask(old)


def _snapshot(*paths: Path) -> dict:
    out = {}
    for top in paths:
        out[top] = _mode(top)
        if top.is_dir():
            for p in top.rglob("*"):
                out[p] = _mode(p)
    return out


def _top(case: Path) -> dict:  # noqa: F811
    """The case root and extractions/ as they are, private, before staging."""
    (case / "extractions").mkdir(exist_ok=True)
    case.chmod(0o700)
    (case / "extractions").chmod(0o700)
    return {case: 0o700, case / "extractions": 0o700}


def _spy(case, monkeypatch):  # noqa: F811
    """Record, when the tool runs, the modes of everything under extractions/."""
    seen: dict = {}
    real = wintools.run_windows_tool

    def run(command, *a, **k):
        seen.update(_snapshot(case / "extractions"))
        return real(command, *a, **k)

    monkeypatch.setattr(wintools, "run_windows_tool", run)
    return seen


def _private_source(root: Path) -> Path:
    src = root / "mnt" / "Prefetch"
    (src / "sub").mkdir(parents=True)
    (src / "A.pf").write_bytes(b"a")
    (src / "sub" / "B.pf").write_bytes(b"b")
    for f in (src / "A.pf", src / "sub" / "B.pf"):
        f.chmod(0o600)
    (src / "sub").chmod(0o700)
    src.chmod(0o700)
    return src


def test_a_staged_folder_is_listable_and_its_files_readable(case, tmp_path, umask, monkeypatch):  # noqa: F811
    src = _private_source(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"x")
    outside.chmod(0o600)
    (src / "link").symlink_to(outside)
    before = _snapshot(src, outside)
    top = _top(case)
    _fake_wintools(case, monkeypatch, "PECmd_Output.csv")
    seen = _spy(case, monkeypatch)
    with ops.recording(AuditWriter(mcp_name="opensearch-ingest-1"), case, "ingest_prefetch", {}):
        wintools.run_tool_and_get_csv("PECmd.exe", "-d", str(src), hostname="H", produced_by=[])
    staged = case / "extractions" / "Prefetch-H"
    for folder in (staged, staged / "sub"):
        assert seen[folder] & 0o050 == 0o050, oct(seen[folder])
    for f in (staged / "A.pf", staged / "sub" / "B.pf", staged / "link"):
        assert seen[f] & 0o040, (f, oct(seen[f]))
    assert _snapshot(src, outside) == before  # the source and a link's target
    assert _mode(case) == top[case]
    assert _mode(case / "extractions") == top[case / "extractions"]


def test_a_single_staged_file_is_group_readable(case, tmp_path, umask, monkeypatch):  # noqa: F811
    f = tmp_path / "mnt" / "x.hve"
    f.parent.mkdir()
    f.write_bytes(b"h")
    f.chmod(0o600)
    _fake_wintools(case, monkeypatch, "RECmd_Output.csv")
    seen = _spy(case, monkeypatch)
    with ops.recording(AuditWriter(mcp_name="opensearch-ingest-1"), case, "ingest_x", {}):
        wintools.run_tool_and_get_csv("RECmd.exe", "-f", str(f), hostname="H", produced_by=[])
    copy = case / "extractions" / "x.hve-H" / "x.hve"
    assert seen[copy] & 0o040 and seen[copy.parent] & 0o050 == 0o050
    assert _mode(f) == 0o600


def test_srum_copies_are_group_writable(case, umask, monkeypatch):  # noqa: F811
    from opensearch_mcp.parse_srum import _parse_srum_wintools

    srum = case / "evidence" / "HOST1" / "SRUDB.dat"
    srum.parent.mkdir(parents=True)
    srum.write_bytes(b"esedb")
    (srum.parent / "SRU00001.log").write_bytes(b"log")
    for f in srum.parent.iterdir():
        f.chmod(0o400)
    srum.parent.chmod(0o700)
    before = _snapshot(srum.parent)
    top = _top(case)
    _fake_wintools(case, monkeypatch)
    monkeypatch.setattr(parse_csv, "ingest_csv", lambda **kw: (2, 0, 0))
    seen = _spy(case, monkeypatch)
    for _ in range(2):  # the second run replaces the first run's copies
        with ops.recording(AuditWriter(mcp_name="opensearch-ingest-1"), case, "ingest_srum", {}):
            _parse_srum_wintools(srum, MagicMock(), "case-x-srum-0", "HOST1")
    parent = case / "extractions" / "srum"
    workdir = parent / "HOST1"
    for folder in (parent, workdir):
        assert seen[folder] & 0o070 == 0o070, (folder, oct(seen[folder]))
    for name in ("SRUDB.dat", "SRU00001.log"):
        assert seen[workdir / name] & 0o060 == 0o060, name
    assert _snapshot(srum.parent) == before
    assert _mode(case) == top[case]
    assert _mode(case / "extractions") == top[case / "extractions"]


def test_timeline_copies_are_group_writable(case, umask, monkeypatch):  # noqa: F811
    from opensearch_mcp.parse_timeline import _staging, parse_timeline

    db = case / "evidence" / "ActivitiesCache.db"
    db.parent.mkdir(parents=True)
    names = ["ActivitiesCache.db", "ActivitiesCache.db-wal", "ActivitiesCache.db-shm"]
    for n in names:
        (db.parent / n).write_bytes(b"d")
        (db.parent / n).chmod(0o600)
    db.parent.chmod(0o700)
    before = _snapshot(db.parent)
    top = _top(case)
    _fake_wintools(case, monkeypatch, "20261013_ActivitiesCache_Activity.csv")
    monkeypatch.setattr(wintools, "wintools_available", lambda: True)
    monkeypatch.setattr(parse_csv, "ingest_csv", lambda **kw: (1, 0, 0))
    seen = _spy(case, monkeypatch)
    with ops.recording(AuditWriter(mcp_name="opensearch-ingest-1"), case, "ingest_timeline", {}):
        parse_timeline(db, MagicMock(), "case-x-timeline-0", "HOST1")
    workdir = _staging(case, "HOST1", db)
    folders = [workdir, *workdir.parents][: len(workdir.relative_to(case / "extractions").parts)]
    for folder in folders:
        assert seen[folder] & 0o070 == 0o070, (folder, oct(seen[folder]))
    for n in names:
        assert seen[workdir / n] & 0o060 == 0o060, n
    assert _snapshot(db.parent) == before
    assert _mode(case) == top[case]
    assert _mode(case / "extractions") == top[case / "extractions"]


def test_a_file_with_another_hard_link_is_left_alone(case):  # noqa: F811
    staged = case / "extractions" / "x"
    staged.mkdir(parents=True)
    f = staged / "f"
    f.write_bytes(b"1")
    f.chmod(0o600)
    os.link(f, case / "elsewhere")
    share_staged(case, staged)
    assert _mode(f) == 0o600
