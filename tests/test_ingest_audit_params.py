"""Each idx_ingest audit entry records the call's arguments, all but the
password, on every path that writes one: the directory preview, the container
preview, the shard-capacity refusal and the launch.

The MCP tool runs up to the spawn (test_ingest_log_path.launch: the cluster,
the spawn and the status are stubbed). The real srv.audit.log is wrapped, so
each call's params are what the writer was given.
"""

from __future__ import annotations

from unittest import mock

import pytest
from test_ingest_log_path import launch  # noqa: F401

from opensearch_mcp import shard_capacity

GIVEN = {
    "hostname": "h",
    "include": ["evtx"],
    "exclude": ["mft"],
    "source_timezone": "UTC",
    "all_logs": True,
    "reduced_ids": True,
    "full": True,
    "vss": True,
    "no_hayabusa": True,
}
SECRET = {"password": "s3cret-archive-pw"}


@pytest.fixture
def logged(launch, monkeypatch):  # noqa: F811
    srv, evidence, vhir = launch
    seen = []
    real = srv.audit.log

    def spy(*a, **k):
        seen.append(k)
        return real(*a, **k)

    monkeypatch.setattr(srv.audit, "log", spy)
    monkeypatch.setattr(srv, "_get_os", lambda: mock.MagicMock())
    (evidence / "mac.dmg").write_bytes(b"\0" * 16)
    return srv, evidence, seen


def _call(srv, evidence, path, monkeypatch):
    if path == "dir_preview":
        srv.idx_ingest(path=str(evidence / "host-a"), dry_run=True, **GIVEN, **SECRET)
    elif path == "container_preview":
        monkeypatch.setattr(srv, "_container_scan", lambda *a, **k: {})
        srv.idx_ingest(path=str(evidence / "mac.dmg"), dry_run=True, **GIVEN, **SECRET)
    elif path == "refusal":
        monkeypatch.setattr(shard_capacity, "check_shard_headroom", lambda *a, **k: (False, "full"))
        srv.idx_ingest(path=str(evidence / "host-a"), dry_run=False, **GIVEN, **SECRET)
    else:
        srv.idx_ingest(path=str(evidence / "host-a"), dry_run=False, **GIVEN, **SECRET)


PATHS = ["dir_preview", "container_preview", "refusal", "launch"]


@pytest.mark.parametrize("path", PATHS)
def test_the_entry_records_every_non_secret_argument(logged, monkeypatch, path):
    srv, evidence, seen = logged
    _call(srv, evidence, path, monkeypatch)
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    params = entry["params"]
    missing = {k: v for k, v in GIVEN.items() if params.get(k, "<absent>") != v}
    assert not missing, f"{path}: params {sorted(params)} lack {sorted(missing)}"


@pytest.mark.parametrize("path", PATHS)
def test_guard_the_password_is_never_recorded(logged, monkeypatch, path):
    srv, evidence, seen = logged
    _call(srv, evidence, path, monkeypatch)
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    assert SECRET["password"] not in repr(entry), entry


@pytest.mark.parametrize("path", PATHS)
def test_control_the_entry_records_path_and_dry_run(logged, monkeypatch, path):
    srv, evidence, seen = logged
    _call(srv, evidence, path, monkeypatch)
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    assert entry["params"]["path"].endswith(("host-a", "mac.dmg"))
    assert entry["params"]["dry_run"] is (path in ("dir_preview", "container_preview"))
