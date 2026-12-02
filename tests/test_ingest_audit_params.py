"""Each idx_ingest audit entry records the call's arguments, all but the
password, on every path that writes one: the directory preview, the container
preview, the shard-capacity refusal and the launch.

The MCP tool runs up to the spawn (test_ingest_log_path.launch: the cluster,
the spawn and the status are stubbed). The real srv.audit.log is wrapped, so
each call's params are what the writer was given.

An include or exclude name the run doesn't know is refused before any entry, so
no entry records a scope the run would have ignored.
"""

from __future__ import annotations

import inspect
from unittest import mock

import pytest
from _helpers import make_windows_tree
from test_ingest_log_path import launch  # noqa: F401

from opensearch_mcp import ingest, shard_capacity
from opensearch_mcp.tools import TOOLS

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
        monkeypatch.setattr(
            shard_capacity, "check_shard_headroom", lambda *a, **k: (False, "full")
        )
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


# Each entry's own keys beyond the arguments.
EXTRAS = {
    "dir_preview": set(),
    "container_preview": {"container"},
    "refusal": set(),
    "launch": {"hosts", "pid", "run_id"},
}


def _arguments(srv) -> dict:
    """idx_ingest's arguments and their defaults, from its signature."""
    return {n: p.default for n, p in inspect.signature(srv.idx_ingest).parameters.items()}


def _entry(seen) -> dict:
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    return entry


@pytest.mark.parametrize("path", PATHS)
def test_the_entry_keys_are_the_signature_less_password(logged, monkeypatch, path):
    srv, evidence, seen = logged
    _call(srv, evidence, path, monkeypatch)
    lacking = set(_arguments(srv)) - {"password"} - set(_entry(seen)["params"])
    assert not lacking, f"{path}: params lack {sorted(lacking)}"


def test_defaults_are_recorded_too(logged):
    srv, evidence, seen = logged
    srv.idx_ingest(path=str(evidence / "host-a"), dry_run=False)
    params = _entry(seen)["params"]
    want = {n: d for n, d in _arguments(srv).items() if n not in ("password", "path")}
    want["dry_run"] = False
    assert {n: params.get(n, "<absent>") for n in want} == want


@pytest.mark.parametrize("path", PATHS)
def test_guard_no_later_local_is_recorded(logged, monkeypatch, path):
    srv, evidence, seen = logged
    _call(srv, evidence, path, monkeypatch)
    allowed = set(_arguments(srv)) - {"password"} | EXTRAS[path]
    extra = set(_entry(seen)["params"]) - allowed
    assert not extra, f"{path}: params hold names that are not arguments: {sorted(extra)}"


def test_guard_no_argument_shares_a_name_with_an_entry_extra(logged):
    """GUARD: passes today, and fails the day an argument takes an extra's name.
    An entry's extra (container; hosts, pid, run_id) would replace that argument's
    value in the entry without a word."""
    srv, _evidence, _seen = logged
    clash = set(_arguments(srv)) & set().union(*EXTRAS.values())
    assert not clash, f"arguments named like an entry's extra: {sorted(clash)}"


@pytest.mark.parametrize("given", ["evidence/host-r", "./evidence/host-r"])
def test_guard_a_case_relative_path_is_recorded_as_read(logged, given):
    srv, evidence, seen = logged
    case_dir = srv._active_case()[1]
    make_windows_tree(case_dir / "evidence" / "host-r")
    srv.idx_ingest(path=given, dry_run=True)
    recorded = _entry(seen)["params"]["path"]
    assert recorded == str(case_dir / given), recorded
    assert recorded != given


# Every name the run tests include and exclude against: the EZ tools, the plaso
# and custom artifact sets, and the CLI's "evtx" switch
KNOWN = set(TOOLS) | ingest._PLASO_ARTIFACTS | ingest._CUSTOM_ARTIFACTS | {"evtx"}


def test_guard_the_accepted_names_are_every_part_the_run_tests():
    """GUARD: ARTIFACT_NAMES is the union of the parts, built here from them."""
    assert ingest.ARTIFACT_NAMES == KNOWN


def _preview(srv, evidence, **given) -> dict:
    return srv.idx_ingest(path=str(evidence / "host-a"), dry_run=True, **given)


@pytest.mark.parametrize("arg", ["include", "exclude"])
@pytest.mark.parametrize("given", [["jumplist"], ["mft,bogus"]], ids=["typo", "joined"])
def test_red_a_name_the_run_does_not_know_is_refused(logged, arg, given):
    srv, evidence, seen = logged
    got = _preview(srv, evidence, **{arg: given})
    unknown = given[0].split(",")[-1]
    assert "error" in got, got
    assert arg in got["error"] and repr(unknown) in got["error"], got
    assert not [k for k in seen if k.get("tool") == "idx_ingest"], seen


def test_red_the_refusal_lists_every_accepted_name(logged):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, include=["jumplist"])
    listed = got.get("error", "").partition("Accepted names: ")[2].removesuffix(".")
    assert set(listed.split(", ")) == KNOWN, got


def test_ctl_every_known_name_is_accepted(logged):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, include=sorted(KNOWN))
    assert "error" not in got, got


@pytest.mark.parametrize("given", [[" MFT "], []], ids=["case-and-space", "empty"])
def test_ctl_a_name_as_the_cli_reads_it_and_an_empty_list_are_accepted(logged, given):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, include=given, exclude=given)
    assert "error" not in got, got
