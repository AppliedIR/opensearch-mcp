"""Each idx_ingest audit entry records the call's arguments, all but the
password, on every path that writes one: the directory preview, the container
preview, the shard-capacity refusal and the launch.

The MCP tool runs up to the spawn (test_ingest_log_path.launch: the cluster,
the spawn and the status are stubbed). The real srv.audit.log is wrapped, so
each call's params are what the writer was given.

An include or exclude name the ingest doesn't know, or never runs, is refused,
with an entry that says so. A known name that changes nothing in the call, as the
run plans it (ingest.planned_run), is accepted with a note in the reply and the
entry. So no entry records a scope the run would have ignored.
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
    "include": ["prefetch"],  # with full: each name changes the run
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


def _preview(srv, evidence, **given) -> dict:
    return srv.idx_ingest(path=str(evidence / "host-a"), dry_run=True, **given)


def _changes(arg: str, name: str, full: bool) -> bool:
    """Whether the name, alone in its argument, changes the planned run. An include
    is set against one that names nothing: any include already narrows the run."""
    run = ingest.planned_run
    if arg == "include":
        return run({name}, None, full) != run({""}, None, full)
    return run(None, {name}, full) != run(None, None, full)


def _refused(got: dict, seen: list, arg: str, name: str) -> str:
    """The refusal's text, after checking it names the argument and the name and
    that the call wrote one entry saying it was refused."""
    assert "error" in got, got
    assert arg in got["error"] and name in got["error"], got
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    assert str(entry.get("result_summary", "")).startswith("refused: "), entry
    return got["error"]


@pytest.mark.parametrize("arg", ["include", "exclude"])
@pytest.mark.parametrize("given", [["jumplist"], ["mft,bogus"]], ids=["typo", "joined"])
def test_red_a_name_the_run_does_not_know_is_refused(logged, arg, given):
    srv, evidence, seen = logged
    unknown = given[0].split(",")[-1]
    why = _refused(_preview(srv, evidence, **{arg: given}), seen, arg, repr(unknown))
    assert "doesn't know" in why, why


@pytest.mark.parametrize("arg", ["include", "exclude"])
def test_red_a_tool_that_never_runs_gets_its_own_text(logged, arg):
    srv, evidence, seen = logged
    why = _refused(_preview(srv, evidence, **{arg: ["evtxecmd"]}), seen, arg, "evtxecmd")
    assert "evtxecmd isn't run on this box" in why and "doesn't know" not in why, why


@pytest.mark.parametrize(
    "given, name",
    [
        ({"include": ["evtx"]}, "evtx"),
        ({"include": ["amcache"]}, "amcache"),
        ({"exclude": ["mft"]}, "mft"),
        ({"include": ["mft"], "full": True}, "mft"),
    ],
    ids=["evtx-in", "tier1-in", "tier3-out", "full-in"],
)
def test_red_a_known_name_that_changes_nothing_is_accepted_with_a_note(logged, given, name):
    srv, evidence, seen = logged
    got = _preview(srv, evidence, **given)
    assert "error" not in got, got
    note = got.get("scope_note", "")
    assert note.startswith("changes nothing in this run: ") and f"{name} (" in note, got
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    assert note in str(entry.get("result_summary", "")), entry


def test_red_a_name_that_changes_the_run_is_not_in_the_note(logged):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, include=["amcache", "mft"])
    assert "error" not in got and "amcache (" in got.get("scope_note", ""), got
    assert "mft (" not in got["scope_note"], got


def _never_run() -> set:
    """The EZ tools the run never plans (evtxecmd: no binary)."""
    return set(TOOLS) - {t.cli_name for t in ingest.planned_run(None, None, True)[0]}


@pytest.mark.parametrize("arg", ["include", "exclude"])
def test_red_the_refusal_lists_the_accepted_names(logged, arg):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, **{arg: ["jumplist"]})
    listed = got.get("error", "").partition("Accepted names: ")[2].removesuffix(".")
    assert set(listed.split(", ")) == ingest.ARTIFACT_NAMES - _never_run(), got


@pytest.mark.parametrize("full", [False, True], ids=["default", "full"])
@pytest.mark.parametrize("arg", ["include", "exclude"])
def test_guard_a_name_is_refused_or_changes_the_run_or_is_noted(logged, arg, full):
    """GUARD: every name the run could act on (what the planned run holds with
    everything on, the evtx switch, every EZ tool) and one it can't. Refused only
    when the ingest doesn't know it or never runs it; accepted otherwise, and then
    either it changes the planned run or the reply notes that it changes nothing,
    never both."""
    srv, evidence, _seen = logged
    tools, plaso, custom, _logs = ingest.planned_run(None, None, True)
    names = {t.cli_name for t in tools} | plaso | custom | {"evtx", "bogus"} | set(TOOLS)
    wrong = []
    for n in sorted(names):
        got = _preview(srv, evidence, full=full, **{arg: [n]})
        refuse = n == "bogus" or n in _never_run()
        if "error" in got:
            ok = refuse
        else:
            ok = not refuse and _changes(arg, n, full) != (f"{n} (" in got.get("scope_note", ""))
        if not ok:
            wrong.append(n)
    assert not wrong, f"{arg} (full={full}): wrong answer for {wrong}"


def test_ctl_names_that_change_the_run_are_accepted_without_a_note(logged):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, include=["mft", "prefetch"], exclude=["amcache", "evtx"])
    assert "error" not in got and "scope_note" not in got, got


@pytest.mark.parametrize(
    "include, exclude",
    [([" MFT "], [" Amcache "]), ([], [])],
    ids=["case-and-space", "empty"],
)
def test_ctl_a_name_as_the_cli_reads_it_and_an_empty_list_are_accepted(logged, include, exclude):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, include=include, exclude=exclude)
    assert "error" not in got, got
