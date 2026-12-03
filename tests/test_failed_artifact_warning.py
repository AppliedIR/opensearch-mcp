"""A failed artifact's partly written index is flagged in idx_case_summary.

An artifact that fails after its first bulk flush leaves those documents in
its index, and the summary listed the index like any other. Now the summary
warns for each (host, artifact) whose most recent ingest failed, from the
case audit log (the ingest status files are swept after 24 hours). These rows
use the audit and status files of a run whose registry artifact failed with
1,000 documents written; the cluster rows that force a failure through a real
scan are in test_ingest_integration.py.
"""

import asyncio
import json
import os
import shutil
import time
from pathlib import Path

import pytest

from opensearch_mcp import case_scope, ingest_status, server

FIXTURES = Path(__file__).parent / "fixtures" / "failed_artifact"
CID = "case-a"
INDICES = {  # what the case held
    f"case-{CID}-shimcache-dev01": 1694,
    f"case-{CID}-registry-dev01": 1000,
    f"case-{CID}-mft-dev01": 252626,
}
REGISTRY_WARNING = (
    f"case-{CID}-registry-dev01 (1,000 docs) may be incomplete: the most recent"
    " ingest of registry on dev01 failed (FAILED: line contains NUL)"
)


class _Cat:
    def indices(self, index, format="json", **kw):
        return [{"index": n, "docs.count": str(d)} for n, d in INDICES.items()]


class _Indices:
    def get(self, index, expand_wildcards="open", **kw):
        return dict.fromkeys(INDICES, {})


class _Client:
    cat = _Cat()
    indices = _Indices()

    def search(self, index, body):
        if "hosts" in body.get("aggs", {}):
            return {"aggregations": {"hosts": {"buckets": [{"key": "dev01"}]}}}
        return {"aggregations": {"timed": {"min_ts": {}, "max_ts": {}}}}

    def count(self, index, body):
        return {"count": 0}


@pytest.fixture
def case(tmp_path, monkeypatch):
    """The case with the run's audit log; its status file in the status dir."""
    case_dir = tmp_path / "cases" / CID
    (case_dir / "audit").mkdir(parents=True)
    (case_dir / "CASE.yaml").write_text(f"case_id: {CID}\n")
    shutil.copy(FIXTURES / "opensearch-ingest-4294.jsonl", case_dir / "audit")
    status_dir = tmp_path / "ingest-status"
    status_dir.mkdir()
    shutil.copy(FIXTURES / f"{CID}-4294.json", status_dir)
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", status_dir)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))
    monkeypatch.setattr(server, "_get_os", lambda: _Client())
    return case_dir


def incomplete(cid=CID):
    resp = server.idx_case_summary(case_id=cid)
    return [w for w in resp.get("warnings", []) if "may be incomplete" in w]


def test_the_runs_failed_registry_is_flagged(case):
    # the status file records no count for the failed artifact; the index's own is used
    status = json.loads((FIXTURES / f"{CID}-4294.json").read_text())
    (registry,) = [a for a in status["hosts"][0]["artifacts"] if a["name"] == "registry"]
    assert registry == {"name": "registry", "status": "failed", "error": "line contains NUL"}
    assert incomplete() == [REGISTRY_WARNING]  # shimcache and mft succeeded: no warning


def test_the_warning_outlives_the_status_file(case):
    status_file = ingest_status._STATUS_DIR / f"{CID}-4294.json"
    old = time.time() - 25 * 3600
    os.utime(status_file, (old, old))
    ingest_status.cleanup_old()
    assert not status_file.exists()
    assert incomplete() == [REGISTRY_WARNING]


def test_a_failed_plaso_artifact_is_flagged_under_its_own_name(case, monkeypatch):
    entry = {
        "ts": "2026-10-03T20:25:00+00:00",
        "tool": "ingest_prefetch",
        "case_id": CID,
        "params": {"hostname": "dev01", "tool": "prefetch", "run_id": "r2"},
        "result_summary": {"value": "FAILED: psort exited 1"},
    }
    with open(case / "audit" / "opensearch-ingest-4295.jsonl", "w") as f:
        f.write(json.dumps(entry) + "\n")
    monkeypatch.setitem(INDICES, f"case-{CID}-prefetch-dev01", 40)
    assert incomplete() == [
        f"case-{CID}-prefetch-dev01 (40 docs) may be incomplete: the most recent"
        " ingest of prefetch on dev01 failed (FAILED: psort exited 1)",
        REGISTRY_WARNING,
    ]


def _append(case, *entries):
    with open(case / "audit" / "opensearch-ingest-4296.jsonl", "a") as f:
        for ts, tool, params, result in entries:
            entry = {"ts": ts, "tool": tool, "case_id": CID, "params": params}
            f.write(json.dumps({**entry, "result_summary": {"value": result}}) + "\n")


def test_a_custom_parser_success_clears_its_failure(case, monkeypatch):
    # a custom parser's success entry records no params.tool, only its own name
    monkeypatch.setitem(INDICES, f"case-{CID}-tasks-dev01", 12)
    _append(
        case,
        (
            "2026-10-03T21:00:00+00:00",
            "ingest_tasks",
            {"hostname": "dev01", "tool": "tasks"},
            "FAILED: bad XML",
        ),
        (
            "2026-10-03T21:05:00+00:00",
            "ingest_tasks",
            {"hostname": "dev01", "path": "/x/Tasks"},
            "12 indexed",
        ),
    )
    assert incomplete() == [REGISTRY_WARNING]


def test_a_hostnames_case_doesnt_split_its_index(case):
    # DEV01 and dev01 write one index: the later success there clears it
    later = ("2026-10-03T21:00:00+00:00", "ingest_registry")
    _append(case, (*later, {"hostname": "DEV01", "tool": "registry"}, "1500 indexed"))
    assert incomplete() == []


def test_one_index_gets_one_warning_whatever_the_hostnames_case(case):
    later = ("2026-10-03T21:00:00+00:00", "ingest_registry")
    _append(case, (*later, {"hostname": "DEV01", "tool": "registry"}, "FAILED: line contains NUL"))
    assert incomplete() == [REGISTRY_WARNING.replace("on dev01", "on DEV01")]


def test_a_failure_that_left_no_index_isnt_flagged(case):
    _append(
        case,
        (
            "2026-10-03T21:00:00+00:00",
            "ingest_amcache",
            {"hostname": "dev01", "tool": "amcache"},
            "FAILED: no hive",
        ),
    )
    assert incomplete() == [REGISTRY_WARNING]  # no case-a-amcache-dev01 index


def test_another_cases_audit_entries_dont_count(case):
    log = case / "audit" / "opensearch-ingest-4294.jsonl"
    log.write_text(log.read_text().replace(f'"case_id": "{CID}"', '"case_id": "other"'))
    assert incomplete() == []


def test_an_entry_whose_case_id_isnt_a_string_is_skipped(case):
    # a list or dict case_id is no case's: the summary still answers, with the real failure;
    # the odd entries come after it, so counted they'd replace it
    log = case / "audit" / "opensearch-ingest-4294.jsonl"
    params = {"hostname": "dev01", "tool": "registry"}
    bad = ""
    for odd in ([CID], {"case_id": CID}):
        entry = {"ts": "2026-10-03T21:00:00+00:00", "tool": "ingest_registry", "case_id": odd}
        bad += json.dumps({**entry, "params": params, "result_summary": "FAILED: odd"}) + "\n"
    log.write_text(bad + log.read_text())
    assert incomplete() == [REGISTRY_WARNING]


def test_entries_without_a_case_id_count_only_in_the_cases_own_log(case, tmp_path, monkeypatch):
    log = case / "audit" / "opensearch-ingest-4294.jsonl"
    log.write_text(log.read_text().replace(f'"case_id": "{CID}"', '"case_id": ""'))
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path / "cases"))
    assert incomplete() == [REGISTRY_WARNING]  # a CLI run with no active case
    other = tmp_path / "cases" / "other"
    shutil.copytree(case, other)
    log.write_text("")  # another case's log says nothing about this one ...
    monkeypatch.setenv("VHIR_CASE_DIR", str(other))
    assert incomplete() == []
    shutil.copy(other / "audit" / "opensearch-ingest-4294.jsonl", log)
    assert incomplete() == [REGISTRY_WARNING]  # ... and its own log, read too, does


def test_a_case_whose_folder_isnt_named_its_id_reads_entries_under_either(tmp_path, monkeypatch):
    # folder INC-A, CASE.yaml case_id INC-1: an entry written now carries the id,
    # one written before the folder's name; both are the case's
    case_dir = tmp_path / "cases" / "INC-A"
    (case_dir / "audit").mkdir(parents=True)
    c12 = "c0ffee000001"
    (case_dir / "CASE.yaml").write_text(
        f"case_id: INC-1\ncase_uuid: {c12}{'0' * 20}\nnaming_version: 2\n"
    )
    with open(case_dir / "audit" / "opensearch-ingest-4297.jsonl", "w") as f:
        for case_id, tool in (("INC-1", "registry"), ("INC-A", "shimcache")):
            params = {"hostname": "dev01", "tool": tool, "run_id": f"r-{tool}"}
            entry = {"ts": "2026-12-02T10:00:00+00:00", "tool": f"ingest_{tool}",
                     "case_id": case_id, "params": params,
                     "result_summary": {"value": f"FAILED: {tool} broke"}}  # fmt: skip
            f.write(json.dumps(entry) + "\n")
    for tool in ("registry", "shimcache"):
        monkeypatch.setitem(INDICES, f"case-{c12}-{tool}-0", 10)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))
    monkeypatch.setattr(server, "_get_os", lambda: _Client())
    shown = {w.split(" ")[0]: w for w in incomplete("INC-A")}
    assert sorted(shown) == [f"case-{c12}-registry-0", f"case-{c12}-shimcache-0"], shown
    assert "ingest of registry on dev01 failed" in shown[f"case-{c12}-registry-0"]  # the id's
    assert "ingest of shimcache on dev01 failed" in shown[f"case-{c12}-shimcache-0"]  # older


def test_an_old_case_whose_folder_isnt_named_its_id_flags_its_pre_064_index(tmp_path, monkeypatch):
    # folder INC-A, CASE.yaml case_id INC-1, no case_uuid: its pre-0.6.4 per-host
    # indices were named from the id (case-inc-1-...), never the folder's name
    case_dir = tmp_path / "cases" / "INC-A"
    (case_dir / "audit").mkdir(parents=True)
    (case_dir / "CASE.yaml").write_text("case_id: INC-1\n")
    params = {"hostname": "dev01", "tool": "registry", "run_id": "r-old"}
    entry = {"ts": "2026-12-02T10:00:00+00:00", "tool": "ingest_registry", "case_id": "INC-1",
             "params": params, "result_summary": {"value": "FAILED: registry broke"}}  # fmt: skip
    (case_dir / "audit" / "opensearch-ingest-4298.jsonl").write_text(json.dumps(entry) + "\n")
    monkeypatch.setitem(INDICES, "case-inc-1-registry-dev01", 7)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))
    monkeypatch.setattr(server, "_get_os", lambda: _Client())
    assert incomplete("INC-A") == [
        "case-inc-1-registry-dev01 (7 docs) may be incomplete: the most recent"
        " ingest of registry on dev01 failed (FAILED: registry broke)"
    ]


def test_a_failure_under_a_case_id_two_folders_share_is_shown_on_each(tmp_path, monkeypatch):
    # folders INC-A and INC-B both have CASE.yaml case_id INC-1: an entry under
    # INC-1 may be either's. INC-A's registry ingest failed; INC-B's, later,
    # succeeded. Neither folder may let the other's success hide the failure.
    cases = tmp_path / "cases"
    c12 = {"INC-A": "c0ffee00000a", "INC-B": "c0ffee00000b"}
    for name, result, ts in (
        ("INC-A", "FAILED: registry broke", "2026-12-02T10:00:00+00:00"),
        ("INC-B", "1500 indexed", "2026-12-02T11:00:00+00:00"),
    ):
        (cases / name / "audit").mkdir(parents=True)
        (cases / name / "CASE.yaml").write_text(
            f"case_id: INC-1\ncase_uuid: {c12[name]}{'0' * 20}\nnaming_version: 2\n"
        )
        params = {"hostname": "dev01", "tool": "registry", "run_id": f"r-{name}"}
        entry = {"ts": ts, "tool": "ingest_registry", "case_id": "INC-1", "params": params,
                 "result_summary": {"value": result}}  # fmt: skip
        (cases / name / "audit" / "opensearch-ingest-4299.jsonl").write_text(
            json.dumps(entry) + "\n"
        )
        monkeypatch.setitem(INDICES, f"case-{c12[name]}-registry-0", 10)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    monkeypatch.setenv("VHIR_CASES_DIR", str(cases))
    monkeypatch.setenv("VHIR_CASE_DIR", str(cases / "INC-B"))  # the active case
    monkeypatch.setattr(server, "_get_os", lambda: _Client())
    for name in ("INC-A", "INC-B"):
        shown = incomplete(name)
        assert [w.split(" ")[0] for w in shown] == [f"case-{c12[name]}-registry-0"], shown
        assert "case_id INC-1" in shown[0] and "registry broke" in shown[0], shown


def _yaml(c12: str, case_id: str = "") -> str:
    head = f"case_id: {case_id}\n" if case_id else ""
    return f"{head}case_uuid: {c12}{'0' * 20}\nnaming_version: 2\n"


def _folder(cases: Path, name: str, case_yaml: str, entries=()) -> None:
    """A case folder: its CASE.yaml, and an ingest log of (case_id, tool, result)
    entries on dev01, an hour apart."""
    (cases / name / "audit").mkdir(parents=True)
    (cases / name / "CASE.yaml").write_text(case_yaml)
    with open(cases / name / "audit" / "opensearch-ingest-4299.jsonl", "w") as log:
        for hour, (case_id, tool, result) in enumerate(entries, 10):
            params = {"hostname": "dev01", "tool": tool, "run_id": f"r-{name}-{tool}"}
            entry = {"ts": f"2026-12-02T{hour}:00:00+00:00", "tool": f"ingest_{tool}"}
            entry.update(case_id=case_id, params=params, result_summary={"value": result})
            log.write(json.dumps(entry) + "\n")


def test_a_copy_whose_case_id_is_another_folders_name_shows_its_failure(tmp_path, monkeypatch):
    # folder INC-1 (no case_id in its CASE.yaml) and its copy INC-1-copy, the one
    # folder whose CASE.yaml case_id is INC-1: the id is claimed twice, by name
    # and by case_id. The copy's registry ingest, under INC-1, failed: both show it.
    cases = tmp_path / "cases"
    c12 = {"INC-1": "c0ffee000001", "INC-1-copy": "c0ffee000002"}
    _folder(cases, "INC-1", _yaml(c12["INC-1"]))
    failure = [("INC-1", "registry", "FAILED: registry broke")]
    _folder(cases, "INC-1-copy", _yaml(c12["INC-1-copy"], "INC-1"), failure)
    for name in c12:
        monkeypatch.setitem(INDICES, f"case-{c12[name]}-registry-0", 10)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    monkeypatch.setenv("VHIR_CASES_DIR", str(cases))
    monkeypatch.setenv("VHIR_CASE_DIR", str(cases / "INC-1-copy"))  # the active case
    monkeypatch.setattr(server, "_get_os", lambda: _Client())
    for name in ("INC-1-copy", "INC-1"):
        shown = incomplete(name)
        assert [w.split(" ")[0] for w in shown] == [f"case-{c12[name]}-registry-0"], shown
        assert "case_id INC-1" in shown[0] and "registry broke" in shown[0], shown


def test_a_case_folder_that_cant_be_read_is_skipped_alone(tmp_path, monkeypatch):
    # beside INC-A and INC-B (CASE.yaml case_id INC-1 both), a folder this user
    # can't read: INC-A's own failure and INC-B's under INC-1 are both shown
    cases = tmp_path / "cases"
    c12 = {"INC-A": "c0ffee00000a", "INC-B": "c0ffee00000b"}
    _folder(cases, "INC-A", _yaml(c12["INC-A"], "INC-1"), [("INC-A", "shimcache", "FAILED: own")])
    failure = [("INC-1", "registry", "FAILED: registry broke")]
    _folder(cases, "INC-B", _yaml(c12["INC-B"], "INC-1"), failure)
    _folder(cases, "LOCKED", _yaml("c0ffee00000c", "OTHER"))
    for name in c12:
        for tool in ("shimcache", "registry"):
            monkeypatch.setitem(INDICES, f"case-{c12[name]}-{tool}-0", 10)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    monkeypatch.setenv("VHIR_CASES_DIR", str(cases))
    monkeypatch.setenv("VHIR_CASE_DIR", str(cases / "INC-A"))  # the active case
    monkeypatch.setattr(server, "_get_os", lambda: _Client())
    # this row is the failed-ingest scan's: the summary's older scan for indices
    # no case claims doesn't skip an unreadable folder, and isn't run here
    monkeypatch.setattr(case_scope, "unattributed_indices", lambda client, scope: [])
    (cases / "LOCKED").chmod(0)
    try:
        shown = incomplete("INC-A")
    finally:
        (cases / "LOCKED").chmod(0o755)
    assert [w.split(" ")[0] for w in shown] == [
        f"case-{c12['INC-A']}-shimcache-0",
        f"case-{c12['INC-A']}-registry-0",
    ], shown
    assert "(FAILED: own)" in shown[0] and "case_id INC-1" in shown[1], shown


def test_the_include_docstring_names_tier_1_and_event_logs():
    doc = " ".join(server.idx_ingest.__doc__.split())
    assert (
        'include: These artifact types (e.g., ["mft", "usn"]), plus the tier-1'
        " defaults and any event logs found." in doc
    )


def test_the_helper_isnt_a_tool_and_the_summary_still_is():
    names = {t.name for t in asyncio.run(server.server.list_tools())}
    assert "idx_case_summary" in names
    assert not [n for n in names if n.startswith("_")]
