"""Every file an ingest parses is its own step, recorded before its records.

The step's entry names the file (its registered path and the registry's hash
when it is registered evidence, otherwise a fresh hash), where it was read
(realpath, st_dev, mount id) and the index, under an id no other entry has;
the file's records carry that id. What became of the file afterwards is an
entry of its own about the step. The audit writer is the real one, into the
case's audit folder; parsers and OpenSearch are fakes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from sift_common.audit import AuditWriter

from opensearch_mcp import ingest
from opensearch_mcp import write_context as wc
from opensearch_mcp.discover import DiscoveredHost

UUID = "0123456789abcdef0123456789abcdef"
C12 = UUID[:12]


def _sha(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def _entries(case: Path) -> list[dict]:
    out = []
    for f in sorted((case / "audit").glob("*.jsonl")):
        out += [json.loads(line) for line in f.read_text().splitlines() if line.strip()]
    return out


def _steps(case: Path, tool: str) -> list[dict]:
    """The steps of `tool` that read a file (not the facts about them, nor an
    artifact's outcome)."""
    return [
        e for e in _entries(case) if e["tool"] == tool and "about" not in e and e.get("inputs")
    ]


def _summary(e: dict) -> str:
    s = e["result_summary"]
    return s["value"] if isinstance(s, dict) else s


@pytest.fixture
def case(tmp_path, monkeypatch):
    d = tmp_path / "acme"
    (d / "audit").mkdir(parents=True)
    (d / "CASE.yaml").write_text(f"case_id: acme\ncase_uuid: {UUID}\n")
    (d / "evidence.json").write_text(json.dumps({"files": []}))
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return d


def _register(case: Path, path: Path) -> str:
    reg = json.loads((case / "evidence.json").read_text())
    digest = _sha(path)
    reg["files"].append({"path": str(path.resolve()), "sha256": digest})
    (case / "evidence.json").write_text(json.dumps(reg))
    return digest


def _place_ok(i: dict, path: Path) -> bool:
    real = os.path.realpath(path)
    return (
        i["path"] == str(path)
        and i["realpath"] == real
        and i["st_dev"] == os.stat(real).st_dev
        and isinstance(i["mnt_id"], int)
    )


def _evtx_host(root: Path, names=("Security.evtx", "System.evtx")) -> DiscoveredHost:
    host = DiscoveredHost(hostname="HOST1", volume_root=root, evtx_dir=root / "evtx")
    host.evtx_dir.mkdir(parents=True)
    for n, name in enumerate(names):
        (host.evtx_dir / name).write_bytes(bytes([n]) * 70000)
    return host


def _ingest_evtx(case: Path, host: DiscoveredHost, fail: str = "") -> list[tuple]:
    """ingest() over the host's evtx; each parse notes its id and the entries
    written by then."""
    seen = []

    def parse(evtx_path, **kw):
        seen.append((evtx_path.name, kw["ingest_audit_id"], len(_entries(case))))
        if evtx_path.name == fail:
            raise RuntimeError("parser crashed")
        return 3, 0, 0

    client = MagicMock()
    client.count.side_effect = Exception("no index")
    with (
        patch("opensearch_mcp.ingest.parse_and_index", side_effect=parse),
        patch("opensearch_mcp.ingest.evtx_truncation", return_value=[]),
        patch("opensearch_mcp.ingest._write_ingest_manifest"),
        patch("opensearch_mcp.ingest_status._STATUS_DIR", case / "status"),
    ):
        ingest.ingest(
            hosts=[host],
            client=client,
            audit=AuditWriter(mcp_name="opensearch-ingest-1"),
            case_id="acme",
            include={"evtx"},
            status_pid=os.getpid(),
            status_run_id="run-steps",
            case_dir=case,
        )
    return seen


def test_a_registered_evtx_s_step_names_it_by_the_registry_before_its_records(case):
    host = _evtx_host(case / "evidence" / "kape" / "HOST1")
    security = host.evtx_dir / "Security.evtx"
    digest = _register(case, security)
    seen = _ingest_evtx(case, host)
    steps = {Path(e["params"]["file"]).name: e for e in _steps(case, "ingest_evtx")}
    for name, aid, written_by_then in seen:  # the step was written before the parse
        step = steps[name]
        assert step["audit_id"] == aid
        assert step in _entries(case)[:written_by_then]
        assert step["params"]["index_name"] == f"case-{C12}-evtx-0"
    reg = steps["Security.evtx"]
    assert reg["input_registered"] == [{"path": str(security.resolve()), "sha256": digest}]
    assert "sha256" not in reg["inputs"][0]  # registered: never hashed again
    assert _place_ok(reg["inputs"][0], security)
    assert len({aid for _, aid, _ in seen}) == 2  # one step per file


def test_an_evtx_on_a_volume_outside_the_case_is_hashed_with_its_place(case, tmp_path):
    host = _evtx_host(tmp_path / "mnt" / "vol1")
    _ingest_evtx(case, host)
    assert len(_steps(case, "ingest_evtx")) == 2
    for step in _steps(case, "ingest_evtx"):
        path = Path(step["params"]["file"])
        (i,) = step["inputs"]
        assert i["sha256"] == _sha(path) and _place_ok(i, path)
        assert "input_registered" not in step


def test_what_became_of_each_file_is_its_own_entry_and_no_id_is_used_twice(case):
    host = _evtx_host(case / "evidence" / "kape" / "HOST1")
    _ingest_evtx(case, host, fail="System.evtx")
    entries = _entries(case)
    assert not [i for i, n in Counter(e["audit_id"] for e in entries).items() if n > 1]
    steps = {e["audit_id"]: Path(e["params"]["file"]).name for e in _steps(case, "ingest_evtx")}
    about = {steps[e["about"]]: _summary(e) for e in entries if "about" in e}
    assert about == {
        "Security.evtx": "3 indexed, 0 skipped",
        "System.evtx": "FAILED: parser crashed",
    }


def _bulk_into(sent: list):
    def bulk(client, actions, **kw):
        actions = list(actions)
        sent.extend(json.loads(json.dumps(a)) for a in actions)
        return len(actions), []

    return bulk


def test_records_of_several_files_in_one_batch_carry_each_file_s_own_step(case, monkeypatch):
    from opensearch_mcp import bulk
    from opensearch_mcp.ingest import _ingest_custom_artifact
    from opensearch_mcp.results import HostResult

    root = case / "evidence" / "HOST1"
    tasks = root / "Windows" / "System32" / "Tasks"
    tasks.mkdir(parents=True)
    xml = (
        '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
        "<RegistrationInfo><Date>2023-01-17T10:48:01Z</Date></RegistrationInfo>"
        "<Actions><Exec><Command>{}</Command></Exec></Actions></Task>"
    )
    for name in ("Updater", "Backup"):
        (tasks / name).write_text(xml.format(name))
    sent: list = []
    monkeypatch.setattr(bulk.helpers, "bulk", _bulk_into(sent))
    monkeypatch.setattr(wc, "prepare_index", lambda client, index: None)
    monkeypatch.setattr(wc, "note_second_copy", lambda client, ctx, index: None)
    monkeypatch.setattr(wc, "_imported", {case})
    monkeypatch.setattr(ingest, "_write_ingest_manifest", lambda *a, **k: None)
    monkeypatch.setattr(ingest, "_safe_count", lambda *a, **k: 0)
    monkeypatch.setattr(wc, "index_name", lambda t: f"case-{C12}-{t}-0")
    host = DiscoveredHost(hostname="HOST1", volume_root=root, system_timezone="UTC")
    ctx = wc.WriteContext(case_dir=case, c12=C12, unit="u-host1", unit_raw="HOST1")
    with wc.writing(ctx):
        _ingest_custom_artifact(
            "tasks", tasks, MagicMock(), AuditWriter(mcp_name="opensearch-ingest-1"), "acme",
            host, 0, HostResult(hostname="HOST1"), [], lambda *a, **k: None, lambda: None,
        )  # fmt: skip
    steps = {Path(e["params"]["file"]).name: e["audit_id"] for e in _steps(case, "ingest_tasks")}
    assert set(steps) == {"Updater", "Backup"} and len(set(steps.values())) == 2
    by_file = {Path(a["_source"]["vhir.source_file"]).name: a for a in sent}
    for name in ("Updater", "Backup"):
        assert by_file[name]["_source"]["vhir.ingest_audit_id"] == steps[name]
        assert wc.STEP_KEY not in by_file[name]  # the marker is never sent


def test_a_json_file_s_step_names_a_registered_file_by_the_registry(case, monkeypatch):
    from opensearch_mcp import ingest_cli

    folder = case / "evidence" / "json"
    folder.mkdir(parents=True)
    f = folder / "events.jsonl"
    f.write_text('{"a": 1}\n')
    digest = _register(case, f)
    seen = []

    def parse(path, *a, **kw):
        seen.append((kw["ingest_audit_id"], len(_entries(case))))
        return 1, 0, 0, False

    for name in ("_ensure_case_active", "_preflight_shard_capacity", "_write_bg_status"):
        monkeypatch.setattr(ingest_cli, name, MagicMock())
    monkeypatch.setattr(ingest_cli, "_load_case_host_dict", lambda c: None)
    monkeypatch.setattr(ingest_cli, "_resolve_case_id", lambda c: "acme")
    monkeypatch.setattr(ingest_cli, "get_client", MagicMock())
    monkeypatch.setattr(ingest_cli, "_open_unit", MagicMock())
    monkeypatch.setattr("opensearch_mcp.parse_json.ingest_json", parse)
    monkeypatch.setattr("opensearch_mcp.write_context.index_name", lambda t: f"case-{C12}-{t}-0")
    args = argparse.Namespace(
        path=str(f), hostname="RD01", case=None, time_field=None, time_from=None,
        time_to=None, batch_size=1000, dry_run=False, index_suffix=None,
    )  # fmt: skip
    ingest_cli.cmd_ingest_json(args)
    (step,) = _steps(case, "ingest_json")
    ((aid, written),) = seen
    assert step["audit_id"] == aid and step in _entries(case)[:written]
    assert step["input_registered"] == [{"path": str(f.resolve()), "sha256": digest}]
    assert _place_ok(step["inputs"][0], f)


def _json_run(case, monkeypatch, f, dry_run=False):
    from opensearch_mcp import ingest_cli

    for name in ("_ensure_case_active", "_preflight_shard_capacity", "_write_bg_status"):
        monkeypatch.setattr(ingest_cli, name, MagicMock())
    monkeypatch.setattr(ingest_cli, "_load_case_host_dict", lambda c: None)
    monkeypatch.setattr(ingest_cli, "_resolve_case_id", lambda c: "acme")
    monkeypatch.setattr(ingest_cli, "_case_dir_for", lambda c: case)
    monkeypatch.setattr(ingest_cli, "get_client", MagicMock())
    monkeypatch.setattr(ingest_cli, "_open_unit", MagicMock())
    monkeypatch.setattr("opensearch_mcp.parse_json.ingest_json", lambda *a, **k: (1, 0, 0, False))
    monkeypatch.setattr("opensearch_mcp.write_context.index_name", lambda t: f"case-{C12}-{t}-0")
    args = argparse.Namespace(
        path=str(f), hostname="RD01", case=None, time_field=None, time_from=None,
        time_to=None, batch_size=1000, dry_run=dry_run, index_suffix=None,
    )  # fmt: skip
    ingest_cli.cmd_ingest_json(args)


def test_the_run_is_one_entry_first_naming_its_registered_input_and_its_root(case, monkeypatch):
    f = case / "evidence" / "json" / "events.jsonl"
    f.parent.mkdir(parents=True)
    f.write_text('{"a": 1}\n')
    digest = _register(case, f)
    _json_run(case, monkeypatch, f)
    entries = _entries(case)
    runs = [e for e in entries if e["tool"] == "idx_ingest_json"]
    assert len(runs) == 1 and entries[0] == runs[0]
    (run,) = runs
    reg = {"path": str(f.resolve()), "sha256": digest}
    assert run["input_registered"] == [reg] and run["roots"] == [reg]
    assert _place_ok(run["inputs"][0], f) and run["params"]["input"] == str(f)
    assert len(entries) > 1  # its steps follow; none after them is the run's


def test_a_dry_run_writes_no_entry(case, monkeypatch):
    f = case / "events.jsonl"
    f.write_text('{"a": 1}\n')
    _json_run(case, monkeypatch, f, dry_run=True)
    assert _entries(case) == []


def test_srum_s_plaso_fallback_step_names_the_database_and_the_jsonl_it_wrote(case, monkeypatch):
    from opensearch_mcp import parse_plaso
    from opensearch_mcp.ingest import _ingest_plaso_artifact
    from opensearch_mcp.results import HostResult

    srum = case / "evidence" / "HOST1" / "SRUDB.dat"
    srum.parent.mkdir(parents=True)
    srum.write_bytes(b"esedb")
    written = {}

    def plaso(parser, source, tmpdir):
        out = Path(tmpdir) / "srum.jsonl"
        out.write_text('{"x": 1}\n')
        written["jsonl"] = (str(out), _sha(out))
        return out

    seen = []
    monkeypatch.setattr("opensearch_mcp.wintools.wintools_available", lambda: False)
    monkeypatch.setattr(parse_plaso, "_run_plaso", plaso)
    monkeypatch.setattr(
        parse_plaso, "_ingest_jsonl",
        lambda *a, **kw: seen.append((kw["ingest_audit_id"], len(_entries(case)))) or (4, 0),
    )  # fmt: skip
    monkeypatch.setattr(ingest, "_write_ingest_manifest", lambda *a, **k: None)
    monkeypatch.setattr(ingest, "_safe_count", lambda *a, **k: 0)
    monkeypatch.setattr(wc, "index_name", lambda t: f"case-{C12}-{t}-0")
    monkeypatch.setattr(wc, "current", lambda: MagicMock(unit="u1"))
    host = DiscoveredHost(hostname="HOST1", volume_root=srum.parent)
    _ingest_plaso_artifact(
        "srum", srum, MagicMock(), AuditWriter(mcp_name="opensearch-ingest-1"), "acme", host, 0,
        HostResult(hostname="HOST1"), [], lambda *a, **k: None, lambda: None,
    )  # fmt: skip
    (step,) = [s for s in _steps(case, "ingest_srum") if s.get("inputs")]
    ((aid, written_by_then),) = seen
    assert step["audit_id"] == aid and step in _entries(case)[:written_by_then]
    assert step["inputs"][0]["sha256"] == _sha(srum) and _place_ok(step["inputs"][0], srum)
    path, digest = written["jsonl"]
    assert [(o["path"], o["sha256"]) for o in step["outputs"]] == [(path, digest)]


def _fake_wintools(case: Path, monkeypatch, csv_name: str = "SrumECmd_Output.csv"):
    """run_windows_command through the gateway: it writes the tool's CSV into
    the case's extractions and answers with its own audit id. ``run.sent``: each
    call's produced_by, with the steps already in the trail."""
    from opensearch_mcp import wintools

    def run(command, purpose, input_files=None, timeout=300, produced_by=None):
        run.sent.append((produced_by, [e["audit_id"] for e in _entries(case)]))
        out = case / "extractions" / "wintools-out"
        out.mkdir(parents=True, exist_ok=True)
        (out / csv_name).write_text("a,b\n1,2\n")
        return {"success": True, "audit_id": "wintools-steve-20261009-007",
                "csv_output_dir": "extractions/wintools-out"}  # fmt: skip

    run.sent = []
    monkeypatch.setattr(wintools, "run_windows_tool", run)
    monkeypatch.setattr(wintools, "_to_unc_path", lambda rel: f"\\\\sift\\cases\\{rel}")
    return case / "extractions" / "wintools-out" / csv_name


def test_a_wintools_staging_copy_is_a_step_recorded_before_the_call_that_names_it(
    case, tmp_path, monkeypatch
):
    from opensearch_mcp import ops, wintools
    from opensearch_mcp.wintools import run_tool_and_get_csv

    prefetch = tmp_path / "mnt" / "vol1" / "Prefetch"  # outside the case: staged
    prefetch.mkdir(parents=True)
    (prefetch / "CMD.EXE-1.pf").write_bytes(b"pf1")
    _fake_wintools(case, monkeypatch, "PECmd_Output.csv")
    produced: list = []
    with ops.recording(AuditWriter(mcp_name="opensearch-ingest-1"), case, "ingest_prefetch", {}):
        run_tool_and_get_csv("PECmd.exe", "-d", str(prefetch), hostname="HOST1",
                             produced_by=produced)  # fmt: skip
    (step,) = [e for e in _entries(case) if e["tool"] == "stage_for_wintools"]
    original = prefetch / "CMD.EXE-1.pf"
    (i,) = step["inputs"]
    assert i["sha256"] == _sha(original) and _place_ok(i, original)
    (o,) = step["outputs"]
    copy = case / "extractions" / "Prefetch-HOST1" / "CMD.EXE-1.pf"
    assert (o["path"], o["sha256"]) == (str(copy), _sha(copy))
    assert "wintools_audit_id" not in step
    ((named, trail),) = wintools.run_windows_tool.sent
    assert named == [step["audit_id"]] and step["audit_id"] in trail
    assert produced == [step["audit_id"], "wintools-steve-20261009-007"]


# the staging is in produced_by before the Windows call: a call that raises
# still leaves the caller the step that wrote the copy it was to read
def test_a_wintools_call_that_raises_leaves_the_staging_step_in_produced_by(
    case, tmp_path, monkeypatch
):
    from opensearch_mcp import ops, wintools
    from opensearch_mcp.wintools import run_tool_and_get_csv

    prefetch = tmp_path / "mnt" / "vol1" / "Prefetch"  # outside the case: staged
    prefetch.mkdir(parents=True)
    (prefetch / "CMD.EXE-1.pf").write_bytes(b"pf1")
    _fake_wintools(case, monkeypatch, "PECmd_Output.csv")

    def fails(command, purpose, input_files=None, timeout=300, produced_by=None):
        raise RuntimeError("wintools-mcp call failed: connection refused")

    monkeypatch.setattr(wintools, "run_windows_tool", fails)
    produced: list = []
    with ops.recording(AuditWriter(mcp_name="opensearch-ingest-1"), case, "ingest_prefetch", {}):
        with pytest.raises(RuntimeError, match="wintools-mcp call failed"):
            run_tool_and_get_csv("PECmd.exe", "-d", str(prefetch), hostname="HOST1",
                                 produced_by=produced)  # fmt: skip
    (step,) = [e for e in _entries(case) if e["tool"] == "stage_for_wintools"]
    assert produced == [step["audit_id"]]


# the staging step is in the audit before the Windows
# call starts (the tracer's "earlier" rule), with no back-link to the call; a
# folder staged as a whole, and one file staged
@pytest.mark.parametrize("kind", ["folder", "file"])
def test_the_staging_step_is_written_before_the_wintools_call(case, tmp_path, monkeypatch, kind):
    from opensearch_mcp import ops, wintools
    from opensearch_mcp.wintools import run_tool_and_get_csv

    prefetch = tmp_path / "mnt" / "vol1" / "Prefetch"  # outside the case: staged
    (prefetch / "sub").mkdir(parents=True)
    (prefetch / "CMD.EXE-1.pf").write_bytes(b"pf1")
    (prefetch / "sub" / "NOTEPAD.EXE-2.pf").write_bytes(b"pf2")
    _fake_wintools(case, monkeypatch, "PECmd_Output.csv")
    run = wintools.run_windows_tool
    at_call: list = []

    def recording_run(command, purpose, input_files=None, timeout=300, produced_by=None):
        at_call.append([e["tool"] for e in _entries(case)])
        return run(command, purpose, input_files, timeout, produced_by)

    monkeypatch.setattr(wintools, "run_windows_tool", recording_run)
    evidence = prefetch if kind == "folder" else prefetch / "CMD.EXE-1.pf"
    produced: list = []
    with ops.recording(AuditWriter(mcp_name="opensearch-ingest-1"), case, "ingest_prefetch", {}):
        run_tool_and_get_csv("PECmd.exe", "-d", str(evidence), hostname="HOST1",
                             produced_by=produced)  # fmt: skip
    assert at_call == [["stage_for_wintools"]]
    (step,) = [e for e in _entries(case) if e["tool"] == "stage_for_wintools"]
    assert "wintools_audit_id" not in step
    assert len(step["outputs"]) == (2 if kind == "folder" else 1)
    assert produced == [step["audit_id"], "wintools-steve-20261009-007"]


# with no ingest run recording, the staging can't be a step: refused
# before the Windows call, so the tool never runs unrecorded
def test_the_staging_step_no_run_records_is_refused_before_the_wintools_call(
    case, tmp_path, monkeypatch
):
    from opensearch_mcp import ops, wintools
    from opensearch_mcp.wintools import run_tool_and_get_csv

    prefetch = tmp_path / "mnt" / "vol1" / "Prefetch"  # outside the case: staged
    prefetch.mkdir(parents=True)
    (prefetch / "CMD.EXE-1.pf").write_bytes(b"pf1")
    _fake_wintools(case, monkeypatch, "PECmd_Output.csv")
    calls: list = []
    monkeypatch.setattr(wintools, "run_windows_tool", lambda *a, **k: calls.append(a) or {})
    with pytest.raises(ops.NoEntry):
        run_tool_and_get_csv("PECmd.exe", "-d", str(prefetch), hostname="HOST1")
    assert calls == []
    assert [e for e in _entries(case) if e["tool"] == "stage_for_wintools"] == []


def test_srum_through_wintools_records_the_csv_its_records_come_from(case, monkeypatch):
    from opensearch_mcp import parse_csv, wintools
    from opensearch_mcp.ingest import _ingest_plaso_artifact
    from opensearch_mcp.results import HostResult

    srum = case / "evidence" / "HOST1" / "SRUDB.dat"
    srum.parent.mkdir(parents=True)
    srum.write_bytes(b"esedb")
    csv = _fake_wintools(case, monkeypatch)
    seen = []
    monkeypatch.setattr("opensearch_mcp.wintools.wintools_available", lambda: True)
    monkeypatch.setattr(
        parse_csv, "ingest_csv",
        lambda **kw: seen.append((kw["csv_path"], kw["ingest_audit_id"])) or (2, 0, 0),
    )  # fmt: skip
    monkeypatch.setattr(ingest, "_write_ingest_manifest", lambda *a, **k: None)
    monkeypatch.setattr(ingest, "_safe_count", lambda *a, **k: 0)
    monkeypatch.setattr(wc, "index_name", lambda t: f"case-{C12}-{t}-0")
    monkeypatch.setattr(wc, "current", lambda: MagicMock(unit="u1"))
    host = DiscoveredHost(hostname="HOST1", volume_root=srum.parent)
    _ingest_plaso_artifact(
        "srum", srum, MagicMock(), AuditWriter(mcp_name="opensearch-ingest-1"), "acme", host, 0,
        HostResult(hostname="HOST1"), [], lambda *a, **k: None, lambda: None,
    )  # fmt: skip
    ((read, aid),) = seen
    (step,) = [e for e in _entries(case) if e["audit_id"] == aid]
    (i,) = step["inputs"]
    assert (Path(i["path"]), i["sha256"]) == (csv, _sha(csv))  # the CSV, not SRUDB.dat
    (staged,) = [e for e in _entries(case) if e["tool"] == "stage_for_wintools"]
    assert i["produced_by"] == [staged["audit_id"], "wintools-steve-20261009-007"]
    assert staged["inputs"][0]["sha256"] == _sha(srum)
    assert [Path(o["path"]).name for o in staged["outputs"]] == ["SRUDB.dat"]
    ((named, trail),) = wintools.run_windows_tool.sent  # the run names the staging
    assert named == [staged["audit_id"]] and staged["audit_id"] in trail


def _memory_run(
    case: Path, image: Path, monkeypatch, plugins="windows.pslist,windows.netscan", vol3=None
):
    """cmd_ingest_memory with vol3 a fake (each plugin gives one record naming
    the image it read); each flush notes its records' id and the entries
    written by then."""
    from opensearch_mcp import ingest_cli
    from opensearch_mcp import parse_memory as pm

    flushed, called = [], []

    def flush(client, actions):
        flushed.append((actions[0]["_source"]["vhir.ingest_audit_id"], len(_entries(case)),
                        [a["_source"]["Image"] for a in actions]))  # fmt: skip
        return len(actions), 0

    monkeypatch.setattr(pm, "_find_vol3", lambda: "vol")
    import subprocess
    import types

    # vol3's symbol check only; 7z and the rest keep the real subprocess
    monkeypatch.setattr(pm, "subprocess", types.SimpleNamespace(
        run=MagicMock(return_value=MagicMock(stderr="")),
        TimeoutExpired=subprocess.TimeoutExpired,
    ))  # fmt: skip
    monkeypatch.setattr(
        pm, "run_vol3_plugin",
        vol3 or (lambda image_path, plugin, timeout=0:
                 [{"PID": 4, "Plugin": plugin, "Image": image_path.name}]),
    )  # fmt: skip
    monkeypatch.setattr(pm, "flush_bulk", flush)
    monkeypatch.setattr(pm, "stored_counts", lambda *a, **k: {})
    monkeypatch.setattr("opensearch_mcp.gateway.call_tool", lambda n, a, **k: called.append(n))
    for name in ("_ensure_case_active", "_preflight_shard_capacity", "write_status", "_gate"):
        monkeypatch.setattr(ingest_cli, name, MagicMock())
    monkeypatch.setattr(ingest_cli, "_load_case_host_dict", lambda c: None)
    monkeypatch.setattr(ingest_cli, "_resolve_case_id", lambda c: "acme")
    monkeypatch.setattr(ingest_cli, "_case_dir_for", lambda c: case)
    monkeypatch.setattr(ingest_cli, "get_client", MagicMock())
    args = argparse.Namespace(path=str(image), hostname="WKS1", case=None, tier=1,
                              plugins=plugins, yes=True, timeout=60)  # fmt: skip
    code = 0
    try:
        ingest_cli.cmd_ingest_memory(args)
    except SystemExit as e:
        code = e.code or 0
    return flushed, called, code


def test_each_vol3_plugin_is_its_own_step_naming_the_registered_image(case, monkeypatch):
    image = case / "evidence" / "wks1.raw"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"MEM" * 1000)
    digest = _register(case, image)
    flushed, _, code = _memory_run(case, image, monkeypatch)
    assert code == 0 and len(flushed) == 2
    ids = [aid for aid, _, _ in flushed]
    assert len(set(ids)) == 2  # one step per plugin
    for aid, written_by_then, _ in flushed:
        (step,) = [e for e in _entries(case)[:written_by_then] if e["audit_id"] == aid]
        assert step["tool"].startswith("ingest_vol3_")
        assert step["input_registered"] == [{"path": str(image.resolve()), "sha256": digest}]
        assert _place_ok(step["inputs"][0], image) and "sha256" not in step["inputs"][0]
    entries = _entries(case)
    assert not [a for a, n in Counter(e["audit_id"] for e in entries).items() if n > 1]
    assert [e for e in entries if e["tool"] == "idx_ingest_memory"] == [entries[0]]  # the run


def test_a_failed_plugin_is_its_one_entry(case, monkeypatch):
    image = case / "evidence" / "wks1.raw"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"MEM" * 1000)
    _register(case, image)

    def vol3(image_path, plugin, timeout=0):
        if plugin == "windows.netscan":
            raise RuntimeError("vol3 exited 1")
        return [{"PID": 4, "Plugin": plugin, "Image": image_path.name}]

    flushed, _, _ = _memory_run(case, image, monkeypatch, vol3=vol3)
    assert len(flushed) == 1
    netscan = [e for e in _entries(case) if e["params"].get("plugin") == "windows.netscan"]
    assert len(netscan) == 1 and _summary(netscan[0]) == "FAILED: vol3 exited 1"


def _stub_7z(tmp_path: Path, monkeypatch) -> None:
    """A stub on PATH, not 7z: it writes two samples into the -o folder."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    seven = bindir / "7z"
    seven.write_text(
        """#!/bin/sh
for a in "$@"; do case "$a" in -o*) d="${a#-o}";; esac; done
printf 'SAMPLE-ONE' > "$d/s1.raw"
printf 'SAMPLE-TWO' > "$d/s2.raw"
"""
    )
    seven.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")


def test_a_7z_s_extraction_is_a_step_and_each_sample_traces_to_it(case, tmp_path, monkeypatch):
    _stub_7z(tmp_path, monkeypatch)
    archive = case / "evidence" / "mem.7z"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"7z" + b"x" * 64)
    a_sha = _register(case, archive)
    monkeypatch.setenv("VHIR_ARCHIVE_PASSWORD", "hunter2")
    flushed, _, _ = _memory_run(case, archive, monkeypatch, plugins="windows.pslist")
    entries = _entries(case)
    (extraction,) = [e for e in entries if e["tool"] == "extract_archive"]
    assert extraction["input_registered"] == [{"path": str(archive.resolve()), "sha256": a_sha}]
    assert "hunter2" not in json.dumps(extraction)  # 7z reads it on stdin, never argv
    s2_sha = hashlib.sha256(b"SAMPLE-TWO").hexdigest()
    (s2,) = [o for o in extraction["outputs"] if o["path"].endswith("s2.raw")]
    assert s2["sha256"] == s2_sha and s2["size"] == 10
    ((aid, written_by_then, _),) = [f for f in flushed if f[2] == ["s2.raw"]]
    (step,) = [e for e in entries[:written_by_then] if e["audit_id"] == aid]
    (i,) = step["inputs"]
    assert (i["path"], i["sha256"]) == (s2["path"], s2_sha)  # the manifest's hash
    assert i["produced_by"] == extraction["audit_id"]
    assert entries.index(extraction) < entries.index(step)


def test_the_whole_7z_route_is_one_run_and_no_id_is_used_twice(case, tmp_path, monkeypatch):
    _stub_7z(tmp_path, monkeypatch)
    archive = case / "evidence" / "mem.7z"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"7z" + b"x" * 64)
    _register(case, archive)
    flushed, _, _ = _memory_run(case, archive, monkeypatch)  # 2 samples x 2 plugins
    entries = _entries(case)
    assert len(flushed) == 4 and len({aid for aid, _, _ in flushed}) == 4
    assert not [a for a, n in Counter(e["audit_id"] for e in entries).items() if n > 1]
    assert [e["tool"] for e in entries].count("idx_ingest_memory") == 1
    assert entries[0]["tool"] == "idx_ingest_memory"


def test_a_kape_zip_s_extraction_is_a_step_before_its_files_are_read(case, tmp_path, monkeypatch):
    import opensearch_mcp.containers as C
    from opensearch_mcp import ingest_cli as cli

    archive = case / "evidence" / "kape.zip"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"PK\x03\x04" + b"z" * 32)
    digest = _register(case, archive)
    work = tmp_path / "work"
    work.mkdir()
    logs = "C/Windows/System32/winevt/Logs"

    def extract(path, dest, password=None):
        (dest / logs).mkdir(parents=True)
        (dest / logs / "Security.evtx").write_bytes(b"E" * 100)
        (dest / logs / "System.evtx").write_bytes(b"S" * 100)
        (dest / "C/Windows/System32/config").mkdir(parents=True)
        (dest / "C/Windows/System32/config/SYSTEM").write_bytes(b"R" * 10)

    class Stop(Exception):
        pass

    at_ingest = []

    def ingest(hosts=None, **kw):
        at_ingest.append(_entries(case))
        raise Stop

    for name, value in (
        ("detect_container", lambda p: "archive"),
        ("cleanup_orphaned_mounts", lambda: None),
        ("extract_container", extract),
        ("is_velociraptor_collection", lambda p: False),
        ("make_ingest_tmpdir", lambda case_id: work),
        ("cleanup_tmpdir", lambda *a, **k: None),
        ("check_sudo", lambda: None),
    ):
        monkeypatch.setattr(C, name, value)
    monkeypatch.setattr(cli, "ingest", ingest)
    for name in ("_preflight_shard_capacity", "_ensure_case_active", "get_client", "_gate"):
        monkeypatch.setattr(cli, name, MagicMock())
    monkeypatch.setattr(cli, "_resolve_case_id", lambda c: "acme")
    monkeypatch.setattr(cli, "_case_dir_for", lambda c: case)
    args = argparse.Namespace(
        path=str(archive), case="acme", yes=True, hostname="HOST1", vss=False,
        all_logs=False, no_hayabusa=True, skip_triage=True,
    )  # fmt: skip
    with pytest.raises((Stop, SystemExit)):
        cli.cmd_scan(args)
    (extraction,) = [e for e in _entries(case) if e["tool"] == "extract_archive"]
    assert extraction["input_registered"] == [{"path": str(archive.resolve()), "sha256": digest}]
    made = {Path(o["path"]).name: o["sha256"] for o in extraction["outputs"]}
    assert made == {
        "Security.evtx": hashlib.sha256(b"E" * 100).hexdigest(),
        "System.evtx": hashlib.sha256(b"S" * 100).hexdigest(),
        "SYSTEM": hashlib.sha256(b"R" * 10).hexdigest(),
    }
    assert at_ingest and extraction in at_ingest[0]  # recorded before any file is read


_VR_LOGS = "uploads/auto/C%3A/Windows/System32/winevt/Logs"
_VR_FILES = {  # as Velociraptor stores them: each name URL-encoded
    f"{_VR_LOGS}/Security.evtx": b"E" * 100,
    f"{_VR_LOGS}/Microsoft-Windows-TaskScheduler%254Operational.evtx": b"T" * 100,
    "uploads/auto/C%3A/%24MFT": b"M" * 100,
    "uploads/auto/C%3A/Windows/System32/config/SYSTEM": b"R" * 10,
}
_VR_READ = {  # the names its steps read
    "uploads/auto/C:/Windows/System32/winevt/Logs/Security.evtx": b"E" * 100,
    "uploads/auto/C:/Windows/System32/winevt/Logs/"
    "Microsoft-Windows-TaskScheduler%4Operational.evtx": b"T" * 100,
    "uploads/auto/C:/$MFT": b"M" * 100,
    "uploads/auto/C:/Windows/System32/config/SYSTEM": b"R" * 10,
}


def _velociraptor_scan(case, tmp_path, monkeypatch, at_ingest, extra=None):
    """A Velociraptor ZIP through cmd_scan up to its ingest, which calls
    `at_ingest(work)` with the run's extracted files still known, then stops.
    `extra` adds files to the collection as stored."""
    import opensearch_mcp.containers as C
    from opensearch_mcp import ingest_cli as cli

    archive = case / "evidence" / "fs01.zip"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"PK\x03\x04" + b"v" * 32)
    _register(case, archive)
    work = tmp_path / "work"
    work.mkdir()

    def extract(path, dest, password=None):
        for rel, data in {**_VR_FILES, **(extra or {})}.items():
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            (dest / rel).write_bytes(data)
        ctx = {"client_info": {"hostname": "FS01", "client_id": "C.1"}}
        (dest / "collection_context.json").write_text(json.dumps(ctx))

    class Stop(Exception):
        pass

    def ingest(hosts=None, **kw):
        at_ingest(work)
        raise Stop

    for name, value in (
        ("detect_container", lambda p: "archive"),
        ("cleanup_orphaned_mounts", lambda: None),
        ("extract_container", extract),
        ("make_ingest_tmpdir", lambda case_id: work),
        ("cleanup_tmpdir", lambda *a, **k: None),
        ("check_sudo", lambda: None),
    ):
        monkeypatch.setattr(C, name, value)
    monkeypatch.setattr(cli, "ingest", ingest)
    for name in ("_preflight_shard_capacity", "_ensure_case_active", "get_client", "_gate"):
        monkeypatch.setattr(cli, name, MagicMock())
    monkeypatch.setattr(cli, "_resolve_case_id", lambda c: "acme")
    monkeypatch.setattr(cli, "_case_dir_for", lambda c: case)
    args = argparse.Namespace(
        path=str(archive), case="acme", yes=True, hostname=None, vss=False,
        all_logs=False, no_hayabusa=True, skip_triage=True,
    )  # fmt: skip
    with pytest.raises((Stop, SystemExit)):
        cli.cmd_scan(args)
    (extraction,) = [e for e in _entries(case) if e["tool"] == "extract_archive"]
    return extraction


def _graded(case, inputs) -> tuple[str, str]:
    """A step reading `inputs`, written as the run's, and its grade."""
    from sift_common import provenance as pv

    from opensearch_mcp import ingest_cli as cli
    from opensearch_mcp import ops

    aid = ops.write(cli._run_writer(), "ingest_evtx", params={}, summary="s", inputs=inputs)
    t = pv.trace_op(pv.load_case(case), aid)
    return t.grade, (t.break_ or {}).get("kind", "")


def test_a_velociraptor_zip_s_extraction_records_the_decoded_names_its_steps_read(
    case, tmp_path, monkeypatch
):
    seen = []
    extraction = _velociraptor_scan(
        case, tmp_path, monkeypatch, lambda work: seen.append(_entries(case))
    )
    work = tmp_path / "work"
    made = {os.path.relpath(o["path"], work): o["sha256"] for o in extraction["outputs"]}
    assert made == {
        **{rel: hashlib.sha256(data).hexdigest() for rel, data in _VR_READ.items()},
        "collection_context.json": _sha(work / "collection_context.json"),
    }
    assert not [p for p in made if "%3A" in p or "%24" in p or "%25" in p]
    assert sorted(extraction["params"]["renamed"]) == sorted([
        [f"{_VR_LOGS}/Microsoft-Windows-TaskScheduler%254Operational.evtx",
         f"{_VR_LOGS}/Microsoft-Windows-TaskScheduler%4Operational.evtx"],
        ["uploads/auto/C%3A/%24MFT", "uploads/auto/C%3A/$MFT"],
        ["uploads/auto/C%3A", "uploads/auto/C:"],
    ])  # fmt: skip
    assert extraction["params"]["rename_refused"] == []
    assert seen and extraction in seen[0]  # recorded before any file is read


def test_each_file_of_a_velociraptor_zip_traces_full_to_the_registered_archive(
    case, tmp_path, monkeypatch
):
    from opensearch_mcp import ops

    grades = {}

    def at_ingest(work):
        for rel in _VR_READ:
            entry, _ = ops.file_input(case, work / rel)
            grades[rel] = (entry.get("produced_by"), *_graded(case, [entry]))
        logs = work / "uploads/auto/C:/Windows/System32/winevt/Logs"
        grades["Logs/"] = (None, *_graded(case, ops.step_inputs(case, logs)[0]))

    extraction = _velociraptor_scan(case, tmp_path, monkeypatch, at_ingest)
    aid = extraction["audit_id"]
    assert grades == {
        **{rel: (aid, "FULL", "") for rel in _VR_READ},
        "Logs/": (None, "FULL", ""),
    }


def test_a_file_added_to_a_velociraptor_collection_after_extraction_stays_broken(
    case, tmp_path, monkeypatch
):
    from opensearch_mcp import ops

    grades = {}

    def at_ingest(work):
        logs = work / "uploads/auto/C:/Windows/System32/winevt/Logs"
        (logs / "Planted.evtx").write_bytes(b"not from the zip")
        grades["planted"] = _graded(case, [ops.file_input(case, logs / "Planted.evtx")[0]])
        grades["folder"] = _graded(case, ops.step_inputs(case, logs)[0])
        # the name as stored, with its extracted hash: no recorded output has that path
        old = ops.place(work / _VR_LOGS / "Security.evtx")
        old["sha256"] = hashlib.sha256(b"E" * 100).hexdigest()
        grades["stored name"] = _graded(case, [old])

    _velociraptor_scan(case, tmp_path, monkeypatch, at_ingest)
    assert grades["planted"] == ("BROKEN", "no-recorded-origin")
    assert grades["folder"] == ("BROKEN", "no-recorded-origin")
    assert grades["stored name"] == ("BROKEN", "no-recorded-origin")


def test_a_velociraptor_file_read_with_another_hash_stays_broken(case, tmp_path, monkeypatch):
    from opensearch_mcp import ops

    grades = {}

    def at_ingest(work):
        path = work / "uploads/auto/C:/Windows/System32/winevt/Logs/Security.evtx"
        for name, data in (("right hash", b"E" * 100), ("wrong hash", b"other bytes")):
            entry = ops.place(path)
            entry["sha256"] = hashlib.sha256(data).hexdigest()
            grades[name] = _graded(case, [entry])

    _velociraptor_scan(case, tmp_path, monkeypatch, at_ingest)
    assert grades["right hash"] == ("FULL", "")
    assert grades["wrong hash"][0] == "BROKEN" and grades["wrong hash"][1]


def test_a_velociraptor_zip_s_extraction_is_recorded_before_its_hostname_is_read(
    case, tmp_path, monkeypatch
):
    import opensearch_mcp.containers as C

    at_read = []
    real = C.read_velociraptor_hostname

    def read(d):
        at_read.append([e["tool"] for e in _entries(case)])
        return real(d)

    monkeypatch.setattr(C, "read_velociraptor_hostname", read)
    _velociraptor_scan(case, tmp_path, monkeypatch, lambda work: None)
    assert at_read and "extract_archive" in at_read[0]


def test_a_velociraptor_zip_whose_names_can_t_be_decoded_stops_before_any_record(
    case, tmp_path, monkeypatch
):
    import opensearch_mcp.containers as C

    def fail(d):
        raise OSError("uploads is a link")

    monkeypatch.setattr(C, "normalize_velociraptor", fail)
    read = []
    with pytest.raises(ValueError):  # no extraction entry: _velociraptor_scan finds none
        _velociraptor_scan(case, tmp_path, monkeypatch, lambda work: read.append(work))
    assert read == []
    assert not [e for e in _entries(case) if e["tool"] == "extract_archive"]


def test_a_velociraptor_name_whose_decoded_name_is_taken_is_kept_and_traces_full(
    case, tmp_path, monkeypatch
):
    from opensearch_mcp import ops

    logs = "uploads/auto/C%3A/Windows/System32/winevt/Logs"
    extra = {f"{logs}/a%20b.evtx": b"encoded", f"{logs}/a b.evtx": b"plain"}
    grades = {}

    def at_ingest(work):
        d = work / "uploads/auto/C:/Windows/System32/winevt/Logs"
        for name in ("a%20b.evtx", "a b.evtx"):
            grades[name] = (
                (d / name).read_bytes(),
                *_graded(case, [ops.file_input(case, d / name)[0]]),
            )

    extraction = _velociraptor_scan(case, tmp_path, monkeypatch, at_ingest, extra=extra)
    assert grades == {"a%20b.evtx": (b"encoded", "FULL", ""), "a b.evtx": (b"plain", "FULL", "")}
    assert extraction["params"]["rename_refused"] == [[f"{logs}/a%20b.evtx", f"{logs}/a b.evtx"]]


def test_a_memory_ingest_registers_nothing(case, monkeypatch):
    image = case / "evidence" / "wks1.raw"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"MEM" * 1000)
    _register(case, image)
    before = (case / "evidence.json").read_text()
    _, called, code = _memory_run(case, image, monkeypatch, plugins="windows.pslist")
    assert code == 0 and "evidence_register" not in called
    assert (case / "evidence.json").read_text() == before


def test_a_mount_is_recorded_with_its_points_and_each_unmount_pairs_with_one(
    case, tmp_path, monkeypatch
):
    import subprocess as sp

    import opensearch_mcp.containers as C
    from opensearch_mcp import ops

    image = case / "evidence" / "disk.raw"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"\0" * 512)
    digest = _register(case, image)
    dest = tmp_path / "mnt"

    def mount_raw(path, d, ctx):  # a stand-in: two volumes, as _mount_raw finds them
        vols = []
        for n, off in ((1, 1048576), (2, 105906176)):
            v = d / f"p{n}"
            v.mkdir(parents=True)
            ctx.add_mount(v)
            ctx.offsets[v] = off
            vols.append(v)
        return vols

    monkeypatch.setattr(C, "_mount_raw", mount_raw)
    monkeypatch.setattr(
        C.subprocess, "run", lambda cmd, **k: sp.CompletedProcess(cmd, 0, b"", b"")
    )
    ctx = C.MountContext()
    ops.set_run(AuditWriter(mcp_name="opensearch-ingest-1"), case)
    try:
        vols = C.mount_image(image, dest, ctx)
        (mount,) = [e for e in _entries(case) if "mount" in e]
        assert mount["mount"]["image"] == str(image.resolve())
        assert mount["input_registered"] == [{"path": str(image.resolve()), "sha256": digest}]
        points = mount["mount"]["points"]
        assert [(p["target"], p["offset"]) for p in points] == [
            (str(vols[0]), 1048576),
            (str(vols[1]), 105906176),
        ]
        for p in points:
            real = os.path.realpath(p["target"])
            assert p["realpath"] == real and p["st_dev"] == os.stat(real).st_dev
            assert p["mnt_id"] == ops.mnt_id(real) and isinstance(p["mnt_id"], int)
            assert "sha256" not in p  # a mount point is never hashed
        ctx.cleanup()
    finally:
        ops.set_run(None, None)
    unmounts = [e["umount"] for e in _entries(case) if "umount" in e]
    assert sorted((u["realpath"], u["mnt_id"]) for u in unmounts) == sorted(
        (p["realpath"], p["mnt_id"]) for p in points
    )
    assert not [e for e in _entries(case) if "umount" in e and "about" in e]  # paired by place


def test_each_shadow_copy_store_is_a_mount_point_with_its_store(case, tmp_path, monkeypatch):
    import opensearch_mcp.containers as C
    from opensearch_mcp import ops

    raw = tmp_path / "disk.raw"
    raw.write_bytes(b"\0" * 512)
    dest = tmp_path / "vss"

    def at(raw_path, d, ctx, offset, name):
        found = []
        for n in (1, 2):
            store = f"{name}-vss{n}" if name else f"vss{n}"  # as _mount_vss_at names them
            p = d / store
            p.mkdir(parents=True)
            found.append((store, p))
        return found, "", ""

    monkeypatch.setattr(C, "_is_ntfs", lambda path, off: True)
    monkeypatch.setattr(C, "_mount_vss_at", at)
    ctx = C.MountContext()
    ops.set_run(AuditWriter(mcp_name="opensearch-ingest-1"), case)
    try:
        C.mount_vss(raw, dest, ctx, offsets={"p2": 105906176})
    finally:
        ops.set_run(None, None)
    (mount,) = [e for e in _entries(case) if "mount" in e]
    points = mount["mount"]["points"]
    assert [(p["store"], p["offset"]) for p in points] == [
        ("vss1", 105906176),
        ("vss2", 105906176),
    ]
    for p in points:
        assert set(p) == {"target", "realpath", "st_dev", "mnt_id", "offset", "store"}


def _write_ctx(case, monkeypatch, sent):
    from opensearch_mcp import bulk

    monkeypatch.setattr(bulk.helpers, "bulk", _bulk_into(sent))
    monkeypatch.setattr(wc, "prepare_index", lambda client, index: None)
    monkeypatch.setattr(wc, "note_second_copy", lambda client, ctx, index: None)
    monkeypatch.setattr(wc, "_imported", {case})
    return wc.WriteContext(case_dir=case, c12=C12, unit="u-host1", unit_raw="HOST1")


def test_a_record_carries_the_step_open_when_it_is_written_whatever_its_parser_said(
    case, monkeypatch
):
    from opensearch_mcp.bulk import flush_bulk

    sent: list = []
    action = {"_index": f"case-{C12}-evtx-0", "_id": "r1",
              "_source": {"vhir.ingest_audit_id": "the-parser-s-own", "x": 1}}  # fmt: skip
    with wc.writing(_write_ctx(case, monkeypatch, sent)), wc.op("opensearch-ingest-1-001"):
        flush_bulk(MagicMock(), [action])
    assert sent[0]["_source"]["vhir.ingest_audit_id"] == "opensearch-ingest-1-001"


def test_a_case_record_with_no_step_open_is_refused_and_nothing_is_sent(case, monkeypatch):
    from opensearch_mcp.bulk import flush_bulk

    sent: list = []
    actions = [{"_index": f"case-{C12}-evtx-0", "_id": "r1", "_source": {"x": 1}}]
    with wc.writing(_write_ctx(case, monkeypatch, sent)), wc.op(""):  # no step open
        with pytest.raises(wc.NoWriteContext, match="no step is recorded"):
            flush_bulk(MagicMock(), actions)
    assert sent == []


def _json_stored(case, monkeypatch, f) -> list[dict]:
    """cmd_ingest_json over `f`, its unit and write context real, with a fake
    parser sending two records through the real flush_bulk; the records as
    stored."""
    from opensearch_mcp import ingest_cli
    from opensearch_mcp.bulk import flush_bulk

    sent: list = []
    _write_ctx(case, monkeypatch, sent)

    def parse(path, client, index_name, hostname, **kw):
        flush_bulk(client, [
            {"_index": index_name, "_id": f"{path.name}:{n}",
             "_source": {"row": n, "message": "café", "host.name": "RD01"}}
            for n in (1, 2)
        ])  # fmt: skip
        return 2, 0, 0, False

    for name in ("_ensure_case_active", "_preflight_shard_capacity", "_write_bg_status", "_gate"):
        monkeypatch.setattr(ingest_cli, name, MagicMock())
    monkeypatch.setattr(ingest_cli, "_load_case_host_dict", lambda c: None)
    monkeypatch.setattr(ingest_cli, "_resolve_case_id", lambda c: "acme")
    monkeypatch.setattr(ingest_cli, "_case_dir_for", lambda c: case)
    monkeypatch.setattr(ingest_cli, "get_client", MagicMock())
    monkeypatch.setattr("opensearch_mcp.parse_json.ingest_json", parse)
    args = argparse.Namespace(
        path=str(f), hostname="RD01", case=None, time_field=None, time_from=None,
        time_to=None, batch_size=1000, dry_run=False, index_suffix=None,
    )  # fmt: skip
    ingest_cli.cmd_ingest_json(args)
    return [a["_source"] for a in sent]


def test_each_record_carries_the_registered_evidence_its_run_was_given(case, monkeypatch):
    f = case / "evidence" / "json" / "events.jsonl"
    f.parent.mkdir(parents=True)
    f.write_text('{"a": 1}\n')
    digest = _register(case, f)
    stored = _json_stored(case, monkeypatch, f)
    assert len(stored) == 2
    for src in stored:
        assert src["vhir.original.path"] == str(f.resolve())
        assert src["vhir.original.sha256"] == digest


def test_a_run_given_unregistered_evidence_stamps_no_original(case, monkeypatch):
    f = case / "loose.jsonl"
    f.write_text('{"a": 1}\n')
    stored = _json_stored(case, monkeypatch, f)
    assert len(stored) == 2
    assert not [k for src in stored for k in src if k.startswith("vhir.original")]


def _spec_hash(src: dict) -> str:
    """The content hash as defined, computed here independently: the dotted
    fields, sorted, compact, UTF-8, without the hash itself, host.id,
    vhir.prev_ids, triage.*, threat_intel.* and the evtx pipeline's fields."""

    def flat(d, prefix=""):
        out = {}
        for k, v in d.items():
            if isinstance(v, dict) and v:
                out.update(flat(v, f"{prefix}{k}."))
            else:
                out[f"{prefix}{k}"] = v
        return out

    keep = {
        k: v
        for k, v in flat(src).items()
        if k not in {"vhir.content_hash", "host.id", "vhir.prev_ids",
                     "winlog.event_data._pipeline_error"}
        and not k.startswith(("triage.", "threat_intel."))
    }  # fmt: skip
    text = json.dumps(keep, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_each_record_carries_its_content_hash_over_what_is_stored(case, monkeypatch):
    f = case / "evidence" / "json" / "events.jsonl"
    f.parent.mkdir(parents=True)
    f.write_text('{"a": 1}\n')
    _register(case, f)
    for src in _json_stored(case, monkeypatch, f):
        assert src["vhir.content_hash"] == _spec_hash(src)
        renamed = {**src, "host.id": "RD01 (renamed)", "triage.verdict": "SUSPICIOUS"}
        assert _spec_hash(renamed) == src["vhir.content_hash"]  # later changes don't count


def test_a_non_object_evtx_data_goes_to_data_raw_as_the_pipeline_writes_it():
    from opensearch_mcp.parse_evtx import _normalise_data

    for data, raw in (("text", "text"), (["a", 1, None, True], "[a, 1, null, true]")):
        doc = {"winlog.event_data": {"Data": data, "User": "bob"}}
        _normalise_data(doc)
        assert doc == {"winlog.event_data": {"Data_raw": raw, "User": "bob"}}
    obj = {"winlog.event_data": {"Data": {"Name": "a"}}}
    _normalise_data(obj)
    assert obj == {
        "winlog.event_data": {"Data": {"Name": "a"}, "Data_raw": "{Name=a}"}
    }  # kept, mirrored


def test_every_template_maps_the_original_and_content_hash_as_keywords():
    from opensearch_mcp import mappings as m

    files = [m._EVTX_TEMPLATE_FILE] + [m._MAPPINGS_DIR / f for _, f in m._TEMPLATES_REGISTRY]
    assert len(files) == 16
    for path in files:
        props = m.with_host_key_fields(m._load_json(path))["template"]["mappings"]["properties"]
        for field in ("vhir.original.path", "vhir.original.sha256", "vhir.content_hash"):
            assert props[field] == {"type": "keyword"}, (path.name, field)


def test_what_evidence_says_for_the_stamped_fields_is_removed_and_replaced(case, monkeypatch):
    from opensearch_mcp.bulk import flush_bulk

    sent: list = []
    monkeypatch.setattr(wc, "REMOVED", {})  # this write's count only
    action = {"_index": f"case-{C12}-evtx-0", "_id": "r1", "_source": {
        "x": 1, "vhir.content_hash": "forged", "vhir.original.path": "/forged",
        "vhir": {"original": {"sha256": "forged"}},
    }}  # fmt: skip
    with wc.writing(_write_ctx(case, monkeypatch, sent)), wc.op("opensearch-ingest-1-001"):
        flush_bulk(MagicMock(), [action])
    src = sent[0]["_source"]
    assert "vhir" not in src and "vhir.original.path" not in src  # no run root: none stamped
    assert src["vhir.content_hash"] == _spec_hash(src) != "forged"
    assert wc.removed_note(c12=C12) == "3 reserved identity fields removed from evidence"


def test_each_existing_case_index_is_given_the_stamp_fields_as_one_step(case):
    from opensearch_mcp import mappings

    client = MagicMock()
    client.cat.indices.return_value = [
        {"index": f"case-{C12}-evtx-0"}, {"index": f"case-{C12}-json-x-0"},
    ]  # fmt: skip
    client.indices.put_mapping.side_effect = lambda index, body: (
        (_ for _ in ()).throw(RuntimeError("conflict")) if "json" in index else {}
    )
    audit = AuditWriter(mcp_name="opensearch-mcp")
    result = mappings.put_stamp_fields(client, audit, f"case-{C12}-*")
    keywords = {f: {"type": "keyword"} for f in mappings.STAMP_FIELDS}
    for call in client.indices.put_mapping.call_args_list:
        assert call.kwargs["body"] == {"properties": keywords}
    assert result["patched"] == [f"case-{C12}-evtx-0"]
    assert [f["index"] for f in result["failed"]] == [f"case-{C12}-json-x-0"]
    (step,) = [e for e in _entries(case) if e["tool"] == "put_stamp_fields"]
    assert step["params"]["indices"] == [f"case-{C12}-evtx-0"] and step["failed"]


def test_installing_the_templates_gives_existing_case_indices_the_stamp_fields():
    from opensearch_mcp import mappings

    client = MagicMock()
    client.cat.indices.return_value = [{"index": f"case-{C12}-evtx-0"}]
    result = mappings.install_all_templates(client, stamp_indices=f"case-{C12}-*")
    assert result["stamp_fields"]["patched"] == [f"case-{C12}-evtx-0"]
    bodies = [c.kwargs["body"] for c in client.indices.put_mapping.call_args_list]
    assert {"properties": {f: {"type": "keyword"} for f in mappings.STAMP_FIELDS}} in bodies


def test_each_threat_intel_entry_stamped_carries_its_enrichment_step(monkeypatch):
    from opensearch_mcp import threat_intel

    client = MagicMock()
    client.update_by_query.return_value = {"updated": 1, "version_conflicts": 0}
    results = {"8.8.8.8": {"entry": {"ioc_value": "8.8.8.8", "ioc_type": "ip",
                                     "outcome": "NO_MATCH"}, "confirmed": True}}  # fmt: skip
    origins = {"8.8.8.8": {("source.ip", "8.8.8.8")}}
    threat_intel.stamp_documents(client, "case-x-*", results, origins, op_id="opensearch-mcp-007")
    (call,) = client.update_by_query.call_args_list
    assert call.kwargs["body"]["script"]["params"]["entry"]["op_id"] == "opensearch-mcp-007"


def test_a_threat_intel_run_is_a_step_written_before_its_first_write(case, monkeypatch):
    from opensearch_mcp import threat_intel

    seen = []
    client = MagicMock()
    client.update_by_query.side_effect = lambda **kw: (
        seen.append([e["tool"] for e in _entries(case)]) or {"updated": 0}
    )
    monkeypatch.setattr("opensearch_mcp.case_scope.case_read_scope", lambda c, cl: "case-x-*")
    monkeypatch.setattr("opensearch_mcp.write_context.case_dir_for", lambda c: case)
    monkeypatch.setattr(threat_intel, "extract_unique_iocs",
                        lambda *a, **k: {"ip": {}, "hash": {}, "domain": {}})  # fmt: skip
    result = threat_intel.enrich_case(client, "acme", force=True)  # force: a legacy clear
    assert seen and seen[0] == ["enrich_intel"]  # the step, before the first write
    (ref,) = [e for e in _entries(case) if e["tool"] == "enrich_intel"]
    assert result["reference_op"] == ref["audit_id"] and ref["reference"]["source"]


def test_a_threat_intel_run_records_the_providers_that_answered_and_when(case, monkeypatch):
    from opensearch_mcp import threat_intel

    client = MagicMock()
    client.update_by_query.return_value = {"updated": 1, "version_conflicts": 0}
    monkeypatch.setattr("opensearch_mcp.case_scope.case_read_scope", lambda c, cl: "case-x-*")
    monkeypatch.setattr("opensearch_mcp.write_context.case_dir_for", lambda c: case)
    monkeypatch.setattr(threat_intel, "extract_unique_iocs",
                        lambda *a, **k: {"ip": {"8.8.8.8": {("source.ip", "8.8.8.8")}},
                                         "hash": {}, "domain": {}})  # fmt: skip
    entry = {"ioc_value": "8.8.8.8", "ioc_type": "ip", "outcome": "NO_MATCH",
             "opencti": {"outcome": "NO_MATCH"}, "misp": {"outcome": "NO_MATCH"}}  # fmt: skip
    replies = {"8.8.8.8": {"entry": entry, "confirmed": True}}
    monkeypatch.setattr(threat_intel, "batch_lookup", lambda *a, **k: replies)
    monkeypatch.setattr(threat_intel, "_removed_providers", lambda *a: ({}, False))
    monkeypatch.setattr(threat_intel, "_removed_warnings", lambda *a: [])
    with pytest.raises(threat_intel.IntelEnrichmentHalted):  # no coverage: halted, still recorded
        threat_intel.enrich_case(client, "acme")
    (ref,) = [e for e in _entries(case) if e["tool"] == "enrich_intel" and "reference" in e]
    (fact,) = [e for e in _entries(case) if e.get("about") == ref["audit_id"]]
    lookups = fact["lookups"]
    assert lookups["providers"] == ["misp", "opencti"]
    assert lookups["started"] <= lookups["finished"] and lookups["started"].endswith("+00:00")


def test_a_returned_record_names_its_enrichment_groups_and_their_steps(monkeypatch):
    from opensearch_mcp import server as srv

    hit = {"_index": "i", "_id": "d1", "_source": {
        "vhir.ingest_audit_id": "ing-1", "triage.op_id": "tri-1",
        "threat_intel.iocs": [{"ioc_value": "x", "op_id": "ti-2"}, {"ioc_value": "y"}],
    }}  # fmt: skip
    (doc,) = srv._hit_params([hit])["result_docs"]
    assert doc["enrichment"] == {"triage": "tri-1", "threat_intel": ["ti-2"]}


def test_a_step_reading_an_extracted_file_takes_the_manifest_s_hash_and_names_the_extraction(
    case, tmp_path
):
    from opensearch_mcp import ops

    archive = tmp_path / "kape.zip"
    archive.write_bytes(b"PK")
    out = tmp_path / "x"
    out.mkdir()
    (out / "Security.evtx").write_bytes(b"as extracted")
    audit = AuditWriter(mcp_name="opensearch-ingest-1")
    try:
        made = ops.extraction_step(audit, case, archive, out, ["7z", "x", str(archive)])
        (out / "Security.evtx").write_bytes(b"changed since")  # the manifest's hash stands
        entry, _reg = ops.file_input(case, out / "Security.evtx")
    finally:
        ops.reset_extracted()
    assert entry["sha256"] == hashlib.sha256(b"as extracted").hexdigest()
    assert entry["produced_by"] == made


def test_the_evtx_parser_sends_a_non_object_data_as_data_raw(monkeypatch):
    from opensearch_mcp import parse_evtx

    when = {"#attributes": {"SystemTime": "2026-10-09T01:00:00Z"}}
    event = {"Event": {"System": {"EventID": 7, "Computer": "WKS1", "TimeCreated": when},
                       "EventData": {"Data": "plain text", "User": "bob"}}}  # fmt: skip

    class Parser:
        def __init__(self, path):
            pass

        def records_json(self):
            yield {"data": json.dumps(event), "event_record_id": 1, "timestamp": "t"}

    sent = []
    monkeypatch.setattr(parse_evtx, "PyEvtxParser", Parser)
    monkeypatch.setattr(parse_evtx, "flush_bulk", lambda c, a: sent.extend(a) or (len(a), 0))
    parse_evtx.parse_and_index(Path("x.evtx"), MagicMock(), "case-x-evtx-0")
    ed = sent[0]["_source"]["winlog.event_data"]
    assert "Data" not in ed and ed["Data_raw"] == "plain text" and ed["User"] == "bob"


_TASK_XML = (
    '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
    "<RegistrationInfo><Date>2023-01-17T10:48:01Z</Date></RegistrationInfo>"
    "<Actions><Exec><Command>x</Command></Exec></Actions></Task>"
)
_DATED = {"@timestamp": "2023-01-17T10:48:01Z"}


def _custom_file(tool: str, root: Path, monkeypatch) -> tuple[Path, Path]:
    """(the artifact folder, its one file) for each parser that batches files."""
    from opensearch_mcp import parse_transcripts, parse_wer

    d = root / tool
    d.mkdir(parents=True)
    if tool == "tasks":
        f = d / "Updater"
        f.write_text(_TASK_XML)
    elif tool == "wer":
        f = d / "Report.wer"
        f.write_text("x")
        monkeypatch.setattr(parse_wer, "parse_wer_file", lambda p: dict(_DATED))
    elif tool == "ssh":
        f = d / "sshd.log"
        f.write_text("2023-01-17 10:48:01 sshd: Accepted password for bob\n")
    elif tool == "defender":
        f = d / "MPLog-20230117.log"
        f.write_text("2023-01-17T10:48:01.000Z x\n")
    else:
        f = d / "PowerShell_transcript.HOST1.txt"
        f.write_text("x")
        monkeypatch.setattr(parse_transcripts, "discover_transcripts", lambda p: [f])
        monkeypatch.setattr(parse_transcripts, "parse_transcript", lambda p, **k: dict(_DATED))
    return d, f


@pytest.mark.parametrize("why", ["unreadable", "entry not written"])
@pytest.mark.parametrize("tool", ["tasks", "wer", "ssh", "defender", "transcripts"])
def test_a_file_a_parser_couldnt_index_is_counted_and_named_in_the_status(
    case, monkeypatch, tool, why
):
    from opensearch_mcp import bulk, ops
    from opensearch_mcp.ingest import _ingest_custom_artifact
    from opensearch_mcp.results import HostResult

    root = case / "evidence" / "HOST1"
    folder, f = _custom_file(tool, root, monkeypatch)
    if why == "unreadable":

        def file_input(case_dir, path, *a, **k):
            raise PermissionError(13, "Permission denied", str(path))

        monkeypatch.setattr(ops, "file_input", file_input)
    else:
        real_write = ops.write
        monkeypatch.setattr(ops, "write", lambda audit, tool_, **kw: (
            "" if kw.get("summary") == "recorded before its records were indexed"
            else real_write(audit, tool_, **kw)))  # fmt: skip
    sent: list = []
    monkeypatch.setattr(bulk.helpers, "bulk", _bulk_into(sent))
    monkeypatch.setattr(wc, "prepare_index", lambda client, index: None)
    monkeypatch.setattr(wc, "note_second_copy", lambda client, ctx, index: None)
    monkeypatch.setattr(wc, "_imported", {case})
    monkeypatch.setattr(ingest, "_write_ingest_manifest", lambda *a, **k: None)
    monkeypatch.setattr(ingest, "_safe_count", lambda *a, **k: 0)
    monkeypatch.setattr(wc, "index_name", lambda t: f"case-{C12}-{t}-0")
    host = DiscoveredHost(hostname="HOST1", volume_root=root, system_timezone="UTC")
    ctx = wc.WriteContext(case_dir=case, c12=C12, unit="u-host1", unit_raw="HOST1")
    status = [{"hostname": "HOST1", "artifacts": [{"name": tool, "status": "pending"}]}]
    result = HostResult(hostname="HOST1")
    with wc.writing(ctx):
        _ingest_custom_artifact(
            tool, folder, MagicMock(), AuditWriter(mcp_name="opensearch-ingest-1"), "acme",
            host, 0, result, status, lambda *a, **k: None, lambda: None,
        )  # fmt: skip
    (row,) = status[0]["artifacts"]
    assert row["not_indexed"] == 1 and str(f) in row["note"]
    assert row["note"].startswith("1 file(s) not indexed")
    assert (ar := result.artifacts[-1]).skipped == 0 and str(f) in ar.note
    assert not sent
    if why == "unreadable":
        assert "couldn't be read" in row["note"]
        (failed,) = [e for e in _entries(case) if _summary(e).startswith("FAILED")]
        assert failed["params"]["file"] == str(f)
    else:
        assert ops.NO_ENTRY in row["note"]


def test_a_file_s_step_reads_the_run_s_own_registry_when_another_case_is_active(
    case, tmp_path, monkeypatch
):
    from opensearch_mcp import ingest_cli

    other = tmp_path / "other"
    (other / "audit").mkdir(parents=True)
    (other / "CASE.yaml").write_text("case_id: other\n")
    (other / "evidence.json").write_text(json.dumps({"files": []}))
    folder = case / "evidence" / "json"
    folder.mkdir(parents=True)
    f = folder / "events.jsonl"
    f.write_text('{"a": 1}\n')
    digest = _register(case, f)
    monkeypatch.setenv("VHIR_CASE_DIR", str(other))  # another case is active
    for name in ("_ensure_case_active", "_preflight_shard_capacity", "_write_bg_status"):
        monkeypatch.setattr(ingest_cli, name, MagicMock())
    monkeypatch.setattr(ingest_cli, "_load_case_host_dict", lambda c: None)
    monkeypatch.setattr(ingest_cli, "_resolve_case_id", lambda c: "acme")
    monkeypatch.setattr(ingest_cli, "_case_dir_for", lambda c: case)
    monkeypatch.setattr(ingest_cli, "get_client", MagicMock())
    monkeypatch.setattr(ingest_cli, "_open_unit", MagicMock())
    monkeypatch.setattr("opensearch_mcp.parse_json.ingest_json", lambda *a, **k: (1, 0, 0, False))
    monkeypatch.setattr("opensearch_mcp.write_context.index_name", lambda t: f"case-{C12}-{t}-0")
    args = argparse.Namespace(
        path=str(f), hostname="RD01", case="acme", time_field=None, time_from=None,
        time_to=None, batch_size=1000, dry_run=False, index_suffix=None,
    )  # fmt: skip
    ingest_cli.cmd_ingest_json(args)
    (step,) = _steps(case, "ingest_json")
    assert step["input_registered"] == [{"path": str(f.resolve()), "sha256": digest}]


def test_a_wer_file_that_cant_be_read_is_named_not_skipped(case, monkeypatch):
    from opensearch_mcp import bulk, parse_wer
    from opensearch_mcp.ingest import _ingest_custom_artifact
    from opensearch_mcp.results import HostResult

    root = case / "evidence" / "HOST1"
    folder, f = _custom_file("wer", root, monkeypatch)

    def unreadable(path):
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(parse_wer, "parse_wer_file", unreadable)
    monkeypatch.setattr(bulk.helpers, "bulk", _bulk_into([]))
    monkeypatch.setattr(wc, "prepare_index", lambda client, index: None)
    monkeypatch.setattr(wc, "note_second_copy", lambda client, ctx, index: None)
    monkeypatch.setattr(wc, "_imported", {case})
    monkeypatch.setattr(ingest, "_write_ingest_manifest", lambda *a, **k: None)
    monkeypatch.setattr(ingest, "_safe_count", lambda *a, **k: 0)
    monkeypatch.setattr(wc, "index_name", lambda t: f"case-{C12}-{t}-0")
    host = DiscoveredHost(hostname="HOST1", volume_root=root, system_timezone="UTC")
    ctx = wc.WriteContext(case_dir=case, c12=C12, unit="u-host1", unit_raw="HOST1")
    status = [{"hostname": "HOST1", "artifacts": [{"name": "wer", "status": "pending"}]}]
    result = HostResult(hostname="HOST1")
    with wc.writing(ctx):
        _ingest_custom_artifact(
            "wer", folder, MagicMock(), AuditWriter(mcp_name="opensearch-ingest-1"), "acme",
            host, 0, result, status, lambda *a, **k: None, lambda: None,
        )  # fmt: skip
    (row,) = status[0]["artifacts"]
    assert row["not_indexed"] == 1 and str(f) in row["note"]
    assert "couldn't be read" in row["note"] and result.artifacts[-1].skipped == 0


def _folder_stored(case, monkeypatch, folder) -> list[dict]:
    """cmd_ingest_json over `folder`, as _json_stored, with each file's records
    saying which file they came from; the records as stored."""
    from opensearch_mcp import ingest_cli
    from opensearch_mcp.bulk import flush_bulk

    sent: list = []
    _write_ctx(case, monkeypatch, sent)

    def parse(path, client, index_name, hostname, **kw):
        flush_bulk(client, [
            {"_index": index_name, "_id": f"{path.name}:1",
             "_source": {"message": f"event from {path.stem}", "host.name": "RD01"}}
        ])  # fmt: skip
        return 1, 0, 0, False

    for name in ("_ensure_case_active", "_preflight_shard_capacity", "_write_bg_status", "_gate"):
        monkeypatch.setattr(ingest_cli, name, MagicMock())
    monkeypatch.setattr(ingest_cli, "_load_case_host_dict", lambda c: None)
    monkeypatch.setattr(ingest_cli, "_resolve_case_id", lambda c: "acme")
    monkeypatch.setattr(ingest_cli, "_case_dir_for", lambda c: case)
    monkeypatch.setattr(ingest_cli, "get_client", MagicMock())
    monkeypatch.setattr("opensearch_mcp.parse_json.ingest_json", parse)
    args = argparse.Namespace(
        path=str(folder), hostname="RD01", case=None, time_field=None, time_from=None,
        time_to=None, batch_size=1000, dry_run=False, index_suffix=None,
    )  # fmt: skip
    ingest_cli.cmd_ingest_json(args)
    return [a["_source"] for a in sent]


def _grade(case, src: dict, quote: str):
    """A query that returned `src`, recorded as idx_search records it, then the
    finding's grade for `quote` from that query (sift-common's grader)."""
    from sift_common import provenance as pv

    aid = "opensearch-examiner-20261010-01m4kfqv0000000000000000aa"
    resp = case / "extractions" / aid / "response.json"
    resp.parent.mkdir(parents=True)
    hit = {"_index": f"case-{C12}-json-x-0", "_id": "d1", **src}
    resp.write_text(json.dumps({"results": [hit], "audit_id": aid}))
    doc = {"_index": hit["_index"], "_id": hit["_id"],
           "ingest_audit_id": src["vhir.ingest_audit_id"],
           "content_hash": src["vhir.content_hash"],
           "original_sha256": src.get("vhir.original.sha256", "")}  # fmt: skip
    entry = {"audit_id": aid, "ts": "2026-10-10T18:00:00Z", "case_id": "acme",
             "examiner": "examiner", "tool": "idx_search",
             "params": {"query": "x", "result_docs": [doc],
                        "result_ingests": [doc["ingest_audit_id"]]},
             "response": {"path": str(resp), "sha256": _sha(resp)}}  # fmt: skip
    with open(case / "audit" / "opensearch-mcp.jsonl", "a") as f:
        f.write(json.dumps(entry) + "\n")
    return pv.trace_artifact(pv.load_case(case), aid, quote)


def test_a_folder_of_separately_registered_files_stamps_no_original_and_traces_each(
    case, monkeypatch
):
    """One ingest of a folder holding two registered files has two roots: no
    record is stamped with both. Each record still traces to its own file."""
    folder = case / "evidence" / "pair"
    folder.mkdir(parents=True)
    dev = folder / "dev01.jsonl"
    dev.write_text('{"a": 1}\n')
    wks = folder / "wkstn05.jsonl"
    wks.write_text('{"b": 2}\n')
    dev_sha = _register(case, dev)
    _register(case, wks)
    stored = _folder_stored(case, monkeypatch, folder)
    assert len(stored) == 2
    assert not [k for src in stored for k in src if k.startswith("vhir.original")]
    (src,) = [s for s in stored if s["message"] == "event from dev01"]
    t = _grade(case, src, "event from dev01")
    assert t.grade == "FULL", (t.grade, t.reason)
    assert [r["sha256"] for r in t.roots] == [dev_sha]


def test_a_single_root_run_still_stamps_its_original(case, monkeypatch):
    folder = case / "evidence" / "one"
    folder.mkdir(parents=True)
    dev = folder / "dev01.jsonl"
    dev.write_text('{"a": 1}\n')
    dev_sha = _register(case, dev)
    stored = _folder_stored(case, monkeypatch, folder)
    assert [s["vhir.original.sha256"] for s in stored] == [dev_sha]
    t = _grade(case, stored[0], "event from dev01")
    assert t.grade == "FULL", (t.grade, t.reason)
