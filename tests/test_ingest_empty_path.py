"""An ingest given an empty or blank input path reads nothing.

Path("") is the current folder, so an empty path names no evidence: both
command lines refuse it as they parse, the MCP tools refuse it before the
path is joined to the case or checked, and a worker handed one is refused by
the evidence gate before any step, as any input that doesn't trace is.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from opensearch_mcp import ingest_cli, server, vhir_plugin

BLANK = ["", "   "]
IDS = ["empty", "blank"]
RUN = "the run, recorded before any of its steps"

# each ingest command of `opensearch-ingest`, its argv ({p}: the path) and its function
MAIN = {
    "scan": (["scan", "{p}"], "cmd_scan"),
    "csv": (["csv", "evtxecmd", "{p}", "--hostname", "h"], "cmd_csv"),
    "memory": (["memory", "{p}"], "cmd_ingest_memory"),
    "json": (["json", "{p}", "--hostname", "h"], "cmd_ingest_json"),
    "delimited": (["delimited", "{p}"], "cmd_ingest_delimited"),
    "accesslog": (["accesslog", "{p}", "--hostname", "h"], "cmd_ingest_accesslog"),
}

# each ingest command `vhir` takes from the plugin, and its argv
PLUGIN = {
    "ingest": ["ingest", "{p}"],
    "ingest-memory": ["ingest-memory", "{p}"],
    "ingest-json": ["ingest-json", "{p}", "--hostname", "h"],
    "ingest-delimited": ["ingest-delimited", "{p}"],
    "ingest-accesslog": ["ingest-accesslog", "{p}", "--hostname", "h"],
}


def _argv(template: list[str], path: str) -> list[str]:
    return [path if a == "{p}" else a for a in template]


@pytest.mark.parametrize("blank", BLANK, ids=IDS)
@pytest.mark.parametrize("command", list(MAIN))
def test_the_ingest_command_line_refuses_an_empty_or_blank_path(
    monkeypatch, capsys, command, blank
):
    template, func = MAIN[command]
    ran: list = []
    monkeypatch.setattr(ingest_cli, func, lambda args, *a, **k: ran.append(args))
    monkeypatch.setattr(ingest_cli, "_install_terminal_status_guards", lambda: None)
    monkeypatch.setattr("sys.argv", ["opensearch-ingest", *_argv(template, blank)])
    with pytest.raises(SystemExit) as exit_:
        ingest_cli.main()
    assert exit_.value.code == 2 and ran == []
    assert "empty or blank" in capsys.readouterr().err


@pytest.mark.parametrize("blank", BLANK, ids=IDS)
@pytest.mark.parametrize("command", list(PLUGIN))
def test_the_vhir_ingest_commands_refuse_an_empty_or_blank_path(capsys, command, blank):
    parser = argparse.ArgumentParser()
    vhir_plugin.register(parser.add_subparsers(dest="cmd"), set())
    with pytest.raises(SystemExit) as exit_:
        parser.parse_args(_argv(PLUGIN[command], blank))
    assert exit_.value.code == 2
    assert "empty or blank" in capsys.readouterr().err


@pytest.mark.parametrize("blank", BLANK, ids=IDS)
def test_path_validation_refuses_an_empty_or_blank_path(blank):
    err = server._validate_path(blank)
    assert err and "empty or blank" in err, err


@pytest.mark.parametrize("blank", BLANK, ids=IDS)
def test_an_empty_or_blank_path_is_refused_before_it_is_read_in_the_case(tmp_path, blank):
    path, err = server._case_path(blank, ("acme", tmp_path))
    assert err and "empty or blank" in err, (path, err)


@pytest.fixture
def case(tmp_path, monkeypatch):
    d = tmp_path / "acme"
    (d / "audit").mkdir(parents=True)
    (d / "evidence").mkdir()
    (d / "CASE.yaml").write_text("case_id: acme\ncase_uuid: 0123456789abcdef0123456789abcdef\n")
    (d / "evidence.json").write_text(json.dumps({"files": []}))
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for name in ("_ensure_case_active", "_preflight_shard_capacity", "_write_bg_status"):
        monkeypatch.setattr(ingest_cli, name, MagicMock())
    monkeypatch.setattr(ingest_cli, "_load_case_host_dict", lambda c: None)
    monkeypatch.setattr(ingest_cli, "_resolve_case_id", lambda c: "acme")
    monkeypatch.setattr(ingest_cli, "_case_dir_for", lambda c: d)
    monkeypatch.setattr(ingest_cli, "get_client", MagicMock())
    monkeypatch.setattr(ingest_cli, "_open_unit", MagicMock())
    monkeypatch.setattr("opensearch_mcp.write_context.index_name", lambda t: f"case-x-{t}-0")
    return d


def _entries(case: Path) -> list[dict]:
    out = []
    for f in sorted((case / "audit").glob("*.jsonl")):
        out += [json.loads(line) for line in f.read_text().splitlines() if line.strip()]
    return out


def _summary(e: dict) -> str:
    s = e.get("result_summary")
    return s.get("value", "") if isinstance(s, dict) else str(s or "")


@pytest.mark.evidence_gate
@pytest.mark.parametrize("blank", BLANK, ids=IDS)
def test_a_worker_given_an_empty_or_blank_input_is_refused_by_the_gate_before_any_step(
    case, tmp_path, monkeypatch, capsys, blank
):
    outcome, parsed, refusal = _refused_worker(case, tmp_path, monkeypatch, blank)
    assert outcome == 2 and parsed == [], (outcome, parsed)
    assert refusal["refused"]["path"] == blank
    assert "empty or blank" in refusal["refused"]["reason"]
    assert "not ingested" in capsys.readouterr().err


@pytest.mark.evidence_gate
@pytest.mark.parametrize("blank", BLANK, ids=IDS)
def test_the_refusal_records_an_empty_or_blank_input_as_given_never_resolved(
    case, tmp_path, monkeypatch, blank
):
    _, _, refusal = _refused_worker(case, tmp_path, monkeypatch, blank)
    # Path("") resolves to the worker's cwd, which is not the input
    assert refusal["inputs"] == [{"path": blank}], refusal["inputs"]


def _refused_worker(case, tmp_path, monkeypatch, blank: str) -> tuple[object, list, dict]:
    """cmd_ingest_json given `blank`: (its outcome, the files parsed, its one
    refusal entry), asserting no run entry and exactly one refusal."""
    here = tmp_path / "cwd"  # what Path("") would read
    here.mkdir()
    (here / "events.jsonl").write_text('{"a": 1}\n')
    monkeypatch.chdir(here)
    parsed: list[str] = []
    monkeypatch.setattr(
        "opensearch_mcp.parse_json.ingest_json",
        lambda path, *a, **k: parsed.append(Path(path).name) or (1, 0, 0, False),
    )
    args = argparse.Namespace(
        path=blank, hostname="RD01", case=None, time_field=None, time_from=None,
        time_to=None, batch_size=1000, dry_run=False, index_suffix=None,
    )  # fmt: skip
    try:
        ingest_cli.cmd_ingest_json(args)
        outcome: object = 0
    except SystemExit as e:
        outcome = e.code
    except Exception as e:  # the outcome, asserted by the caller
        outcome = repr(e)
    entries = _entries(case)
    assert [e for e in entries if _summary(e) == RUN] == []  # no run: no step
    refusals = [e for e in entries if _summary(e).startswith("REFUSED")]
    assert len(refusals) == 1, refusals
    return outcome, parsed, refusals[0]
