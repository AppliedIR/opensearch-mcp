"""idx_ingest's refusal of a loose .evtx file, or of a folder of them with no
hostname, says how to pass event logs so they are taken."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

import opensearch_mcp.server as srv
from opensearch_mcp.server import idx_ingest

EVTX_HEADER = b"ElfFile\x00" + b"\x00" * 4088


@pytest.fixture
def case_home(tmp_path, monkeypatch):
    """An active case under a fake home, and no OpenSearch."""
    (tmp_path / ".vhir").mkdir()
    (tmp_path / ".vhir" / "active_case").write_text("TEST-CASE\n")
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    monkeypatch.setattr(srv, "_get_active_case", lambda: "testcase")
    client = MagicMock()
    client.count.side_effect = Exception("no index")
    with patch("opensearch_mcp.server.get_client", return_value=client):
        yield tmp_path


def _evtx_folder(root):
    logs = root / "evidence" / "logs"
    logs.mkdir(parents=True)
    for name in ("Security.evtx", "System.evtx"):
        (logs / name).write_bytes(EVTX_HEADER)
    return logs


def _names_the_other_layouts(text):
    for word in ("triage package", "mounted volume", "E01", "VHDX", "7z"):
        assert word in text, word


def test_a_loose_evtx_file_is_told_to_pass_its_folder_with_a_hostname(case_home):
    f = _evtx_folder(case_home) / "Security.evtx"
    resp = idx_ingest(path=str(f))
    assert "Not a directory or supported container" in resp["error"]
    hint = resp.get("suggestion", "")
    assert "folder of its own" in hint
    assert "hostname" in hint
    _names_the_other_layouts(hint)


def test_a_folder_of_evtx_files_is_told_to_set_hostname(case_home):
    logs = _evtx_folder(case_home)
    resp = idx_ingest(path=str(logs))
    assert "No Windows, Linux or macOS artifacts found" in resp["error"]
    hint = resp.get("suggestion", "")
    assert "folder of .evtx files" in hint
    assert "hostname" in hint
    _names_the_other_layouts(hint)


def test_the_route_the_hint_names_is_taken(case_home):
    """The same folder, with hostname set, is previewed as that host's logs."""
    logs = _evtx_folder(case_home)
    resp = idx_ingest(path=str(logs), hostname="WKS01")
    assert resp.get("status") == "preview", resp
    assert [h["hostname"] for h in resp["hosts"]] == ["WKS01"]


def test_a_file_that_isnt_evtx_gets_no_event_log_hint(case_home):
    f = case_home / "notes.txt"
    f.write_text("x")
    resp = idx_ingest(path=str(f))
    assert "Not a directory or supported container" in resp["error"]
    assert "suggestion" not in resp


def test_an_empty_folder_gets_no_event_log_hint(case_home):
    empty = case_home / "evidence" / "empty"
    empty.mkdir(parents=True)
    resp = idx_ingest(path=str(empty))
    assert "No Windows, Linux or macOS artifacts found" in resp["error"]
    assert "suggestion" not in resp
