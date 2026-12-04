"""The evidence gate takes a registry row only as the kind of thing it names.

A folder row is a folder on disk and a file row a file: a folder row whose
path is a file, or a file row whose path is a folder, is refused before
anything of it is read. Rows of the matching kind are taken as before.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from opensearch_mcp import ops

pytestmark = pytest.mark.evidence_gate  # the real gate, refusing

MANIFEST = "1" * 64


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "acme"
    (d / "audit").mkdir(parents=True)
    (d / "evidence").mkdir()
    (d / "evidence.json").write_text(json.dumps({"files": []}))
    return d


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _rows(case: Path, *rows: dict) -> None:
    (case / "evidence.json").write_text(json.dumps({"files": list(rows)}))


def _file_row(path: Path) -> dict:
    return {"path": str(path.resolve()), "sha256": _sha(path)}


def _folder_row(path: Path) -> dict:
    return {"path": str(path.resolve()), "kind": "folder", "manifest_sha256": MANIFEST}


def test_a_folder_row_whose_path_is_a_file_is_refused(case):
    f = case / "evidence" / "events.jsonl"
    f.write_text('{"a": 1}\n')
    _rows(case, _folder_row(f))
    with pytest.raises(ops.Refused) as refused:
        ops.gate(case, str(f))
    assert "folder" in refused.value.why and refused.value.fix, refused.value.why


def test_a_file_row_whose_path_is_a_folder_is_refused(case):
    d = case / "evidence" / "logs"
    d.mkdir()
    member = d / "events.jsonl"
    member.write_text('{"a": 1}\n')
    # the folder named by a file row, its one member registered as a file too:
    # nothing but the folder's row stands between it and the gate
    _rows(case, {"path": str(d.resolve()), "sha256": "2" * 64}, _file_row(member))
    with pytest.raises(ops.Refused) as refused:
        ops.gate(case, str(d))
    assert "file" in refused.value.why and refused.value.fix, refused.value.why


def test_a_folder_row_whose_path_is_a_folder_is_taken(case):
    d = case / "evidence" / "triage"
    d.mkdir()
    (d / "events.jsonl").write_text('{"a": 1}\n')
    # its manifest as evidence_register writes it, the row holding its hash
    manifest = case / "evidence-manifests" / "1.json"
    manifest.parent.mkdir()
    manifest.write_text(json.dumps({"folder": str(d.resolve()), "files": []}))
    row = {**_folder_row(d), "manifest_path": "evidence-manifests/1.json",
           "manifest_sha256": _sha(manifest)}  # fmt: skip
    _rows(case, row)
    roots, folder = ops.gate(case, str(d))
    assert roots == [{"path": str(d.resolve()), "sha256": _sha(manifest)}]
    assert folder["path"] == str(d.resolve())


def test_a_file_row_whose_path_is_a_file_is_taken(case):
    f = case / "evidence" / "events.jsonl"
    f.write_text('{"a": 1}\n')
    row = _file_row(f)
    _rows(case, row)
    roots, folder = ops.gate(case, str(f))
    assert roots == [{"path": row["path"], "sha256": row["sha256"]}] and folder == {}
