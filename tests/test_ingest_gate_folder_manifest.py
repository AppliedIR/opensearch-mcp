"""The evidence gate takes a registered folder only by the manifest its
registration recorded.

A folder row names its manifest (manifest_path, in the case folder) and that
file's SHA-256 (manifest_sha256). The gate refuses the folder, and anything in
it, when the hash is missing or empty, when the manifest is lost or can't be
read as a regular file, or when its bytes no longer have that hash: the check
sift_common provenance makes before it reads a folder's members. A row as
evidence_register writes it is taken. Members aren't checked at the gate.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from opensearch_mcp import ops

pytestmark = pytest.mark.evidence_gate  # the real gate, refusing

MANIFEST = "evidence-manifests/1.json"


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "acme"
    (d / "audit").mkdir(parents=True)
    (d / "evidence").mkdir()
    (d / "evidence.json").write_text(json.dumps({"files": []}))
    return d


def _registered(case: Path, **change) -> tuple[Path, dict]:
    """A folder registered as evidence_register writes it: its manifest at
    evidence-manifests/1.json, the row holding the SHA-256 of those exact
    bytes; `change` then edits the row."""
    folder = case / "evidence" / "kape"
    folder.mkdir()
    member = folder / "part1.csv"
    member.write_text("a,b\n1,2\n")
    rows = [{"path": "evidence/kape/part1.csv",
             "sha256": hashlib.sha256(member.read_bytes()).hexdigest()}]  # fmt: skip
    data = json.dumps({"folder": str(folder.resolve()), "files": rows}).encode()
    (case / MANIFEST).parent.mkdir()
    (case / MANIFEST).write_bytes(data)
    row = {"kind": "folder", "path": str(folder.resolve()), "manifest_path": MANIFEST,
           "manifest_sha256": hashlib.sha256(data).hexdigest(), "file_count": 1}  # fmt: skip
    for key, value in change.items():
        if value is None:
            row.pop(key)
        else:
            row[key] = value
    (case / "evidence.json").write_text(json.dumps({"files": [row]}))
    return folder, row


def test_a_folder_registered_as_evidence_register_writes_it_is_taken(case):
    folder, row = _registered(case)
    for given in (folder, folder / "part1.csv"):
        roots, taken = ops.gate(case, str(given))
        assert roots == [{"path": row["path"], "sha256": row["manifest_sha256"]}], given
        assert taken["path"] == row["path"]


@pytest.mark.parametrize("member", [False, True], ids=["the folder", "a file in it"])
def test_a_manifest_changed_since_registration_is_refused(case, member):
    folder, _ = _registered(case)
    (case / MANIFEST).write_text('{"folder": "elsewhere", "files": []}')
    with pytest.raises(ops.Refused) as refused:
        ops.gate(case, str(folder / "part1.csv" if member else folder))
    assert "doesn't match" in refused.value.why and refused.value.fix, refused.value.why


@pytest.mark.parametrize("sha", ["", None], ids=["empty", "missing"])
def test_a_folder_row_with_no_manifest_hash_is_refused(case, sha):
    folder, _ = _registered(case, manifest_sha256=sha)
    with pytest.raises(ops.Refused) as refused:
        ops.gate(case, str(folder))
    assert "no hash recorded" in refused.value.why and refused.value.fix, refused.value.why


@pytest.mark.parametrize("how", ["deleted", "a folder", "no manifest_path"])
def test_a_lost_or_unreadable_manifest_is_refused(case, how):
    folder, _ = _registered(case, **({"manifest_path": None} if how == "no manifest_path" else {}))
    if how == "deleted":
        (case / MANIFEST).unlink()
    elif how == "a folder":  # not a regular file: refused unread
        (case / MANIFEST).unlink()
        (case / MANIFEST).mkdir()
    with pytest.raises(ops.Refused) as refused:
        ops.gate(case, str(folder))
    assert "lost or unreadable" in refused.value.why and refused.value.fix, refused.value.why
