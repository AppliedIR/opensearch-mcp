"""Ingest reads only what traces FULL to the case's registered evidence.

Before anything of an input is read, its trace is taken: a registered file or
folder, or a recorded output whose producing operation traces FULL (its hash
still pending on that operation's job while the file is the output recorded).
Anything else (a file nothing recorded, one made by a declared action, a
recorded output changed since) is refused: the worker exits nonzero, names
the file and the fix in a refusal entry, and nothing is parsed or sent. A run
records the roots its input traces to. Inside a registered folder only the
files its manifest lists are read. The audit writer and the resolver are the
real ones; parsers and OpenSearch are fakes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from sift_common.audit import AuditWriter

from opensearch_mcp import ingest_cli, ops

pytestmark = pytest.mark.evidence_gate

UUID = "0123456789abcdef0123456789abcdef"
RUN = "the run, recorded before any of its steps"
REMEDY = (
    "re-make it with run_command from registered evidence or a recorded output, writing to a"
    " relative path. A script you wrote is an input too, and it has no recorded origin."
    " Register it as evidence only if the examiner supplied it"
)


def _sha(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def _entries(case: Path) -> list[dict]:
    out = []
    for f in sorted((case / "audit").glob("*.jsonl")):
        out += [json.loads(line) for line in f.read_text().splitlines() if line.strip()]
    return out


def _summary(e: dict) -> str:
    s = e.get("result_summary")
    return s.get("value", "") if isinstance(s, dict) else str(s or "")


def _runs(case: Path, tool: str) -> list[dict]:
    return [e for e in _entries(case) if e["tool"] == tool and _summary(e) == RUN]


def _refusals(case: Path) -> list[dict]:
    return [e for e in _entries(case) if _summary(e).startswith("REFUSED")]


@pytest.fixture
def case(tmp_path, monkeypatch):
    d = tmp_path / "acme"
    (d / "audit").mkdir(parents=True)
    (d / "evidence").mkdir()
    (d / "extractions").mkdir()
    (d / "CASE.yaml").write_text(f"case_id: acme\ncase_uuid: {UUID}\n")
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


def _register(case: Path, path: Path) -> dict:
    reg = json.loads((case / "evidence.json").read_text())
    row = {"path": str(path.resolve()), "sha256": _sha(path)}
    reg["files"].append(row)
    (case / "evidence.json").write_text(json.dumps(reg))
    return row


def _json(monkeypatch, f: Path) -> tuple[int, list[str]]:
    """cmd_ingest_json over `f`: (exit code, the files parsed)."""
    parsed: list[str] = []
    monkeypatch.setattr(
        "opensearch_mcp.parse_json.ingest_json",
        lambda path, *a, **k: parsed.append(Path(path).name) or (1, 0, 0, False),
    )
    args = argparse.Namespace(
        path=str(f), hostname="RD01", case=None, time_field=None, time_from=None,
        time_to=None, batch_size=1000, dry_run=False, index_suffix=None,
    )  # fmt: skip
    try:
        ingest_cli.cmd_ingest_json(args)
    except SystemExit as e:
        return int(e.code or 0), parsed
    return 0, parsed


def _delimited(monkeypatch, path: Path) -> tuple[int, list[str]]:
    """cmd_ingest_delimited over a file or folder: (exit code, the files parsed)."""
    parsed: list[str] = []
    monkeypatch.setattr(
        "opensearch_mcp.parse_delimited.ingest_delimited",
        lambda f, *a, **k: parsed.append(Path(f).name) or (1, 0, 0, False),
    )
    args = argparse.Namespace(
        path=str(path), hostname="RD01", recursive=False, auto_hosts="", case=None,
        time_field=None, delimiter=None, format=None, time_from=None, time_to=None,
        batch_size=1000, dry_run=False, index_suffix=None,
    )  # fmt: skip
    try:
        ingest_cli.cmd_ingest_delimited(args)
    except SystemExit as e:
        return int(e.code or 0), parsed
    return 0, parsed


def _output(path: Path, sha: str) -> dict:
    """An output record as file_place.output_records writes it."""
    st = path.stat()
    return {**ops.place(path), "sha256": sha, "size": st.st_size, "st_ino": st.st_ino,
            "mtime_ns": st.st_mtime_ns}  # fmt: skip


def _made(case: Path, tool: str, source: Path, made: Path, sha: str, **extra) -> None:
    """An operation that read the registered `source` and wrote `made`."""
    AuditWriter("sift-mcp", audit_dir=str(case / "audit")).log(
        tool=tool,
        params={"command": f"EvtxECmd -f {source} --csv {made.parent}"},
        result_summary={"exit_code": 0, "output_files": [str(made)]},
        extra={"inputs": [ops.place(source)],
               "input_registered": [{"path": str(source.resolve()), "sha256": _sha(source)}],
               "outputs": [_output(made, sha)], **extra},
    )  # fmt: skip


def test_a_file_nothing_registered_or_recorded_is_refused_before_it_is_read(
    case, monkeypatch, capsys
):
    f = case / "loose" / "events.jsonl"
    f.parent.mkdir()
    f.write_text('{"a": 1}\n')
    hashed: list = []
    monkeypatch.setattr(ops, "sha256_file", lambda p: hashed.append(p) or "0" * 64)
    code, parsed = _json(monkeypatch, f)
    assert code != 0 and parsed == [] and hashed == []  # refused unhashed
    assert _runs(case, "idx_ingest_json") == []  # no run: nothing of it was read
    (refusal,) = _refusals(case)
    assert refusal["refused"]["path"] == str(f.resolve()) and refusal["refused"]["fix"]
    assert "sha256" not in refusal["inputs"][0]
    err = capsys.readouterr().err
    assert "not ingested" in err and refusal["refused"]["fix"] in err


def test_a_registered_file_is_ingested_and_an_unrecorded_copy_beside_it_is_not(case, monkeypatch):
    f = case / "evidence" / "events.jsonl"
    f.write_text('{"a": 1}\n')
    reg = _register(case, f)
    copy = case / "evidence" / "events-copy.jsonl"
    copy.write_bytes(f.read_bytes())
    assert _json(monkeypatch, f) == (0, ["events.jsonl"])
    (run,) = _runs(case, "idx_ingest_json")
    assert run["roots"] == [reg]
    code, parsed = _json(monkeypatch, copy)
    assert code != 0 and parsed == []
    assert [r["refused"]["path"] for r in _refusals(case)] == [str(copy.resolve())]


def test_an_original_registered_where_it_lies_outside_the_case_is_ingested_in_place(
    case, tmp_path, monkeypatch
):
    srv = tmp_path / "srv" / "rd01"
    srv.mkdir(parents=True)
    original = srv / "events.jsonl"
    original.write_text('{"a": 1}\n')
    reg = _register(case, original)
    (srv / "notes.jsonl").write_text('{"b": 2}\n')  # beside it, never registered
    assert _json(monkeypatch, original) == (0, ["events.jsonl"])
    (run,) = _runs(case, "idx_ingest_json")
    assert run["roots"] == [reg] and run["inputs"][0]["realpath"] == str(original.resolve())
    assert not (case / "evidence" / "events.jsonl").exists()  # read where it lies
    code, parsed = _json(monkeypatch, srv / "notes.jsonl")
    assert code != 0 and parsed == []


def test_a_folder_of_files_nothing_recorded_is_refused_whole(case, monkeypatch):
    folder = case / "extractions" / "op-unknown"
    folder.mkdir()
    (folder / "a.csv").write_text("x,y\n1,2\n")
    (folder / "b.csv").write_text("x,y\n3,4\n")
    code, parsed = _delimited(monkeypatch, folder)
    assert code != 0 and parsed == []
    assert _runs(case, "idx_ingest_delimited") == []


def test_one_unrecorded_file_refuses_its_whole_folder(case, monkeypatch):
    """Partial should not be possible: a folder is read whole or not at all."""
    folder = case / "evidence" / "csvs"
    folder.mkdir()
    (folder / "a.csv").write_text("x,y\n1,2\n")
    _register(case, folder / "a.csv")
    (folder / "b.csv").write_text("x,y\n3,4\n")
    code, parsed = _delimited(monkeypatch, folder)
    assert code != 0 and parsed == []
    assert [r["refused"]["path"] for r in _refusals(case)] == [str((folder / "b.csv").resolve())]


def test_an_output_whose_hash_is_pending_is_ingested_by_its_producing_operation(
    case, tmp_path, monkeypatch
):
    image = tmp_path / "srv" / "host.E01"
    image.parent.mkdir()
    image.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + b"q" * 64)
    reg = _register(case, image)
    csv = case / "extractions" / "rc-1" / "out.csv"
    csv.parent.mkdir()
    csv.write_text("x,y\n1,2\n")
    _made(case, "run_command", image, csv, "pending:hash-00000000000000c1")
    assert _delimited(monkeypatch, csv) == (0, ["out.csv"])
    (run,) = _runs(case, "idx_ingest_delimited")
    assert run["roots"] == [reg]


def test_a_recorded_output_changed_since_is_refused(case, tmp_path, monkeypatch):
    image = tmp_path / "srv" / "host.E01"
    image.parent.mkdir()
    image.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + b"q" * 64)
    _register(case, image)
    csv = case / "extractions" / "rc-1" / "out.csv"
    csv.parent.mkdir()
    csv.write_text("x,y\n1,2\n")
    _made(case, "run_command", image, csv, "pending:hash-00000000000000c2")
    csv.write_text("x,y\n1,2\n9,9\n")  # rewritten after the operation recorded it
    code, parsed = _delimited(monkeypatch, csv)
    assert code != 0 and parsed == []
    (refusal,) = _refusals(case)
    assert refusal["refused"]["path"] == str(csv.resolve())


def test_a_file_a_declared_action_made_is_refused(case, tmp_path, monkeypatch):
    original = tmp_path / "srv" / "events.jsonl"
    original.parent.mkdir()
    original.write_text('{"a": 1}\n')
    _register(case, original)
    copy = case / "extractions" / "copied" / "events.jsonl"
    copy.parent.mkdir()
    copy.write_bytes(original.read_bytes())
    AuditWriter("case-mcp", audit_dir=str(case / "audit")).log(
        tool="log_external_action",
        params={"command": f"cp {original} {copy}"},
        result_summary={"status": "logged", "output_files": [str(copy)]},
        extra={"declared": True, "inputs": [ops.place(original)],
               "input_registered": [{"path": str(original.resolve()), "sha256": _sha(original)}],
               "outputs": [_output(copy, _sha(copy))]},
    )  # fmt: skip
    code, parsed = _json(monkeypatch, copy)
    assert code != 0 and parsed == []
    (refusal,) = _refusals(case)
    assert "declared" in refusal["refused"]["reason"]
    assert refusal["refused"]["fix"] == REMEDY


def test_each_remedy_the_refusal_names_passes_the_gate(case, tmp_path, monkeypatch):
    """Never log_external_action, which grades DECLARED: a file registered as
    evidence, or made again with run_command from registered evidence, is
    ingested."""
    loose = case / "loose" / "events.jsonl"
    loose.parent.mkdir()
    loose.write_text('{"a": 1}\n')
    assert _json(monkeypatch, loose)[0] != 0
    (refusal,) = _refusals(case)
    assert refusal["refused"]["fix"] == REMEDY
    assert "log_external_action" not in refusal["refused"]["fix"]
    _register(case, loose)
    assert _json(monkeypatch, loose) == (0, ["events.jsonl"])
    original = tmp_path / "srv" / "events.jsonl"
    original.parent.mkdir()
    original.write_text('{"b": 2}\n')
    _register(case, original)
    made = case / "extractions" / "made" / "events.jsonl"
    made.parent.mkdir()
    made.write_bytes(original.read_bytes())
    _made(case, "run_command", original, made, _sha(made))
    assert _json(monkeypatch, made) == (0, ["events.jsonl"])


def test_the_fix_says_where_to_write_and_what_to_register(case, monkeypatch):
    """A re-made file is written to a relative path from inputs with a recorded
    origin, which a script the AI wrote doesn't have; only a file the examiner
    supplied is registered."""
    loose = case / "loose" / "events.jsonl"
    loose.parent.mkdir()
    loose.write_text('{"a": 1}\n')
    assert _json(monkeypatch, loose)[0] != 0
    (refusal,) = _refusals(case)
    fix = refusal["refused"]["fix"]
    for part in ("run_command from registered evidence or a recorded output", "relative path",
                 "script you wrote is an input", "no recorded origin",
                 "only if the examiner supplied it"):  # fmt: skip
        assert part in fix


def test_a_registered_folder_is_taken_with_its_members_as_they_are(case, monkeypatch):
    """Only the input is checked: a file added to a registered folder after
    its manifest is read with the rest, under the folder's manifest."""
    folder = case / "evidence" / "kape"
    folder.mkdir(parents=True)
    listed = folder / "part1.csv"
    listed.write_text("a,b\n1,2\n")
    (case / "evidence-manifests").mkdir()
    manifest = case / "evidence-manifests" / "1.json"
    manifest.write_text(
        json.dumps({"files": [{"path": "evidence/kape/part1.csv", "sha256": _sha(listed)}]})
    )
    reg = json.loads((case / "evidence.json").read_text())
    reg["files"].append({"kind": "folder", "path": str(folder.resolve()),
                         "manifest_path": "evidence-manifests/1.json",
                         "manifest_sha256": _sha(manifest), "file_count": 1})  # fmt: skip
    (case / "evidence.json").write_text(json.dumps(reg))
    (folder / "part2.csv").write_text("a,b\n3,4\n")
    root = [{"path": str(folder.resolve()), "sha256": _sha(manifest)}]
    assert _delimited(monkeypatch, folder) == (0, ["part1.csv", "part2.csv"])
    assert _delimited(monkeypatch, folder / "part2.csv") == (0, ["part2.csv"])  # alone too
    for run in _runs(case, "idx_ingest_delimited"):
        assert run["roots"] == root and run["manifest_sha256"] == _sha(manifest)
        assert run["manifest_path"] == "evidence-manifests/1.json"
    assert _refusals(case) == []


def test_with_no_case_to_trace_it_in_nothing_is_read_and_the_fix_is_named(
    case, monkeypatch, capsys
):
    f = case / "evidence" / "events.jsonl"
    f.write_text('{"a": 1}\n')
    _register(case, f)
    monkeypatch.setattr(ingest_cli, "_case_dir_for", lambda c: None)
    monkeypatch.delenv("VHIR_CASE_DIR")
    code, parsed = _json(monkeypatch, f)
    assert code != 0 and parsed == []
    err = capsys.readouterr().err
    assert "not ingested: no case to trace it in" in err
    assert "activate the case it is registered in" in err


def test_a_refused_runs_status_is_failed_with_the_reason_and_the_fix(case, tmp_path, monkeypatch):
    from opensearch_mcp import ingest_status

    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.setenv("VHIR_INGEST_RUN_ID", "run-refused")
    f = case / "loose.jsonl"
    f.write_text('{"a": 1}\n')
    code, _ = _json(monkeypatch, f)
    (refusal,) = _refusals(case)
    (status,) = [json.loads(p.read_text()) for p in (tmp_path / "status").glob("*.json")]
    assert code != 0 and status["status"] == "failed" and status["pid"] == os.getpid()
    assert status["error"].startswith(f"not ingested: {refusal['refused']['reason']}")
    assert refusal["refused"]["fix"] in status["error"]


def _closed(f: Path, job: str) -> dict:
    """The hash_complete row of the job that hashed `f` as it is now."""
    st = f.stat()
    row = {
        "path": str(f),
        "sha256": _sha(f),
        "size": st.st_size,
        "st_dev": st.st_dev,
        "st_ino": st.st_ino,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
    }
    return {"ts": "2026-10-15T00:30:00+00:00", "audit_id": f"file-identity-{job}",
            "mcp": "file-identity", "tool": "hash_complete", "job_id": job,
            "files": [row]}  # fmt: skip


def _made_many(case: Path, tmp_path: Path, shape: str, n: int = 20) -> tuple[dict, Path]:
    """One operation that read a registered image and wrote `n` files: each
    recorded `pending:<job>` and closed by its job's hash_complete row
    (hashed), or the first recorded with its real hash and the rest pending
    on jobs still open (mixed), or each with its real hash (inline)."""
    image = tmp_path / "srv" / "host.E01"
    image.parent.mkdir()
    image.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + b"q" * 64)
    reg = _register(case, image)
    out = case / "extractions" / "rc-many" / "out"
    out.mkdir(parents=True)
    outputs, rows = [], []
    for i in range(n):
        f = out / f"f{i:02d}.csv"
        f.write_text(f"x,y\n{i},{i}\n")
        job = f"hash-{i:016x}"
        pending = shape == "hashed" or (shape == "mixed" and i)
        outputs.append(_output(f, f"pending:{job}" if pending else _sha(f)))
        rows.append(_closed(f, job))
    AuditWriter("sift-mcp", audit_dir=str(case / "audit")).log(
        tool="run_command",
        params={"command": f"extract {image} {out}"},
        result_summary={"exit_code": 0},
        extra={"inputs": [ops.place(image)],
               "input_registered": [{"path": str(image.resolve()), "sha256": _sha(image)}],
               "outputs": outputs},
    )  # fmt: skip
    if shape == "hashed":
        (case / "audit" / "file-identity.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in rows)
        )
    return reg, out


def _counted(monkeypatch, module, name: str) -> list:
    calls: list = []
    real = getattr(module, name)
    monkeypatch.setattr(module, name, lambda *a, **k: calls.append(a) or real(*a, **k))
    return calls


def test_a_folder_of_hashed_outputs_reads_the_hash_log_once(case, tmp_path, monkeypatch):
    from sift_common import file_identity as fi

    reg, out = _made_many(case, tmp_path, "hashed")
    reads = _counted(monkeypatch, fi, "_completed_rows")
    roots, folder = ops.gate(case, out)
    assert roots == [reg] and folder == {}
    assert len(reads) == 1  # not once per file


def test_a_later_file_changed_after_the_hash_log_was_read_is_refused(case, tmp_path, monkeypatch):
    """The hash log is read once for the folder, but each file's recorded hash is
    taken only while the file is as the walk found it: one rewritten in place
    after the read (same size, its mtime set back, only its ctime moved) is
    hashed again and refused, as when each file read the log itself."""
    from sift_common import file_identity as fi

    reg, out = _made_many(case, tmp_path, "hashed")
    later = out / "f05.csv"  # not f00, whose gate reads the log
    st = later.stat()
    real = fi.completed_hashes

    def then_change(case_dir, paths):
        found = real(case_dir, paths)
        while later.stat().st_ctime_ns == st.st_ctime_ns:  # a coarse ctime may not tick
            later.write_text("x,y\n9,9\n")
            os.utime(later, ns=(st.st_atime_ns, st.st_mtime_ns))
        return found

    monkeypatch.setattr(fi, "completed_hashes", then_change)
    with pytest.raises(ops.Refused) as refused:
        ops.gate(case, out)
    assert refused.value.path == str(later)
    now = later.stat()
    assert (now.st_ino, now.st_size, now.st_mtime_ns) == (st.st_ino, st.st_size, st.st_mtime_ns)


def test_a_file_deleted_after_the_walk_is_skipped(case, tmp_path, monkeypatch):
    """A file gone by the time its turn comes is skipped, as when each file was
    looked at as the walk reached it: the gate takes the rest, not an error."""
    from sift_common import file_identity as fi

    reg, out = _made_many(case, tmp_path, "hashed")
    later = out / "f05.csv"  # not f00, whose gate reads the log
    real = fi.completed_hashes

    def then_delete(case_dir, paths):
        found = real(case_dir, paths)
        later.unlink(missing_ok=True)
        return found

    monkeypatch.setattr(fi, "completed_hashes", then_delete)
    gated: list = []
    real_gate_file = ops._gate_file
    monkeypatch.setattr(
        ops,
        "_gate_file",
        lambda pv, case, case_dir, f, *a: (
            gated.append(f) or real_gate_file(pv, case, case_dir, f, *a)
        ),
    )
    roots, folder = ops.gate(case, out)
    assert roots == [reg] and folder == {}
    assert str(later) not in gated and len(gated) == 19


def test_an_output_rewritten_after_its_job_closed_mid_gate_is_refused(case, tmp_path, monkeypatch):
    """A pending output whose hash job closes after the gate starts, and which
    is then rewritten in place (same size, its mtime set back, only its ctime
    moved), is refused as hash pending: the gate traces it through the case it
    loaded when it started, while the job was still open, so the closed job's
    hash is never taken for the rewritten output."""
    from sift_common import file_identity as fi

    reg, out = _made_many(case, tmp_path, "mixed", n=2)
    later = out / "f01.csv"  # pending; f00 (inline) is gated first
    log = case / "audit" / "file-identity.jsonl"
    st = later.stat()
    real = fi.completed_hashes

    def then_close_and_rewrite(case_dir, paths):
        found = real(case_dir, paths)
        if not log.exists():
            log.write_text(json.dumps(_closed(later, f"hash-{1:016x}")) + "\n")
            while later.stat().st_ctime_ns == st.st_ctime_ns:  # a coarse ctime may not tick
                later.write_text("x,y\n9,9\n")
                os.utime(later, ns=(st.st_atime_ns, st.st_mtime_ns))
        return found

    monkeypatch.setattr(fi, "completed_hashes", then_close_and_rewrite)
    with pytest.raises(ops.Refused) as refused:
        ops.gate(case, out)
    assert refused.value.path == str(later)
    assert refused.value.fix == (
        "its hash job hasn't ended: wait for it (evidence_verify fills in a registered "
        "file's hash) before relying on this step"
    )
    now = later.stat()
    assert (now.st_ino, now.st_size, now.st_mtime_ns) == (st.st_ino, st.st_size, st.st_mtime_ns)


def test_a_folder_of_inline_outputs_loads_the_case_once_for_its_lookups(
    case, tmp_path, monkeypatch
):
    """Outputs recorded with their real hashes each look for a pending hash in
    the case: while nothing it was loaded from changes, that load serves the
    whole folder, not one per file."""
    from sift_common import provenance as pv

    reg, out = _made_many(case, tmp_path, "inline")
    loads = _counted(monkeypatch, pv, "load_case")
    roots, folder = ops.gate(case, out)
    assert roots == [reg] and folder == {}
    assert len(loads) <= 2  # the gate's own, then one for the 20 lookups


def test_a_big_folder_of_inline_outputs_looks_up_pending_hashes_by_index(
    case, tmp_path, monkeypatch
):
    """Each file's pending-hash lookup reads an index of the case built once,
    not every entry of the case again: two walks of the whole case per file
    kept a 12,500-file triage folder at "starting" for about 4 minutes before
    anything of it was read."""
    from sift_common import provenance as pv

    n = 3000
    reg, out = _made_many(case, tmp_path, "inline", n=n)
    others = tmp_path / "others"
    others.mkdir()
    rows = []
    for i in range(n):  # hash rows for files elsewhere: the log the lookups skip
        f = others / f"o{i}.txt"
        f.write_text(f"{i}\n")
        rows.append(_closed(f, f"hash-o{i:015x}"))
    (case / "audit" / "file-identity.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in rows)
    )
    walks: list = []

    class Walked(dict):  # counts the walks of every entry in the case
        def values(self):
            walks.append(1)
            return super().values()

    real = pv.load_case

    def load_case(*a, **k):
        loaded = real(*a, **k)
        loaded.by_id = Walked(loaded.by_id)
        return loaded

    monkeypatch.setattr(pv, "load_case", load_case)
    t0 = time.perf_counter()
    roots, folder = ops.gate(case, out)
    took = time.perf_counter() - t0
    assert roots == [reg] and folder == {}
    assert len(walks) <= 20, len(walks)  # by index: not two walks per file
    assert took < 60, took  # a loose ceiling for slow runners: about 4 s here


def test_an_audit_log_rewritten_after_the_kept_load_is_read_again(case, tmp_path, monkeypatch):
    """The case a lookup loaded is used again only while what it was loaded
    from is as it was before the load: an audit log rewritten in place right
    after it (same size, its mtime set back, only its ctime moved) to close a
    pending output's job, with that output then rewritten the same way, is
    read again, and the output is refused, as when each file loaded the case."""
    from sift_common import provenance as pv

    reg, out = _made_many(case, tmp_path, "mixed", n=2)
    later = out / "f01.csv"  # pending on an open job; f00 (inline) is looked up first
    other = tmp_path / "other.txt"
    other.write_text("o\n")
    log = case / "audit" / "file-identity.jsonl"
    log.write_text(json.dumps(_closed(other, f"hash-{9:016x}")) + "\n")
    st, lst = later.stat(), log.stat()
    real, loads = pv.load_case, []

    def then_close_and_rewrite(*a, **k):
        c = real(*a, **k)
        loads.append(a)
        if len(loads) == 2:  # f00's lookup: the load kept for f01's
            text = log.read_text().replace(f"hash-{9:016x}", f"hash-{1:016x}")  # same size
            while log.stat().st_ctime_ns == lst.st_ctime_ns:  # a coarse ctime may not tick
                with open(log, "r+") as fh:
                    fh.write(text)
                os.utime(log, ns=(lst.st_atime_ns, lst.st_mtime_ns))
            while later.stat().st_ctime_ns == st.st_ctime_ns:
                later.write_text("x,y\n9,9\n")
                os.utime(later, ns=(st.st_atime_ns, st.st_mtime_ns))
        return c

    monkeypatch.setattr(pv, "load_case", then_close_and_rewrite)
    with pytest.raises(ops.Refused) as refused:
        ops.gate(case, out)
    assert refused.value.path == str(later)
    now = log.stat()
    assert (now.st_ino, now.st_size, now.st_mtime_ns) == (lst.st_ino, lst.st_size, lst.st_mtime_ns)


# evidence_register answers "hashing" for a folder with large files and
# registers nothing until it is called again: the gate's no-origin refusal of
# a file in it says so, and what to do, instead of blaming the file
HASHING = "evidence_register is still hashing its folder (job {job}, {n} file(s) left)"
HASHED = "evidence_register hashed its folder (job {job}) but wasn't called again"


def _register_hashing(case: Path, folder: Path, job: str, n: int = 1) -> None:
    """The entry case-mcp writes for an evidence_register that answered "hashing"."""
    summary = {"status": "hashing", "job_id": job, "path": str(folder), "files_hashing": n}
    AuditWriter("case-mcp", audit_dir=str(case / "audit")).log(
        tool="evidence_register",
        params={"path": str(folder), "description": ""},
        result_summary=summary,
    )


@pytest.fixture
def racing(case, monkeypatch):
    """A folder of JSON files and one sparse file over the inline limit, whose
    real background job (started as evidence_register starts it) is held
    until `release` is set; `job` names it."""
    import threading

    from sift_common import file_identity as fi

    folder = case / "evidence" / "vr"
    folder.mkdir()
    for i in range(3):
        (folder / f"r{i}.json").write_text(f'{{"i": {i}}}\n')
    big = folder / "big.json"
    with open(big, "wb") as f:
        f.truncate(fi.INLINE_LIMIT + 1)
    release, real = threading.Event(), fi.hash_file
    held = lambda p, *a, **k: (release.wait(30) if p == str(big) else 0) or real(p, *a, **k)  # noqa: E731
    monkeypatch.setattr(fi, "hash_file", held)
    files = sorted(str(p) for p in folder.iterdir())
    batch = fi.hash_files_for_call(files, case_dir=case, requested_by="evidence_register")
    assert batch.job_id and batch.pending == [str(big)]
    _register_hashing(case, folder, batch.job_id)
    r = argparse.Namespace(folder=folder, job=batch.job_id, release=release, fi=fi)
    yield r
    _hashed(r)  # the job closes inside its test


def _hashed(r) -> None:
    r.release.set()
    log = r.folder.parents[1] / "audit" / "file-identity.jsonl"
    deadline = time.monotonic() + 30
    while not _has_closing_entry(log, r.job) and time.monotonic() < deadline:
        time.sleep(0.05)


def _has_closing_entry(log: Path, job_id: str) -> bool:
    """The job's closing entry is in the log: its hash_started entry opens the
    job, it doesn't close it."""
    lines = log.read_text().splitlines() if log.exists() else []
    return any(
        e.get("job_id") == job_id and e.get("tool") != "hash_started"
        for e in map(json.loads, lines)
    )


def _refusal(case: Path) -> tuple[str, str]:
    (refusal,) = _refusals(case)
    return refusal["refused"]["reason"], refusal["refused"]["fix"]


def test_a_folder_still_hashing_for_registration_is_refused_as_still_hashing(
    case, racing, monkeypatch, capsys
):
    code, parsed = _json(monkeypatch, racing.folder)
    assert racing.job in racing.fi._jobs.values()  # the job still runs: the race
    assert code != 0 and parsed == []
    assert _refusal(case) == (HASHING.format(job=racing.job, n=1), ops.REGISTER_FIX)
    assert f"{ops.REGISTER_FIX}" in capsys.readouterr().err


def test_a_folder_hashed_but_not_registered_again_is_refused_as_such(case, racing, monkeypatch):
    _hashed(racing)
    assert racing.job not in racing.fi._jobs.values()
    code, parsed = _json(monkeypatch, racing.folder)
    assert code != 0 and parsed == []
    assert _refusal(case) == (HASHED.format(job=racing.job), ops.REGISTER_FIX)


def test_a_file_in_a_folder_still_hashing_is_refused_as_still_hashing(case, racing, monkeypatch):
    code, parsed = _json(monkeypatch, racing.folder / "r1.json")
    assert code != 0 and parsed == []
    assert _refusal(case) == (HASHING.format(job=racing.job, n=1), ops.REGISTER_FIX)


def test_idx_ingest_on_a_folder_still_hashing_is_refused_as_still_hashing(case, racing):
    args = argparse.Namespace(path=str(racing.folder), hostname="RD01", case=None, dry_run=False)
    with pytest.raises(SystemExit) as e:
        ingest_cli.cmd_ingest(args)
    assert e.value.code != 0 and _runs(case, "idx_ingest") == []
    assert _refusal(case) == (HASHING.format(job=racing.job, n=1), ops.REGISTER_FIX)


@pytest.mark.parametrize("hashing", ["none", "a sibling folder", "a file, not a folder"])
def test_a_folder_never_registered_keeps_todays_refusal(case, monkeypatch, capsys, hashing):
    folder = case / "evidence" / "vr2"
    folder.mkdir()
    (folder / "a.json").write_text('{"a": 1}\n')
    if hashing == "a sibling folder":  # a name that only starts with the hashing one's
        _register_hashing(case, case / "evidence" / "vr", "hash-00000000000000a1")
    elif hashing == "a file, not a folder":
        _register_hashing(case, folder / "a.json", "hash-00000000000000a2")
    code, parsed = _json(monkeypatch, folder)
    assert code != 0 and parsed == []
    why = "no recorded origin: made outside recorded tools"
    assert _refusal(case) == (why, REMEDY)
    assert f"Error: not ingested: {why}\n  {REMEDY}\n" in capsys.readouterr().err


def test_another_refusal_in_a_folder_still_hashing_keeps_its_own_text(case, monkeypatch):
    """Only the no-origin refusal names the hashing: a file under a recorded
    mount point it wasn't read through keeps the mount's refusal and fix."""
    folder = case / "evidence" / "vr"
    f = folder / "mnt" / "a.json"
    f.parent.mkdir(parents=True)
    f.write_text('{"a": 1}\n')
    AuditWriter("sift-mcp", audit_dir=str(case / "audit")).log(
        tool="run_command",
        params={"command": f"mount -o ro image.E01 {f.parent}"},
        result_summary={"exit_code": 0},
        extra={"mount": {"points": [{"realpath": str(f.parent.resolve()), "st_dev": -1}]}},
    )
    _register_hashing(case, folder, "hash-00000000000000c1")
    code, parsed = _json(monkeypatch, f)
    assert code != 0 and parsed == []
    reason, fix = _refusal(case)
    assert reason.startswith(f"{f.resolve()} is under a recorded mount point, but not read")
    assert fix.startswith("read it through a mount made with run_command and cite that read")


@pytest.mark.parametrize("origin", ["a recorded output", "a registered file"])
def test_a_file_with_an_origin_in_a_folder_still_hashing_passes(
    case, tmp_path, monkeypatch, origin
):
    folder = case / "evidence" / "vr"
    made = folder / "out.csv"
    made.parent.mkdir()
    made.write_text("x,y\n1,2\n")
    if origin == "a recorded output":
        image = tmp_path / "srv" / "host.E01"
        image.parent.mkdir()
        image.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + b"q" * 64)
        root = _register(case, image)
        _made(case, "run_command", image, made, _sha(made))
    else:
        root = _register(case, made)
    _register_hashing(case, folder, "hash-00000000000000b1")
    assert _delimited(monkeypatch, made) == (0, ["out.csv"])
    (run,) = _runs(case, "idx_ingest_delimited")
    assert run["roots"] == [root]


def test_the_status_reply_keeps_the_action_after_its_cut(case, tmp_path, monkeypatch):
    """idx_ingest_status cuts a refusal to 200 characters: with a long path,
    a long job id and a large count, the action still reaches the caller."""
    from opensearch_mcp import ingest_status
    from opensearch_mcp import server as srv

    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.setenv("VHIR_INGEST_RUN_ID", "run-hashing")
    folder = case / "evidence" / ("velociraptor-collection-" * 6) / "results"
    folder.mkdir(parents=True)
    (folder / "a.json").write_text('{"a": 1}\n')
    _register_hashing(case, folder, "hash-0123456789abcdef", n=99999)
    code, _ = _json(monkeypatch, folder / "a.json")
    (status,) = srv.idx_ingest_status(case_id="acme")["ingests"]
    assert code != 0 and status["status"] == "failed"
    assert status["message"].startswith("Ingest failed: not ingested: " + HASHING.format(
        job="hash-0123456789abcdef", n=99999))  # fmt: skip
    assert status["message"].endswith(ops.REGISTER_FIX)


def _filtered_reply(case: Path, tmp_path: Path, change=False) -> Path:
    """A registered CSV, its ingest, a search returning a record of it with the
    reply saved and recorded, then a jq run over that reply (changed first,
    when `change`) writing a JSON file. The file jq wrote."""
    source = tmp_path / "srv" / "autoruns.csv"
    source.parent.mkdir()
    source.write_text("name,path\nevil,C:\\evil.exe\n")
    _register(case, source)
    os_log = AuditWriter("opensearch-mcp", audit_dir=str(case / "audit"))
    ing = os_log.log(tool="idx_ingest", params={"path": str(source)}, result_summary="ok",
                     extra={"inputs": [ops.place(source)], "input_registered": [
                         {"path": str(source.resolve()), "sha256": _sha(source)}]})  # fmt: skip
    reply = case / "extractions" / "q-1" / "response.json"
    reply.parent.mkdir()
    reply.write_text(json.dumps({"total": 1, "results": [{"name": "evil"}]}))
    doc = {"_index": "case-x-csv-0", "_id": "d1", "ingest_audit_id": ing,
           "content_hash": "h1", "original_sha256": _sha(source)}  # fmt: skip
    os_log.log(tool="idx_search", params={"query": "evil", "result_docs": [doc],
               "result_ingests": [ing]}, result_summary="1 total",
               extra={"response": {"path": str(reply), "sha256": _sha(reply)}})  # fmt: skip
    if change:
        reply.write_text(json.dumps({"total": 1, "results": [{"name": "other"}]}))
    out = case / "extractions" / "rc-2" / "out.json"
    out.parent.mkdir()
    out.write_text('{"name": "evil"}\n')
    AuditWriter("sift-mcp", audit_dir=str(case / "audit")).log(
        tool="run_command", params={"command": f"jq .results[] {reply}"},
        result_summary={"exit_code": 0, "output_files": [str(out)]},
        extra={"inputs": [{**ops.place(reply), "sha256": _sha(reply)}],
               "outputs": [_output(out, _sha(out))]},
    )  # fmt: skip
    return out


def test_a_file_filtered_from_a_searchs_saved_reply_is_ingested(case, tmp_path, monkeypatch):
    out = _filtered_reply(case, tmp_path)
    code, parsed = _json(monkeypatch, out)
    assert (code, parsed) == (0, ["out.json"]), _refusals(case)


def test_a_file_filtered_from_a_changed_reply_is_refused_naming_the_query(
    case, tmp_path, monkeypatch
):
    out = _filtered_reply(case, tmp_path, change=True)
    code, parsed = _json(monkeypatch, out)
    assert code != 0 and parsed == []
    (refusal,) = _refusals(case)
    assert "run the query again" in json.dumps(refusal), refusal


def test_a_searchs_saved_reply_itself_is_refused_naming_the_query(case, tmp_path, monkeypatch):
    """The reply is the query's answer: its records are indexed already, and
    its own fields (total, page_note, enrichment) aren't evidence."""
    _filtered_reply(case, tmp_path)
    reply = case / "extractions" / "q-1" / "response.json"
    code, parsed = _json(monkeypatch, reply)
    assert code != 0 and parsed == []
    (refusal,) = _refusals(case)
    said = json.dumps(refusal)
    assert "saved reply" in said and "filter its reply with run_command" in said, refusal


def test_a_file_named_response_json_that_no_query_saved_is_gated_as_any_file(
    case, tmp_path, monkeypatch
):
    """The reply is known by the query's record, not by its name."""
    source = tmp_path / "srv" / "response.json"
    source.parent.mkdir()
    source.write_text('{"name": "evil"}\n')
    _register(case, source)
    code, parsed = _json(monkeypatch, source)
    assert (code, parsed) == (0, ["response.json"]), _refusals(case)


def test_the_gate_picks_its_own_fix_by_the_break_not_by_the_fixs_words():
    """A file with no recorded origin gets the gate's fix whatever the trace's
    fix says; any other break keeps its own fix, and none gets the gate's."""
    from types import SimpleNamespace

    from sift_common import provenance as pv

    def trace(kind, fix, reason="why"):
        return SimpleNamespace(reason=reason, break_={"kind": kind, "detail": "d", "fix": fix})

    reworded = trace("no-recorded-origin", "any other words", pv.NO_ORIGIN)
    assert ops._refused("/x", reworded).fix == REMEDY
    assert ops._refused("/x", trace("hash-failed", "run the step again")).fix == (
        "run the step again"
    )
    folder = trace("no-recorded-origin", "give the tool the files themselves")
    assert ops._refused("/x", folder).fix == "give the tool the files themselves"
    assert ops._refused("/x", trace("cycle", "")).fix == REMEDY
