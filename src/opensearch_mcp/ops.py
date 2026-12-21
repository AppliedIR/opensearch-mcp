"""Operations: each step an ingest takes is one audit entry with its own id.

A step's entry is written before what it produces: a file's entry before any
of its records, a tool run's before its output is read. A later fact about a
step (it failed, its counts, an unmount) is an entry of its own that names the
step it is about (``about``); no two entries share an id.

Entries use the field contract the audit's readers share:
- ``inputs``: each read as ``{path, realpath, st_dev, mnt_id}``, with its
  ``sha256`` when it is a copy or an output (hashed fresh, or taken from the
  manifest of the step that produced it) and ``produced_by`` when known;
- ``input_registered``: a registered evidence file, by its registered path and
  the registry's SHA-256, never hashed again;
- ``outputs``: each written file as ``{path, sha256, size}``.
``input_files``/``input_sha256s`` stay for today's readers.
"""

from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path

from opensearch_mcp.manifest import sha256_file

NO_ENTRY = "its audit entry couldn't be written, so it wasn't indexed"


def mnt_id(realpath: str) -> int | None:
    """The mount id (``/proc/self/mountinfo``) of the mount holding ``realpath``."""
    best, best_len = None, -1
    try:
        lines = Path("/proc/self/mountinfo").read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) < 5:
            continue
        point = parts[4].replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")
        inside = realpath == point or realpath.startswith(point.rstrip("/") + "/")
        if inside and len(point) > best_len:
            try:
                best, best_len = int(parts[0]), len(point)
            except ValueError:
                continue
    return best


def place(path) -> dict:
    """Where a read happened: the path as given, its realpath, ``st_dev`` and
    mount id. A path that can't be resolved keeps only what could be read."""
    out: dict = {"path": str(path)}
    try:
        real = os.path.realpath(path)
        out["realpath"] = real
        out["st_dev"] = os.stat(real).st_dev
        out["mnt_id"] = mnt_id(real)
    except OSError:
        pass
    return out


def registered(case_dir, path) -> dict | None:
    """The registry's entry for ``path``, matched exactly on its resolved path:
    ``{path, sha256}`` as registered, or None. No search, no re-hash."""
    if case_dir is None:
        return None
    try:
        real = os.path.realpath(path)
        data = json.loads((Path(case_dir) / "evidence.json").read_text())
    except (OSError, ValueError):
        return None
    for f in data.get("files", []) if isinstance(data, dict) else []:
        if isinstance(f, dict) and f.get("path") == real and f.get("sha256"):
            return {"path": str(f["path"]), "sha256": str(f["sha256"])}
    return None


def file_input(
    case_dir, path, sha256: str | None = None, produced_by=None
) -> tuple[dict, dict | None]:
    """``(input, registered entry)`` for a file a step reads: a registered
    file by the registry's hash; otherwise ``sha256`` (from the manifest of
    the step that wrote it) or a fresh hash ("" for a folder). Raises OSError
    when the file can't be read."""
    entry = place(path)
    reg = registered(case_dir, path)
    if reg is None:
        if sha256 is None:
            made = _extracted().get(entry.get("realpath", ""))
            if made is not None:  # an extracted file: its hash in the extraction's manifest
                sha256, produced_by = made[0], produced_by or made[1]
            else:
                sha256 = sha256_file(Path(path)) if Path(path).is_file() else ""
        entry["sha256"] = sha256
    if produced_by:
        entry["produced_by"] = produced_by
    return entry, reg


def step_inputs(
    case_dir, path, sha256: str | None = None, produced_by=None
) -> tuple[list[dict], list[dict], str]:
    """What a step reading ``path`` records: ``(inputs, registered entries,
    SHA-256)``. A folder is one input, as sift run_command records it
    (file_place.input_record), with its digest when this run extracted every
    file in it or it may be hashed where it is, and SHA-256 ""; otherwise
    ``path`` by file_input, with its hash or the registry's. Raises OSError as
    file_input."""
    if sha256 is None and produced_by is None and os.path.isdir(path):
        from sift_common import file_place

        known = {real: made[0] for real, made in _extracted().items()}
        entry, reg = file_place.input_record(case_dir, path, folder=True, known=known)
        entry.setdefault("sha256", "")  # listed as "" in input_sha256s, as sift lists it
        return [entry], [reg] if reg else [], reg["sha256"] if reg else ""
    entry, reg = file_input(case_dir, path, sha256, produced_by)
    return [entry], [reg] if reg else [], reg["sha256"] if reg else entry.get("sha256", "")


def output(path) -> dict:
    """A file a step wrote: ``{path, sha256, size}``."""
    p = Path(path)
    return {"path": str(p), "sha256": sha256_file(p), "size": p.stat().st_size}


def write(
    audit,
    tool: str,
    *,
    params: dict,
    summary,
    inputs: list[dict] | None = None,
    input_registered: list[dict] | None = None,
    outputs: list[dict] | None = None,
    about: str = "",
    extra: dict | None = None,
) -> str:
    """Write one step's entry under a new id; "" when it couldn't be written."""
    fields: dict = dict(extra or {})
    inputs = list(inputs or [])
    regs = list(input_registered or [])
    if inputs:
        fields["inputs"] = inputs
    if regs:
        fields["input_registered"] = regs
    if outputs:
        fields["outputs"] = outputs
    if about:
        fields["about"] = about
    by_path = {r["path"]: r["sha256"] for r in regs}
    files = [i["path"] for i in inputs]
    shas = [i.get("sha256") or by_path.get(os.path.realpath(i["path"]), "") for i in inputs]
    if not regs and not any("sha256" in i for i in inputs):
        shas = []  # nothing was hashed (a read that failed): no hash, not an empty one
    aid = audit._next_audit_id()
    logged = audit.log(
        tool=tool,
        audit_id=aid,
        params=params,
        result_summary=summary,
        input_files=files or None,
        input_sha256s=shas if files else None,
        source_evidence=files[0] if files else "",
        extra=fields,
    )
    return "" if logged is None else aid


class NoEntry(RuntimeError):
    """A step's entry couldn't be written, so what it reads isn't indexed."""


class Unreadable(NoEntry):
    """The file a step reads can't be read; its failure is recorded."""


class Refused(RuntimeError):
    """An ingest's input doesn't trace FULL to registered evidence: nothing
    of it is read or sent."""

    def __init__(self, path: str, why: str, fix: str):
        super().__init__(why)
        self.path, self.why, self.fix = path, why, fix


NOT_INDEXED = "not indexed"


def not_indexed(notes: list[str] | None, path, err: NoEntry) -> None:
    """A file a parser couldn't index, as it couldn't be read or its step
    couldn't be written: named with the reason in the ingest status (the
    parser's ``notes``) and on the console, never counted as an ordinary skip."""
    import sys

    why = f"couldn't be read ({err})" if isinstance(err, Unreadable) else str(err)
    note = f"{NOT_INDEXED}: {path}: {why}"
    if notes is not None:
        notes.append(note)
    print(f"  {note}", file=sys.stderr)


def read_step(
    audit,
    tool: str,
    path,
    *,
    case_dir,
    params: dict,
    sha256: str | None = None,
    produced_by=None,
    outputs=None,
    extra: dict | None = None,
) -> tuple[str, str]:
    """Write the step that reads ``path``, before any of its records: the
    file, its place and hash (or the registry's), ``params`` (host, index,
    run) and any ``outputs`` it wrote; a folder as one input (step_inputs).
    Returns ``(audit id, the file's SHA-256)``, "" for a folder. A file that
    can't be read gets a failure entry and raises Unreadable; an entry that
    can't be written raises NoEntry. Either way the file is not indexed."""
    params = {**params, "file": str(path)}
    try:
        inputs, regs, sha = step_inputs(case_dir, path, sha256, produced_by)
    except OSError as e:
        write(audit, tool, params=params, summary=f"FAILED: {e}", inputs=[place(path)])
        raise Unreadable(str(e)) from e
    aid = write(
        audit,
        tool,
        params=params,
        summary="recorded before its records were indexed",
        inputs=inputs,
        input_registered=regs or None,
        outputs=[output(o) for o in outputs or ()],
        extra=extra,
    )
    if not aid:
        raise NoEntry(NO_ENTRY)
    from opensearch_mcp import outcomes

    outcomes.into(aid, str(params.get("index_name") or params.get("index") or ""))
    return aid, sha


def later(
    audit,
    about: str,
    tool: str,
    summary,
    params: dict | None = None,
    extra: dict | None = None,
    inputs: list[dict] | None = None,
) -> str:
    """A later fact about step ``about``, as an entry of its own (with the
    inputs the step turned out to read, when only its tool knew them). For a
    step whose records were written on this run, or that failed, it is its
    outcome too: ``params.outcome`` says what became of its records."""
    from opensearch_mcp import outcomes

    params = dict(params or {})
    failed = str(summary) if str(summary).startswith("FAILED") else ""
    if outcomes.tallied(about) or failed:
        index = str(params.get("index") or params.get("index_name") or "")
        params["outcome"] = outcomes.outcome(about, failed, index)
    return write(
        audit, tool, params=params, summary=summary, about=about, extra=extra, inputs=inputs
    )


# The run's writer, case and params, for steps written deep inside a parser
# (a tool's CSV, a Plaso fallback's JSONL): the site that owns the writer opens
# it; the parser names what it reads.
_tls = threading.local()


@contextlib.contextmanager
def recording(audit, case_dir, tool: str, params: dict):
    """Steps written inside the block go to ``audit`` as ``tool``."""
    prev, marked = getattr(_tls, "rec", None), getattr(_tls, "marked", None)
    _tls.rec, _tls.marked = (audit, case_dir, tool, params), []
    failed = ""
    try:
        yield
    except BaseException as e:
        failed = f"FAILED: {e}"[:300]
        raise
    finally:
        steps = _tls.marked
        _tls.rec, _tls.marked = prev, marked
        for n, sid in enumerate(steps, 1):  # each file_marker step's outcome
            # the run stopped in its last file: the ones before it ended
            _outcome(audit, sid, tool, params, failed if n == len(steps) else "")


def step_entry(
    read, *, sha256: str | None = None, produced_by=None, outputs=None, extra=None
) -> str:
    """Write the step that reads ``read`` (its records follow) under the open
    recording; ``outputs`` are files it wrote. Raises as read_step, and NoEntry
    when no recording is open."""
    rec = getattr(_tls, "rec", None)
    if rec is None:
        raise NoEntry(f"{read}: no ingest run is recording its steps")
    audit, case_dir, tool, params = rec
    aid, _sha = read_step(
        audit, tool, read, case_dir=case_dir, params=params, sha256=sha256,
        produced_by=produced_by, outputs=outputs, extra=extra,
    )  # fmt: skip
    return aid


@contextlib.contextmanager
def step(read, **kw):
    """Write ``read``'s step, then index the block's records under it."""
    from opensearch_mcp import write_context as wc

    aid = step_entry(read, **kw)
    audit, _case_dir, tool, params = _tls.rec
    try:
        with wc.op(aid):
            yield aid
    except BaseException as e:
        _outcome(audit, aid, tool, params, f"FAILED: {e}"[:300])
        raise
    _outcome(audit, aid, tool, params)


def _outcome(audit, aid: str, tool: str, params: dict, failed: str = "") -> str:
    """The outcome of step ``aid``: an entry about it, after its records."""
    from opensearch_mcp import outcomes

    o = outcomes.outcome(aid, failed)
    return write(audit, tool, params={**params, "outcome": o}, summary=outcomes.summary(o),
                 about=aid)  # fmt: skip


def current_recording():
    """``(audit, case_dir, tool, params)`` of the open recording, or None."""
    return getattr(_tls, "rec", None)


def staging_step(copied: list[tuple], tool: str) -> str:
    """Record a staging copy (for a Windows tool to read over the share) as a
    step, before the tool runs: each original read (the registry's when
    registered, otherwise hashed with its place) and each copy written,
    hashed. Raises NoEntry as step_entry."""
    rec = getattr(_tls, "rec", None)
    if rec is None:
        raise NoEntry(f"staging for {tool}: no ingest run is recording its steps")
    audit, case_dir, _tool, params = rec
    inputs, regs, outputs = [], [], []
    for original, copy in copied:
        entry, reg = file_input(case_dir, original)
        inputs.append(entry)
        if reg:
            regs.append(reg)
        outputs.append(output(copy))
    aid = write(
        audit,
        "stage_for_wintools",
        params={**params, "tool": tool},
        summary=f"{len(outputs)} file(s) staged for {tool}",
        inputs=inputs,
        input_registered=regs or None,
        outputs=outputs,
    )
    if not aid:
        raise NoEntry(f"staging for {tool}: {NO_ENTRY}")
    return aid


def file_marker(path, **kw) -> dict:
    """For a parser that batches several files' records: write ``path``'s step
    (under the open recording) and return the marker its records carry, so each
    is stamped with its own file's step. ``{}`` when no recording is open (the
    caller's open step applies). Raises NoEntry when the entry couldn't be
    written: the file is then not indexed."""
    from opensearch_mcp.write_context import STEP_KEY

    if getattr(_tls, "rec", None) is None:
        return {}
    sid = step_entry(path, **kw)
    if isinstance(getattr(_tls, "marked", None), list):
        _tls.marked.append(sid)  # its outcome is written when the recording ends
    return {STEP_KEY: sid}


def _extracted() -> dict:
    """``{realpath: (sha256, extraction step)}`` of the files this thread's
    run extracted."""
    made = getattr(_tls, "extracted", None)
    if made is None:
        made = _tls.extracted = {}
    return made


def reset_extracted() -> None:
    """Forget the run's extracted files (the run is over)."""
    _tls.extracted = {}


def extraction_step(
    audit, case_dir, archive, dest, command: list[str], params=None, input_entry=None
) -> str:
    """Record an archive's extraction, after it and before any member is used:
    the archive (by the registry when registered, never hashed again), the
    command (it never carries the password: 7z reads that on stdin) and an
    output manifest of every regular file extracted, hashed. A later step that
    reads one of them takes its hash from the manifest. `input_entry`, when
    given, is the archive's ``(input, registered entry)`` as recorded
    elsewhere (a disk image by `image_input`, never hashed here). Raises
    NoEntry when the entry couldn't be written."""
    entry, reg = input_entry if input_entry is not None else file_input(case_dir, archive)
    outs = [output(p) for p in sorted(Path(dest).rglob("*")) if p.is_file() and not p.is_symlink()]
    aid = write(
        audit,
        "extract_archive",
        params={"archive": str(archive), "dest": str(dest), "command": [str(c) for c in command],
                **(params or {})},
        summary=f"{len(outs)} file(s) extracted",
        inputs=[entry],
        input_registered=[reg] if reg else None,
        outputs=outs,
    )  # fmt: skip
    if not aid:
        raise NoEntry(NO_ENTRY)
    made = _extracted()
    for o in outs:
        made[os.path.realpath(o["path"])] = (o["sha256"], aid)
    return aid


def recorded_hash(case_dir, path, *, done=None, held=None) -> str:
    """The hash of a large file read whole and never hashed here (an image, a
    memory dump), as recorded when an earlier operation wrote it: what its
    completed background job recorded while the file is unchanged; else
    `pending:<job>` of the newest operation that recorded it as an output whose
    job hasn't closed, while the file is still that output (its inode, size
    and mtime as recorded: a file replaced at the path never takes it); the
    resolver takes it through that job. Else "". A gate passes `done`
    (`completed_hashes` of the files it walks), read once for all of them,
    each with the file's stat key as its walk found it: a file changed since
    takes what the log records for it now, as if no `done` were passed. A gate
    also passes `held`, the case this last loaded for it with the key of what
    that load read (`_case_key`, taken before the read): it is used again only
    while that key is unchanged, and loaded again otherwise."""
    if case_dir is None:
        return ""
    from sift_common import file_identity as fi
    from sift_common import provenance as pv

    sha = None
    if done is None:
        sha = fi.completed_hash(case_dir, path)
    elif (hit := done.get(str(path))) is not None:
        try:
            same = hit.get("key") == fi._stat_key(os.stat(path))
        except OSError:
            same = False
        sha = hit.get("sha256") if same else fi.completed_hash(case_dir, path)
    if sha:
        return sha
    real = os.path.realpath(path)
    try:
        st = os.stat(real)
    except OSError:
        return ""
    now = (st.st_ino, st.st_size, st.st_mtime_ns)
    if held is None:
        case = pv.load_case(case_dir)
    else:
        key = _case_key(case_dir)
        if not held or held[0] != key:
            held[:] = [key, pv.load_case(case_dir)]
        case = held[1]
    # every job with a completion row is closed: only an open one is pending.
    # Both are indexed once per case, not walked again for each file a gate checks.
    closed = pv._index(case, "hash_jobs_closed", lambda e, line: [(str(e.get("job_id")), True)]
                       if e.get("tool") in ("hash_complete", "hash_failed") else [])  # fmt: skip
    pending = pv._index(case, "pending_outputs", lambda e, line: [
        (os.path.realpath(str(pv._where(case, o))), (e, o)) for o in e.get("outputs") or []
        if isinstance(o, dict) and str(o.get("sha256") or "").startswith("pending:")])  # fmt: skip
    found = [(pv._when(case, e), o["sha256"]) for e, o in pending.get(real, [])
             if o["sha256"][len("pending:"):] not in closed
             and (o.get("st_ino"), o.get("size"), o.get("mtime_ns")) == now]  # fmt: skip
    return max(found)[1] if found else ""


def _case_key(case_dir) -> tuple:
    """What `pv.load_case` reads, as it is now: the case folder's real path,
    then evidence.json and each audit/*.jsonl by name with its full stat key
    (a link followed, as the load follows it)."""
    from sift_common import file_identity as fi

    d = Path(case_dir)
    key: list = [os.path.realpath(d)]
    for p in [d / "evidence.json", *sorted((d / "audit").glob("*.jsonl"))]:
        try:
            key.append((p.name, fi._stat_key(os.stat(p))))
        except OSError:
            key.append((p.name, None))
    return tuple(key)


def large_input(case_dir, path) -> dict:
    """A large input read whole: its place, with its recorded hash if any."""
    entry = place(path)
    if sha := recorded_hash(case_dir, path):
        entry["sha256"] = sha
    return entry


def image_input(case_dir, path) -> tuple[dict, dict | None]:
    """An image a tool reads whole: by the registry, or by the manifest of the
    extraction that wrote it, or by the hash recorded when an earlier
    operation wrote it (`recorded_hash`), so its chain links to that
    operation; otherwise its place only (an image is large and is not hashed
    here)."""
    entry = place(path)
    reg = registered(case_dir, path)
    if reg is None:
        made = _extracted().get(entry.get("realpath", ""))
        if made is not None:
            entry["sha256"], entry["produced_by"] = made
        elif sha := recorded_hash(case_dir, path):
            entry["sha256"] = sha
    return entry, reg


def set_run(audit, case_dir, roots: list[dict] | None = None) -> None:
    """The run open on this thread: its writer, case and roots (the registered
    evidence it was given, ``{path, sha256}``); None, None closes it."""
    _tls.run = (audit, case_dir) if audit is not None else None
    _tls.roots = list(roots or []) if audit is not None else []


def gate(case_dir, path) -> tuple[list[dict], dict]:
    """``(roots, registered folder or {})``: the registered evidence an
    ingest's input traces to, before anything of it is read. A registered
    folder, or anything in one, by its manifest's hash; a file that traces
    FULL, or a pending hash on a recorded output that is still that output
    (inode, size, mtime as recorded) whose producing operation traces FULL;
    any other folder, every file in it. Anything else raises Refused with the
    trace's fix: DECLARED, AMBIGUOUS, BROKEN."""
    from sift_common import provenance as pv

    real = os.path.realpath(path)
    if case_dir is None:
        raise Refused(real, "no case to trace it in", "activate the case it is registered in")
    case = pv.load_case(case_dir)
    folder = next((r for r in case.roots if r.get("kind") == "folder" and (
        real == r["path"] or real.startswith(r["path"] + os.sep))), None)  # fmt: skip
    # a row is taken only as the kind of thing at its path: a file row at a
    # file, a folder row at a folder
    files = {r["path"] for r in case.roots if r.get("kind") != "folder"}
    if real in files and os.path.isdir(real):
        raise Refused(real, "it is registered as a file, but it is a folder", KIND_FIX)
    if folder is not None:  # its members are taken as they are
        where = folder["path"]
        if os.path.lexists(where) and not os.path.isdir(where):
            raise Refused(real, f"it is registered as a folder, but {where} isn't one", KIND_FIX)
        return [{"path": where, "sha256": _folder_manifest(case, real, folder)}], folder
    if not os.path.isdir(real):
        return _gate_file(pv, case, case_dir, real), {}
    from sift_common import file_identity as fi

    files, keys = [], {}  # each file's stat key, taken before the hash log is read
    for top, dirs, names in os.walk(real):
        dirs.sort()
        for n in sorted(names):
            f = os.path.join(top, n)
            if os.path.isfile(f) and not os.path.islink(f):
                files.append(f)
                try:
                    keys[f] = fi._stat_key(os.stat(f))
                except OSError:
                    pass  # no key: its recorded hash is looked up when it's gated
    done: list = []  # the hash log, read once for all the files, when first needed

    def completed() -> dict:
        if not done:
            found = fi.completed_hashes(case_dir, files)
            done.append({f: {**r, "key": keys.get(f)} for f, r in found.items()})
        return done[0]

    roots: dict = {}
    held: list = []  # the case the pending-hash lookup last loaded, with its key
    for f in files:
        if os.path.isfile(f) and not os.path.islink(f):  # one gone since the walk is skipped
            roots.update(
                (r["path"], r) for r in _gate_file(pv, case, case_dir, f, completed, held)
            )
    return list(roots.values()), {}


# what makes an input pass the gate: a declared origin (log_external_action)
# grades DECLARED, which the gate refuses
GATE_FIX = (
    "re-make it with run_command from registered evidence or a recorded output, writing to a"
    " relative path. A script you wrote is an input too, and it has no recorded origin."
    " Register it as evidence only if the examiner supplied it"
)


def _refused(real: str, t) -> Refused:
    """The gate's refusal of `real`: the trace's own fix, unless it has none
    or is a file's with no recorded origin, which offers log_external_action:
    that can't make an input pass. Chosen by the break, not by the fix's words."""
    from sift_common import provenance as pv

    brk = t.break_ or {}
    fix = brk.get("fix", "")
    no_origin = brk.get("kind") == "no-recorded-origin" and t.reason == pv.NO_ORIGIN
    return Refused(real, t.reason, GATE_FIX if not fix or no_origin else fix)


REGISTER_FIX = "call evidence_register on its folder again when the job is done, then ingest again"

# a registry row whose path no longer holds the kind of thing it was registered as
KIND_FIX = "register it again as what it is now: call evidence_register on that file or folder"

# a folder row whose manifest isn't the one its registration recorded
MANIFEST_FIX = "call evidence_register on the folder again, then ingest again"


def _folder_manifest(case, real: str, folder: dict) -> str:
    """The SHA-256 a folder row recorded for its manifest, once the manifest
    at manifest_path (a regular file) still has it: the check sift_common
    provenance makes before it reads the folder's members."""
    from sift_common.file_identity import read_regular

    where, sha = folder["path"], folder.get("manifest_sha256") or ""
    of = f"the manifest of the folder {where}"
    if not sha:
        raise Refused(real, f"{of} has no hash recorded", MANIFEST_FIX)
    try:
        data = read_regular(case.dir / folder["manifest_path"])
    except (OSError, ValueError, KeyError, TypeError):
        raise Refused(real, f"{of} is lost or unreadable", MANIFEST_FIX) from None
    if hashlib.sha256(data).hexdigest() != sha:
        raise Refused(real, f"{of} doesn't match its recorded hash", MANIFEST_FIX)
    return sha


def _registering(pv, case, real: str, t) -> Refused | None:
    """The no-origin refusal of a file in a folder evidence_register last
    answered "hashing" for: it registers nothing until it is called again."""
    if t.reason != pv.NO_ORIGIN:
        return None
    last, closed = {}, set()
    for e, _line in sorted((x for xs in case.by_id.values() for x in xs),
                           key=lambda x: case.order.get(id(x[0]), ())):  # fmt: skip
        s = e.get("result_summary")
        if e.get("tool") in ("hash_complete", "hash_failed"):
            closed.add(e.get("job_id"))
        elif e.get("tool") == "evidence_register" and isinstance(s, dict):
            last[os.path.realpath(str(s.get("path") or (e.get("params") or {}).get("path")))] = s
    for folder, s in last.items():
        if s.get("status") == "hashing" and real.startswith(folder + os.sep):
            job, left = s.get("job_id", ""), s.get("files_hashing", "?")
            why = f"evidence_register is still hashing its folder (job {job}, {left} file(s) left)"
            if job in closed:
                why = f"evidence_register hashed its folder (job {job}) but wasn't called again"
            return Refused(real, why, REGISTER_FIX)
    return None


# a query's saved reply: its records are indexed already, and its own fields aren't evidence
REPLY_FIX = ("search the records the query returned, or filter its reply with run_command and "
             "ingest the file that run wrote")  # fmt: skip


def _gate_file(pv, case, case_dir, real: str, completed=None, held=None) -> list[dict]:
    if query := pv.saved_reply_of(case, real):
        raise Refused(real, f"it is {query}'s saved reply: ingesting it would index the "
                      "reply's own fields as records", REPLY_FIX)  # fmt: skip
    p = place(real)
    at = {"realpath": real, "st_dev": p.get("st_dev"), "mnt_id": p.get("mnt_id")}
    t = pv.trace_file(case, real, None, **at)  # registered, or read through a mount
    if t.grade == "FULL":
        return [{"path": r["path"], "sha256": r.get("sha256", "")} for r in t.roots]
    # the trace's own index (cached under this name): (entry, line, sha) each
    outputs = pv._index(case, "outputs", lambda e, line: [
        (os.path.realpath(o), (e, line, h)) for o, h in pv._outputs(case, e)])  # fmt: skip
    if real not in outputs:  # no recorded origin can hold it: refused unhashed
        raise _registering(pv, case, real, t) or _refused(real, t)
    done = completed() if completed is not None else None
    sha = recorded_hash(case_dir, real, done=done, held=held) or sha256_file(Path(real))
    t = pv.trace_file(case, real, sha, **at)
    if t.grade != "FULL" and sha.startswith("pending:") and (
            (t.break_ or {}).get("kind") == "hash-pending"):  # fmt: skip
        made = [e for e, _, h in outputs[real] if h == sha]  # its producing operation
        t = pv.trace_op(case, made[-1]["audit_id"]) if made else t
    if t.grade == "FULL":
        return [{"path": r["path"], "sha256": r.get("sha256", "")} for r in t.roots]
    raise _refused(real, t)


def run_roots() -> list[dict]:
    """The roots of the run open on this thread: what its records come from."""
    return list(getattr(_tls, "roots", None) or [])


def current_run():
    """``(audit, case_dir)`` of the run open on this thread, or None."""
    return getattr(_tls, "run", None)


def mount_point(target, offset=None, store: str = "") -> dict:
    """A mount point as the mount and umount records name it: never hashed."""
    real = os.path.realpath(target)
    point: dict = {"target": str(target), "realpath": real}
    try:
        point["st_dev"] = os.stat(real).st_dev
    except OSError:
        point["st_dev"] = None
    point["mnt_id"] = mnt_id(real)
    point["offset"] = offset
    if store:
        point["store"] = store
    return point


def mount_step(image, points: list[dict], tool: str = "mount_image") -> str:
    """Record a mount of ``image`` under the open run: ``mount: {image,
    points}``, the image as an input (by the registry when registered).
    "" when no run is open or it couldn't be written."""
    run = current_run()
    if run is None or not points:
        return ""
    audit, case_dir = run
    entry, reg = image_input(case_dir, image)
    return write(
        audit,
        tool,
        params={"image": str(image)},
        summary=f"{len(points)} mount point(s)",
        inputs=[entry],
        input_registered=[reg] if reg else None,
        extra={"mount": {"image": reg["path"] if reg else str(image), "points": points}},
    )


def umount_entry(audit, realpath: str, mount_id) -> str:
    """Record an unmount, read before it ran: ``umount: {realpath, mnt_id}``.
    Readers pair it with the mount point whose realpath and mnt_id match."""
    return write(
        audit,
        "umount",
        params={"realpath": realpath},
        summary="unmounted",
        extra={"umount": {"realpath": realpath, "mnt_id": mount_id}},
    )


def reference_step(audit, tool: str, source: str, source_version: str, params: dict) -> str:
    """An enrichment run's step, written before its first write: the source it
    consults and that source's version (or database version). Its id is what
    the run stamps on every field group it writes. Raises NoEntry when it
    couldn't be written."""
    aid = write(
        audit,
        tool,
        params=params,
        summary="recorded before its first write",
        extra={"reference": {"source": source, "source_version": source_version}},
    )
    if not aid:
        raise NoEntry(NO_ENTRY)
    return aid


# An assignment to a triage field (not a comparison, not the op id itself)
_SETS_TRIAGE = re.compile(r"ctx\._source\['triage\.(?!op_id')\w+'\]\s*=(?!=)")
_STAMP = "ctx._source['triage.op_id'] = params.op_id; "


def reaches(expression: str, name: str) -> bool:
    """Whether an index expression reaches the index `name`: its parts in order, a
    `-` part leaving out what it matches, as OpenSearch reads them."""
    hit = False
    for part in str(expression).split(","):
        part = part.strip()
        if part.startswith("-"):
            hit = hit and not fnmatch.fnmatchcase(name, part[1:])
        elif part and fnmatch.fnmatchcase(name, part):
            hit = True
    return hit


# What a stamp write sent to no index answers: nothing matched, nothing written.
_NOTHING_WRITTEN = {"total": 0, "updated": 0, "failures": [], "version_conflicts": 0}

# The most characters of index names one stamp write names: its request line stays
# well inside OpenSearch's default limit on it (http.max_initial_line_length, 4 KB).
_NAMES_PER_WRITE = 3000


def _parts(names: list[str]) -> list[str]:
    """`names` as comma-joined parts of at most _NAMES_PER_WRITE characters each."""
    parts: list[str] = []
    for name in names:
        if parts and len(parts[-1]) + 1 + len(name) <= _NAMES_PER_WRITE:
            parts[-1] += "," + name
        else:
            parts.append(name)
    return parts


def _merged(replies: list) -> dict:
    """The replies of one write sent in parts, as one: counts added, lists joined."""
    out: dict = {}
    for reply in replies:
        for key, value in (reply if isinstance(reply, dict) else {}).items():
            if isinstance(value, bool):
                out[key] = out.get(key, False) or value
            elif isinstance(value, (int, float)):
                out[key] = out.get(key, 0) + value
            elif isinstance(value, list):
                out[key] = out.get(key, []) + value
            else:
                out.setdefault(key, value)
    return out


def _sets_triage(body) -> bool:
    script = body.get("script") if isinstance(body, dict) else None
    source = str(script.get("source", "")) if isinstance(script, dict) else ""
    return bool(_SETS_TRIAGE.search(source))


class StampingClient:
    """An OpenSearch client whose update_by_query scripts stamp `triage.op_id`,
    the enrichment step, wherever they set a `triage.*` field: just before
    each such assignment, so a record the script leaves alone isn't stamped.

    Such a write (a stamp) goes only into indices whose checked-value field is
    mapped keyword: the run `confirm`s them, among the case's indices it listed. A
    stamp into an index with no mapping for the field would map it dynamically as
    text, for good. A stamp is sent to the confirmed indices its expression reaches,
    by name, never by the expression (which could reach an index made after the
    listing), in parts that keep each request line within the cluster's limit; a
    listed index it reaches that isn't confirmed is kept in `withheld`. Until the
    run confirms any, no stamp is sent. Once the run has tried a stamp
    (`attempted`), `look_again` names the indices its listing didn't have
    (`later`). A part the time limit leaves too little for isn't sent: its names
    are kept in `cut_off`."""

    def __init__(self, client, op_id: str):
        self._client, self.op_id = client, op_id
        self._listed: list[str] = []
        self._confirmed: set[str] = set()
        self.withheld: set[str] = set()  # indices (or expressions) a stamp left out this run
        self.unconfirmed: str | None = None  # what kept the run from confirming any
        self.later: set[str] = set()  # indices not in the run's listing, so never stamped
        self.unchecked: str | None = None  # why the run couldn't look for those
        self.cut_off: set[str] = set()  # names a stamp's parts didn't reach by the limit
        self.attempted = False  # a stamp was tried: sent, or kept from every index

    def __getattr__(self, name):
        return getattr(self._client, name)

    def confirm(self, listed, confirmed, unconfirmed: str | None = None) -> None:
        """The case's indices the run listed, and those among them whose checked-value
        field is mapped keyword (by the run, or already); `unconfirmed`, what kept the
        run from confirming any (the listing or the read of the fields failed)."""
        self._listed, self._confirmed = list(listed), set(confirmed)
        self.unconfirmed = unconfirmed

    def look_again(self, names: list[str] | None, why: str = "") -> None:
        """The case's indices listed again at the run's end (None: they couldn't be,
        for `why`). Each the run's listing didn't have (made during the run, or not
        listed) got no stamp from it; each listed one not confirmed got none either."""
        if names is None:
            self.unchecked = why
            return
        self.later.update(n for n in names if n not in self._listed)
        self.withheld.update(n for n in names if n in self._listed and n not in self._confirmed)

    def _into_confirmed(self, index: str) -> list[str]:
        """The index expressions a stamp reaching `index` is sent to: the confirmed
        indices it reaches, by name, in parts (_parts); none when it reaches none of
        them, or nothing is confirmed yet. The listed ones it reaches that aren't
        confirmed are kept in `withheld`, or `index` itself when nothing is confirmed
        and it reaches no listed index."""
        self.attempted = True
        reached = [n for n in self._listed if reaches(index, n)]
        if not self._confirmed:
            self.withheld.update(reached or [index])
            return []
        self.withheld.update(n for n in reached if n not in self._confirmed)
        return _parts([n for n in reached if n in self._confirmed])

    def stamp_targets(self, index: str, body) -> list[str]:
        """The parts a write to `index` is sent as: a stamp's (_into_confirmed), or
        `index` itself for any other write. A caller that runs each as a task sends
        one at a time."""
        return self._into_confirmed(index) if _sets_triage(body) else [index]

    def update_by_query(self, *args, **kw):
        body = kw.get("body")
        if _sets_triage(body):
            script = body["script"]
            params = {**(script.get("params") or {}), "op_id": self.op_id}
            stamped = _SETS_TRIAGE.sub(lambda m: _STAMP + m.group(0), str(script["source"]))
            kw["body"] = {**body, "script": {**script, "params": params, "source": stamped}}
            if args:  # the index, given by position
                kw["index"], args = args[0], args[1:]
            parts = self._into_confirmed(kw.get("index", ""))
            if not parts:
                return dict(_NOTHING_WRITTEN)
            if len(parts) > 1 and kw.get("wait_for_completion") is False:
                raise ValueError("a stamp run as a task is sent one part at a time")
            replies = []
            for i, part in enumerate(parts):
                try:
                    if i:
                        kw = self._time_left(kw)  # each later part: what the limit leaves
                    replies.append(self._client.update_by_query(*args, **{**kw, "index": part}))
                except Exception:
                    if i:  # the parts not written: this one and those after it
                        self.cut_off.update(n for p in parts[i:] for n in p.split(","))
                    raise
            return replies[0] if len(replies) == 1 else _merged(replies)
        return self._client.update_by_query(*args, **kw)

    @staticmethod
    def _time_left(kw: dict) -> dict:
        """`kw` with its request limit cut to what is left of the time limit it keeps
        to (a TimeLeft's `by`), for a part sent after others: the transport times
        each request afresh. One with under a second left isn't sent: it raises
        _PartsCut, the time limit's cut."""
        from opensearch_mcp.client import TimeLeft

        limit = kw.get("request_timeout")
        by = getattr(limit, "by", None)
        if by is None:
            return kw
        left = by - time.monotonic()
        if left < 1:
            raise _PartsCut(
                "not sent: the time limit left too little for the rest of this stamp's parts"
            )
        return {**kw, "request_timeout": TimeLeft(min(float(limit), left), by)}


class _PartsCut(TimeoutError):
    """A part of a stamp the time limit left too little for: not sent, and marked as
    the time limit's cut (client.cut_by_time_limit), as a request it ended is."""

    time_limit_cut = True


def case_writer(audit, case_dir):
    """A writer for `case_dir`'s audit (whichever case is active), under
    `audit`'s name; `audit` itself when the case has no folder."""
    if case_dir is None:
        return audit
    from sift_common.audit import AuditWriter

    name = getattr(audit, "mcp_name", None) or "opensearch-mcp"
    return AuditWriter(mcp_name=name, case_dir_resolver=lambda: case_dir)
