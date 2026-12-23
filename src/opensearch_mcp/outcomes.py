"""What became of each step's records on this run, for the outcome entry
written after them (`params.outcome`): how many were sent, how many the
indices store under the step once refreshed, and how many were lost: rejected
in bulk, or read from the file but not understood by its parser. A search
that found nothing rules something out only over ingests whose outcome says
none were lost and as many are stored as it counted.

Records skipped on purpose (a time window, reduced event ids, a parser's own
noise filter) are not lost: the step's own params say what it was asked for.
"""

from __future__ import annotations

import threading

from opensearch_mcp import write_context as wc

_lock = threading.Lock()
_tally: dict[str, dict] = {}

V = 1  # params.outcome's form


def _blank() -> dict:
    return {"sent": 0, "bulk_failed": 0, "unreadable": 0, "incomplete": [], "indices": set(),
            "into": set(), "client": None}  # fmt: skip


def _of(step: str) -> dict:
    return _tally.setdefault(step, _blank())


def written(client, actions: list[dict], failed: int) -> None:
    """After a bulk write: each step's records sent and the indices they went
    to. A batch's failures count against every step in it (exact for a batch
    of one step's records, never fewer for one of several)."""
    by: dict[str, list] = {}
    for a in actions:
        sid = str((a.get("_source") or {}).get("vhir.ingest_audit_id") or "")
        if sid:
            n = by.setdefault(sid, [0, set()])
            n[0] += 1
            n[1].add(str(a.get("_index") or ""))
    with _lock:
        for sid, (n, indices) in by.items():
            t = _of(sid)
            t["sent"] += n
            t["bulk_failed"] += failed
            t["indices"] |= indices - {""}
            t["client"] = client


def unreadable(n: int = 1, step: str = "", index: str = "") -> None:
    """Records a parser read but couldn't understand, so never indexed: lost
    to the step (`step`, else the one open on this thread), whose records go
    to `index`."""
    step = step or wc.current_op()
    if step and n:
        with _lock:
            t = _of(step)
            t["unreadable"] += n
            t["into"] |= {index} - {""}


def incomplete(why: str, step: str = "", index: str = "") -> None:
    """A part of the step's input that was never read (a truncated log, files
    of an artifact not read): its records, however many, are lost."""
    step = step or wc.current_op()
    if step and why:
        with _lock:
            t = _of(step)
            t["incomplete"].append(why)
            t["into"] |= {index} - {""}


def into(step: str, index: str) -> None:
    """Step `step` is written, to index into `index`: its outcome names that
    index even if it fails before its first record (a search of the index
    then knows of it)."""
    if step:
        with _lock:
            _of(step)["into"] |= {str(index or "")} - {""}


def tallied(step: str) -> bool:
    with _lock:
        return step in _tally


def outcome(step: str, failed: str = "", index: str = "") -> dict:
    """The step's `params.outcome`, from its tally (taken: it is written
    once): sent, stored (counted after a refresh; None when that failed), lost
    (bulk_failed + unreadable), what was never read, its indices, and whether
    it failed. `index` is the one the step was to write, when it wrote none."""
    with _lock:
        t = _tally.pop(step, None) or _blank()
    indices = sorted(t["indices"] | t["into"] | ({index} - {""}))
    stored: int | None = 0
    if t["indices"] and t["client"] is not None:  # records were sent: count what's stored
        try:
            client = t["client"]
            names = ",".join(sorted(t["indices"]))  # the ones it wrote to
            client.indices.refresh(index=names)
            answer = client.count(
                index=names, body={"query": {"term": {"vhir.ingest_audit_id": step}}}
            )
            stored = answer["count"] if isinstance(answer.get("count"), int) else None
        except Exception:  # counting never fails the ingest: the grade then can't trust it
            stored = None
    return {
        "v": V,
        "sent": t["sent"],
        "stored": stored,
        "lost": t["bulk_failed"] + t["unreadable"],
        "bulk_failed": t["bulk_failed"],
        "unreadable": t["unreadable"],
        "incomplete": list(t["incomplete"]),
        "indices": indices,
        "failed": failed,
    }


def summary(o: dict) -> str:
    """The outcome in words, for the entry's result_summary."""
    if o["failed"]:
        return o["failed"]
    words = [f"{o['sent']} sent", f"{o['stored'] if o['stored'] is not None else '?'} stored"]
    if o["bulk_failed"]:
        words.append(f"{o['bulk_failed']} bulk failed")
    if o["unreadable"]:
        words.append(f"{o['unreadable']} unreadable")
    words += o["incomplete"]
    return ", ".join(words)
