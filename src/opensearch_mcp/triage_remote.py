"""Post-ingest triage enrichment — batch gateway calls + registry persistence rules.

Gateway-dependent: check_file/check_service via windows-triage-mcp.
Gateway-independent: registry persistence R1-R17 via update_by_query.
"""

from __future__ import annotations

import logging
import re
import sys
import time

from opensearchpy import ConnectionTimeout, OpenSearch

from opensearch_mcp.client import (
    REQUEST_TIMEOUT,
    TimeLeft,
    cut_by_time_limit,
    stopped_by_time_limit,
    watch_run,
)
from opensearch_mcp.gateway import call_tool, gateway_available
from opensearch_mcp.winsplit import _program

logger = logging.getLogger(__name__)


def _search_outcome(e: Exception) -> dict:
    """What a triage search that raised leaves: `skipped` (with the error's
    own text) only when the index isn't there; any other error means the
    artifact wasn't enriched, so `failed`; a page of only some shards also says
    what that leaves and what to do next."""
    from opensearchpy.exceptions import NotFoundError

    from opensearch_mcp.case_scope import PageIncomplete

    if isinstance(e, NotFoundError):
        return {"status": "skipped", "reason": str(e)}
    if isinstance(e, PageIncomplete):
        return {
            "status": "failed",
            "reason": (
                f"a page answered for only some shards ({e}): the values past it were not "
                "checked and have no stamp, so this artifact's verdicts are incomplete, not "
                "clean. Tell the examiner; idx_status shows whether a case index or the "
                "cluster is down, and if one is, a run after it recovers checks the rest"
            ),
        }
    return {"status": "failed", "reason": f"search failed: {e}"}


_MAX_CONSECUTIVE_FAILURES = 3
_NAMED = 5  # the writes the time limit stopped that a reply names; the rest it counts


class _WriteFailed(Exception):
    """A verdict write failed after a successful triage lookup."""


class _Unapplied(_WriteFailed):
    """A by-query OpenSearch answered with documents failed, or a task it ended with an
    error: none of it counts as applied. codes: the failed documents' statuses, or the
    task error's type, each named."""

    def __init__(self, what: str, codes: list):
        super().__init__(what + (f" ({_said(codes)})" if codes else ""))
        self.codes = codes


class _Answers(list):
    """What OpenSearch answered a step's writes with: each status or error type a write
    failed with, once each, in order (_answered); and `conflicts`, the documents a by-query
    left unwritten because they changed while it ran (its version_conflicts)."""

    conflicts = 0


def _applied(resp: dict, answered: list | None = None) -> dict:
    """A by-query's reply, or its task's response, when none of its documents failed.
    The documents it left on a version conflict weren't written: added to `answered`."""
    failures = resp.get("failures") if isinstance(resp, dict) else None
    if isinstance(failures, list) and failures:
        codes: list = []
        for f in failures:
            code = f.get("status") if isinstance(f, dict) else None
            if isinstance(code, int) and code not in codes:
                codes.append(code)
        raise _Unapplied(f"{len(failures)} documents failed", codes)
    conflicts = resp.get("version_conflicts") if isinstance(resp, dict) else None
    if isinstance(answered, _Answers) and isinstance(conflicts, int) and conflicts > 0:
        answered.conflicts += conflicts
    return resp


def _conflicted(n: int, what: str, applied: int, counts: dict) -> dict:
    """A step that left `n` documents on a version conflict: incomplete, or failed when
    none of its writes was applied; named, and re-runnable."""
    return {
        "status": "incomplete" if applied else "failed",
        "reason": (
            f"{n} documents changed while {what} (version conflicts) and were left "
            "unwritten; re-run idx_enrich_triage to write them"
        ),
        **counts,
        "version_conflicts": n,
    }


class _TimeLimit(TimeoutError):
    """A stamp write the tool call's time limit kept from starting, or cut off."""


_NOT_STARTED = "not started: too little was left of the tool call's time limit to finish it"
_CUT_OFF = "still running at the tool call's time limit; the cluster may still finish it"


def _write_limit(by) -> dict:
    """The request limit for a stamp write, or a mapping request, that must start
    before `by` (a time.monotonic() value) and is given what is left of it; none,
    and the client's own."""
    if by is None:
        return {}
    left = by - time.monotonic()
    if left < 1:
        raise _TimeLimit(_NOT_STARTED)
    return {"request_timeout": TimeLeft(min(REQUEST_TIMEOUT, left), by)}


_PROBE_LIMIT = 10  # seconds a background run's index refresh and mapping take together


def _not_mapped(refresh_left: float) -> str:
    """Why a background run's mapping request wasn't sent: what used up the time it
    shares with the index refresh."""
    used = (
        "the index refresh used up"
        if refresh_left < 1
        else "the mapping's requests before it used up what the index refresh left of"
    )
    return (
        f"not started: {used} the {_PROBE_LIMIT} s they share, so the triage value field "
        "wasn't mapped keyword there; no stamp goes there this run, and the next run maps it"
    )


def _probe_limit(by, refresh_left: float) -> dict:
    """The request limit for a background run's mapping request: what is left of the
    probe limit it shares with the index refresh (`refresh_left` of it after the
    refresh), ending `by` (a time.monotonic() value). No deadline goes with it: a
    timeout there is the cluster not answering."""
    left = by - time.monotonic()
    if left < 1:
        raise TimeoutError(_not_mapped(refresh_left))
    return {"request_timeout": TimeLeft(left)}


def _unstamped(stamping, mapped_failed: list) -> dict | None:
    """The run's entry for the case's indices (or index expressions, when none could
    be listed) it sent no stamp to, from its stamping client (ops.StampingClient):
    those whose checked-value field it couldn't confirm mapped keyword, with the
    cluster's answer to each one's mapping request that it refused or left
    unanswered (`mapped_failed`, the run's _mapped), those its listing didn't have,
    and those a stamp sent in parts didn't reach by the time limit. None when there
    are none."""
    withheld, later, cut_off = stamping.withheld, stamping.later, stamping.cut_off
    if not (withheld or later or cut_off or stamping.unchecked):
        return None
    errors = {
        m["index"]: m.get("error", "")
        for m in mapped_failed
        if isinstance(m, dict) and m.get("index") in withheld
        and not str(m.get("error", "")).startswith("not started")
    }  # fmt: skip
    parts = []
    if stamping.unconfirmed:
        parts.append(
            f"{stamping.unconfirmed}, so it couldn't confirm the triage value field is "
            "mapped keyword on the indices named here, and wrote no stamp to them"
        )
    elif withheld:
        parts.append(
            f"{len(withheld)} of the case's indices got no stamp this run: their triage "
            "value field couldn't be mapped keyword this run (each one's reason is in _mapped)"
        )
    if errors:
        parts.append(
            f"the cluster refused or didn't answer the mapping on {len(errors)} of them, "
            "each named with its answer in mapping_errors"
        )
    if later:
        parts.append(
            f"{len(later)} weren't in the run's listing of the case's indices (made during "
            "the run, or not listed), so it sent them no stamp"
        )
    if cut_off:
        parts.append(
            f"{len(cut_off)} got no stamp from a write sent in parts that the time limit "
            "stopped before its part reached them"
        )
    if stamping.unchecked:
        parts.append(
            "the run couldn't list the case's indices again at its end to find any made "
            f"during it ({stamping.unchecked}), and any such index got no stamp"
        )
    entry = {
        "status": "incomplete",
        "indices": sorted(withheld | later | cut_off),
        "reason": (
            "; ".join(parts) + ". A stamp into an index without the triage value field "
            "mapped keyword would map it as text for good. A later run stamps each of them "
            "once it's mapped"
        ),
    }
    if errors:
        entry["mapping_errors"] = errors
    return entry


def _look_again(stamping, run, case_id: str, by) -> None:
    """List the case's indices again at the run's end, by every pattern of the case,
    once it has tried a stamp (sent, or kept from every index), so each it couldn't
    stamp is named: one its listing didn't have (made during the run; a stamp names
    its indices), and one it didn't confirm. `by`: the time limit the listing keeps
    to; none, the client's own."""
    from opensearch_mcp.case_scope import (
        CaseScopeError,
        ScopeTimeLimit,
        _index_names,
        case_every_pattern,
    )

    if not stamping.attempted or run.unanswered is not None:
        return
    try:
        names = _index_names(stamping, case_every_pattern(case_id, stamping, by), by)
    except ScopeTimeLimit as e:
        stamping.look_again(None, f"the tool call's time limit: {e}")
        return
    except CaseScopeError as e:
        stamping.look_again(None, str(e))
        return
    stamping.look_again(names, "the listing failed")


def _cut(by, e: Exception) -> str | None:
    """Why a failed stamp write failed, when it was the time limit: a timeout, or a
    connection it kept from opening (the client marks it time_limit_cut), within a
    second of it. Any other failure keeps its own reason."""
    if isinstance(e, _TimeLimit):
        return str(e)
    e = e.__cause__ if isinstance(e, _WriteFailed) else e
    marked = cut_by_time_limit(e)  # the client's: the limit ended it
    timed_out = marked or isinstance(e, (TimeoutError, ConnectionTimeout))
    return _CUT_OFF if timed_out and by is not None and time.monotonic() >= by - 1 else None


def _answered(statuses: list | None, e: Exception) -> None:
    """Keep what OpenSearch answered a failed write with, once each, so the step's reason
    names it: a 5xx status (a run retries none, client.watch_run), and every status of a
    failed document, or a task error's type (_Unapplied)."""
    if statuses is None:
        return
    if isinstance(e, _WriteFailed) and e.__cause__ is not None:  # _ubq's: the client's
        e = e.__cause__
    codes = list(getattr(e, "codes", []))
    code = getattr(e, "status_code", None)  # a TransportError's; "N/A" for a lost connection
    if isinstance(code, int) and code >= 500:
        codes.append(code)
    for code in codes:
        if code not in statuses:
            statuses.append(code)


def _said(statuses: list) -> str:
    return "OpenSearch answered " + ", ".join(str(code) for code in statuses)


def _ubq(client, answered=None, **kw):
    try:
        resp = client.update_by_query(**kw)
    except Exception as e:
        print(f"  WARNING: update_by_query failed: {e}", file=sys.stderr)
        raise _WriteFailed from e
    return _applied(resp, answered)  # documents it failed: _Unapplied, a _WriteFailed


def _loop_result(
    consecutive_failures: int,
    succeeded: bool,
    write_failures: int = 0,
    unwritten: dict | None = None,
    cut: list | None = None,
    answered: list | None = None,
    **counts,
) -> dict:
    """Not 'complete' when a gateway loop stopped on consecutive call failures,
    when every call it made failed, or when verdict writes failed.
    unwritten: the failed writes by verdict; cut: those the time limit stopped, named;
    answered: what OpenSearch answered failed writes with (_answered); an _Answers with
    conflicts makes the step incomplete, or failed when it wrote nothing (_conflicted)."""
    reasons = []
    if consecutive_failures >= _MAX_CONSECUTIVE_FAILURES or (
        consecutive_failures and not succeeded
    ):
        reasons.append(
            "consecutive gateway call failures; windows-triage backend or gateway unavailable"
        )
    if write_failures:
        which = ", ".join(f"{v} {n}" for v, n in sorted((unwritten or {}).items()))
        said = ([which] if which else []) + ([_said(answered)] if answered else [])
        reasons.append(
            f"{write_failures} verdicts could not be written to the index"
            + (f" ({'; '.join(said)})" if said else "")
            + "; re-run idx_enrich_triage to write them"
        )
        counts["write_failures"] = write_failures
    if cut:
        reasons.append(
            f"{len(cut)} of those writes were stopped by the tool call's time limit and count "
            "as unwritten, named in unwritten_at_time_limit. Tell the examiner; a re-run writes "
            "the same verdicts, and at the same cluster pace stops at the same point"
        )
        more = [f"and {len(cut) - _NAMED} more"] if len(cut) > _NAMED else []
        counts["unwritten_at_time_limit"] = cut[:_NAMED] + more
    conflicts = getattr(answered, "conflicts", 0)
    if reasons:
        if conflicts:  # named too, beside what failed
            reasons.append(_conflicted(conflicts, "verdicts were written", 0, {})["reason"])
            counts["version_conflicts"] = conflicts
        return {"status": "failed", "reason": "; ".join(reasons), **counts}
    if conflicts:
        return _conflicted(conflicts, "verdicts were written", counts.get("enriched"), counts)
    return {"status": "complete", **counts}


class _CaseIndices:
    """A case's indices, read through its scope (see case_scope)."""

    def __init__(self, case_id: str, client) -> None:
        self.case_id, self.client = case_id, client


def _index(
    case_ix: _CaseIndices | str, artifact_type: str = "", deadline: float | None = None
) -> str:
    """The case's indices of `artifact_type` (all of them when empty); a
    bare case id reads without the client, so no pre-0.6.4 alias members.
    deadline: each listing is limited by it (case_scope.case_read_scope)."""
    from opensearch_mcp.case_scope import case_read_scope

    if isinstance(case_ix, str):
        return case_read_scope(case_ix, None, artifact_type=artifact_type)
    return case_read_scope(
        case_ix.case_id, case_ix.client, artifact_type=artifact_type, deadline=deadline
    )


_LIMIT_PASSED = (
    "not started: the tool call's time limit had passed. Tell the examiner; "
    "the stamps come from the post-ingest background enrichment, if it ran"
)


def _listing_stop(before: str) -> dict:
    """A step the tool call's time limit stopped while it listed the case's indices."""
    return {
        "status": "failed",
        "reason": (
            f"stopped at the tool call's time limit while listing the case's indices, {before}. "
            "Tell the examiner; the stamps come from the post-ingest background enrichment, "
            "if it ran"
        ),
    }


_NOT_ANSWERING = "not started: cluster not answering"
# The steps after the mapping that need the gateway, in the order enrich_remote runs them.
_GATEWAY_STEPS = (
    "shimcache", "amcache", "evtx_proc", "evtx_proc_path", "tasks", "vol_dlls",
    "evtx_svc", "vol_svcs", "registry_svcs", "registry_run", "registry_activestub",
    "registry_netsh",
)  # fmt: skip


def _ended(results: dict, run, case_id: str, step: str, key: str | None = None) -> bool:
    """Whether the cluster left a request of this run unanswered (`run`, a RunWatch)
    in `step`, the step just run. Then the run ends there: that step's result may be
    partial, each step it hasn't run is named not started, and the run is failed,
    never complete. The watch sends nothing more to the cluster. `key`: the results
    entry of a step that records none of its own (the refresh), named failed."""
    if run.unanswered is None:
        return False
    e, limit = run.unanswered, getattr(run.unanswered, "limit", None)
    what = (
        f"OpenSearch did not answer within {float(limit):.0f} s"
        if isinstance(e, ConnectionTimeout) and limit
        else f"the connection to OpenSearch failed ({e})"
    )
    results["_not_answering"] = {
        "status": "failed",
        "reason": (
            f"stopped at {step}: {what}, so the run ended there and sent nothing more. "
            "That step's result may be partial, the steps after it were not started, and "
            "this run's verdicts are incomplete, not clean. Tell the examiner; re-run the "
            "enrichment once the cluster answers, and it checks the rest"
        ),
    }
    if key:
        results.setdefault(
            key, {"status": "failed", "reason": f"{what}; the run ended at this step"}
        )
    results.setdefault("_mapped", [{"index": _index(case_id), "error": _NOT_ANSWERING}])
    names = ["_cleared", "registry_persistence"]
    if gateway_available():
        names += _GATEWAY_STEPS
    else:
        results.setdefault("_gateway", "not configured — file/service enrichment skipped")
    for name in names:
        results.setdefault(name, {"status": "failed", "reason": _NOT_ANSWERING})
    return True


def enrich_remote(
    client: OpenSearch,
    case_id: str,
    on_progress=None,
    audit=None,
    deadline: float | None = None,
    write_deadline: float | None = None,
) -> dict:
    """Run batch triage enrichment against indexed data.

    The run is a reference step, written before its first write: the rules
    and windows-triage, with their versions. Every triage field group it
    writes carries the step's id (`triage.op_id`).

    deadline (a time.monotonic() value): the paged value reads stop before a
    page that would start after it; none, and they read every page.
    write_deadline (the same): each stamp write starts only before it and is
    given what is left of it (at least 1 s), and one it stops is counted
    unwritten and named; none, and they wait their own.

    On either route, a request the cluster leaves unanswered (a lost connection,
    or a timeout that isn't the time limit) ends the run after its step: every
    later step is named not started, and nothing more is sent (_ended).
    No request in the run is retried, so none is sent twice (watch_run).

    Returns dict with counts per artifact type.
    """
    held: list = []  # the run's stamping client, once made
    with watch_run() as run:
        results = _enrich(client, case_id, on_progress, audit, deadline, write_deadline, run, held)
        if held and isinstance(results, dict) and "error" not in results:
            by = write_deadline if write_deadline is not None else deadline
            _look_again(held[0], run, case_id, by)
    if held and isinstance(results, dict):
        entry = _unstamped(held[0], results.get("_mapped") or [])
        if entry:
            results["_unstamped"] = entry
    return results


def unfinished(results: dict) -> tuple[dict[str, str], dict[str, str]]:
    """The steps of an enrich_remote run that failed, and those it left incomplete, each
    with its reason. A field mapping the cluster refused (`_mapped`, each index with its
    error) is a failed step: a refused write, as a write's failed documents are."""
    failed, incomplete = {}, {}
    for name, r in results.items():
        if isinstance(r, dict) and r.get("status") == "failed":
            failed[name] = r.get("reason", "")
        elif isinstance(r, dict) and r.get("status") == "incomplete":
            incomplete[name] = r.get("reason", "")
    refused = [m for m in results.get("_mapped") or [] if isinstance(m, dict)]
    if refused:
        failed["_mapped"] = "the checked-value field was not mapped on " + "; ".join(
            f"{m.get('index')} ({m.get('error')})" for m in refused
        )
    return failed, incomplete


def _enrich(client, case_id, on_progress, audit, deadline, write_deadline, run, held) -> dict:
    """enrich_remote's run, watched by `run`; its stamping client is put in `held`."""
    from opensearch_mcp import ops
    from opensearch_mcp.case_scope import CaseScopeError, ScopeTimeLimit, scope_of

    try:
        scope_of(case_id)
    except CaseScopeError as e:
        return {"error": str(e)}
    from opensearch_mcp.write_context import case_dir_for

    audit = ops.case_writer(audit, case_dir_for(case_id))  # the enriched case's audit
    try:
        ref = ops.reference_step(
            audit, "enrich_triage", "windows-triage and registry persistence rules",
            _triage_versions(), {"case_id": case_id},
        )  # fmt: skip
    except ops.NoEntry as e:
        return {"error": f"Not enriched: {e}"}
    client = ops.StampingClient(client, ref)  # stamps only indices the mapping confirms
    held.append(client)
    case_ix = _CaseIndices(case_id, client)
    results: dict = {"_reference_op": ref}

    # Refresh indices so aggregations see all recently ingested docs. The listings
    # that name them are limited by it too: one it stops ends the call there.
    def listing_stopped(before: str) -> dict:
        results["_mapped"] = [{"index": _index(case_id), "error": _NOT_STARTED}]
        results["_stopped"] = _listing_stop(before)
        return results

    try:
        pattern = _index(case_ix, deadline=deadline)
    except ScopeTimeLimit:
        return listing_stopped("before any value was checked")
    refreshing = time.monotonic()
    try:
        client.indices.refresh(index=pattern, request_timeout=_PROBE_LIMIT)  # best effort
    except Exception:
        pass
    # what the refresh left of the probe limit a background run's mapping shares with it
    probe_left = _PROBE_LIMIT - (time.monotonic() - refreshing)
    # best effort, but one the cluster didn't answer ends the run
    if _ended(results, run, case_id, "the index refresh before the checks", "_refresh"):
        return results

    try:
        every = _index(case_ix, deadline=deadline)  # the case's indices, mapped below
    except ScopeTimeLimit:
        return listing_stopped("before any value was checked")
    if _ended(results, run, case_id, "reading the case's index names"):  # its listings
        return results

    # Stamps this version no longer writes are removed (events other than process
    # creation and 7045, and values of a service key other than ImagePath);
    # everything else is re-stamped below.
    try:
        results["_cleared"] = _clear_stamps(client, case_ix, deadline)
    except ScopeTimeLimit:  # its listings come before its first clear: nothing was cleared
        results["_mapped"] = [{"index": every, "error": _NOT_STARTED}]  # named, not done
        before = "before clearing retired stamps or checking any value"
        results["_cleared"] = _listing_stop(before)
        return results
    if _ended(results, run, case_id, "clearing retired stamps"):
        return results
    if deadline is not None and time.monotonic() >= deadline:  # nothing after it can start
        cleared = results["_cleared"]  # it may finish at the limit; with conflicts, ran to its end
        done = cleared["status"] == "complete" or "version_conflicts" in cleared
        results["_mapped"] = [{"index": every, "error": _NOT_STARTED}]  # named, not done
        results["_stopped" if done else "_cleared"] = {
            "status": "failed",
            "reason": (
                f"stopped at the tool call's time limit {'after' if done else 'while'} "
                "clearing retired stamps, before any value was checked"
                + ("" if done else "; the clear may still be running on the cluster")
                + ". Tell the examiner; the stamps come from the post-ingest background "
                "enrichment, if it ran"
            ),
        }
        return results

    # An index made before triage recorded the value it judged would map it as text:
    # mapped before the first stamp write, each request within what is left of the
    # tool call's limit, or in a background run (no limit of its own) of what the
    # refresh left of the probe limit; one with too little left isn't sent and is
    # named not started, and the index keeps the mapping it had. Only the indices
    # without it are mapped, so the ones mapped drop out of the next run's work. The
    # stamps go only into the indices it confirms: mapped now, or mapped already.
    from opensearch_mcp.mappings import put_stamp_fields

    value = {"triage.value": {"type": "keyword", "ignore_above": 8191}}
    probe_by = time.monotonic() + probe_left
    mapped = put_stamp_fields(
        client,
        None,
        every,
        value,
        limit=lambda: (
            _write_limit(deadline) if deadline is not None else _probe_limit(probe_by, probe_left)
        ),
        lacking=True,
    )
    results["_mapped"] = mapped["failed"]
    client.confirm(
        mapped.get("listed", []),
        set(mapped.get("present", [])) | set(mapped["patched"]),
        mapped.get("unconfirmed"),
    )
    if _ended(results, run, case_id, "mapping the checked-value field"):
        return results

    # --- Gateway-independent: registry persistence R1-R14, R16 ---
    results["registry_persistence"] = _enrich_registry_persistence(
        client, case_ix, on_progress, deadline
    )
    if _ended(results, run, case_id, "registry persistence"):
        return results

    # --- Gateway-dependent: file + service enrichment ---
    if not gateway_available():
        results["_gateway"] = "not configured — file/service enrichment skipped"
        return results

    # No health pre-check — the first check_file call serves as the
    # availability test. Circuit breaker (3 failures) handles backend down.

    # File enrichment (check_file)
    # Fields with .keyword: dynamically mapped text fields (no explicit template mapping).
    # Fields without: explicitly mapped as keyword in their template.
    # Vol3 pslist/pstree/psscan excluded: ImageFileName is a bare 14-char name
    # (no path) — check_file gives wrong is_system_path, all system procs → SUSPICIOUS.
    # Vol3 dlllist uses Path (full Windows path), not Name (bare DLL name).
    # An evtx process's path is process.executable; a record ingested before
    # that field has it in process.name, so those are read there, once.
    for name, suffix, field, query in [
        ("shimcache", "shimcache", "Path.keyword", "*"),
        ("amcache", "amcache", "FullPath.keyword", "*"),
        ("evtx_proc", "evtx", "process.executable", "event.code:(4688 OR 1)"),
        (
            "evtx_proc_path",
            "evtx",
            "process.name",
            "event.code:(4688 OR 1) AND NOT _exists_:process.executable",
        ),
        ("tasks", "tasks", "task.command", "*"),
        ("vol_dlls", "vol-dlllist", "Path.keyword", "*"),
    ]:
        try:  # the listing that names its indices is limited by it too
            index_pattern = _index(case_ix, suffix, deadline=deadline)
        except ScopeTimeLimit:  # the reply its check gives when stopped before a page
            results[name] = _unread(
                _loop_result(0, False, **_file_counts(name == "tasks"), enriched=0), _NoPage
            )
            continue
        results[name] = _enrich_file_artifact(
            client,
            case_ix,
            index_pattern=index_pattern,
            path_field=field,
            artifact_name=name,
            query=query,
            on_progress=on_progress,
            flags_only=(name == "tasks"),
            hash_field="SHA1.keyword" if name == "amcache" else None,
            command_line=(name == "tasks"),
            deadline=deadline,
            write_deadline=write_deadline,
        )
        if _ended(results, run, case_id, f"the {name} checks"):
            return results

    # Service enrichment (check_service): name plus executable, each doc's own pair.
    # None starts, nor lists its indices, after the time limit; one running at it reads
    # no further page and asks no further service, and each stamp write starts only
    # before the write limit and is given what is left of it.
    for name, suffix, query, extract in [
        ("evtx_svc", "evtx", {"term": {"event.code": 7045}}, _svc_from_7045),
        ("vol_svcs", "vol-svcscan", {"match_all": {}}, _svc_from_svcscan),
        (
            "registry_svcs",
            "registry",
            {
                "bool": {
                    "must": [
                        {"wildcard": {"KeyPath.keyword": "*\\\\Services\\\\*"}},
                        {"term": {"ValueName.keyword": "ImagePath"}},
                    ]
                }
            },
            _svc_from_registry,
        ),
    ]:
        if deadline is not None and time.monotonic() >= deadline:
            results[name] = {"status": "failed", "reason": _LIMIT_PASSED}
            continue
        try:
            index = _index(case_ix, suffix, deadline=deadline)
        except ScopeTimeLimit:
            results[name] = {"status": "failed", "reason": _LIMIT_PASSED}
            continue
        results[name] = _enrich_services(
            client,
            index,
            query,
            extract,
            name,
            on_progress,
            deadline=deadline,
            write_deadline=write_deadline,
        )
        if _ended(results, run, case_id, f"the {name} checks"):
            return results

    # Registry Run keys (check_file on ValueData)
    results["registry_run"] = _enrich_registry_run_keys(
        client, case_ix, on_progress, deadline, write_deadline
    )
    if _ended(results, run, case_id, "the registry_run checks"):
        return results

    # R15: Active Setup StubPath (check_file)
    results["registry_activestub"] = _enrich_registry_check_file(
        client,
        case_ix,
        query_body={
            "bool": {
                "filter": [
                    {"wildcard": {"KeyPath.keyword": "*Active Setup\\\\Installed Components*"}},
                    {"term": {"ValueName.keyword": "StubPath"}},
                ]
            }
        },
        value_field="ValueData",
        artifact_name="registry_activestub",
        on_progress=on_progress,
        deadline=deadline,
        write_deadline=write_deadline,
    )
    if _ended(results, run, case_id, "the registry_activestub checks"):
        return results

    # R17: NetSh Helper DLLs (check_file)
    results["registry_netsh"] = _enrich_registry_check_file(
        client,
        case_ix,
        query_body={
            "bool": {
                "should": [
                    {"wildcard": {"KeyPath.keyword": "*\\\\NetSh*"}},
                    {"wildcard": {"KeyPath.keyword": "*\\\\NetSh\\\\*"}},
                ],
                "minimum_should_match": 1,
            }
        },
        value_field="ValueData",
        artifact_name="registry_netsh",
        on_progress=on_progress,
        dll_filter=True,
        deadline=deadline,
        write_deadline=write_deadline,
    )

    for name in ("registry_svcs", "registry_activestub", "registry_netsh"):
        if results.get(name, {}).get("status") == "empty":
            results[name]["reason"] = (
                "no registry values to check: the key is absent, or the ingested registry "
                "data doesn't include it"
            )
    _ended(results, run, case_id, "the registry_netsh checks")  # the last step, named too
    return results


# ---------------------------------------------------------------------------
# File enrichment (check_file)
# ---------------------------------------------------------------------------


def _triage_versions() -> str:
    """The rules' version (this package's) and the windows-triage database
    build its health reply names (it reads no counts); "unknown" for what
    doesn't answer."""
    from opensearch_mcp import __version__

    triage = "unknown"
    if gateway_available():
        # the gateway prefixes the name with the backend's when another backend
        # (threat intelligence) has a get_health too
        for name in ("get_health", "windows-triage-mcp__get_health"):
            try:
                health = call_tool(name, {}, timeout=10)
            except Exception as e:
                if str(e).startswith("Tool not found"):
                    continue
                break
            if isinstance(health, dict):
                triage = str(health.get("db_version") or "unknown")
            break
    return f"rules opensearch-mcp {__version__}; windows-triage db {triage}"


def _enrich_file_artifact(
    client: OpenSearch,
    case_ix: _CaseIndices | str,
    index_pattern: str,
    path_field: str,
    artifact_name: str,
    query: str = "*",
    on_progress=None,
    flags_only: bool = False,
    hash_field: str | None = None,
    command_line: bool = False,
    deadline: float | None = None,
    write_deadline: float | None = None,
) -> dict:
    """Enrich file-based artifacts in batch via check_file.

    hash_field (Amcache's SHA1): check_file runs once per path and hash, so
    each hash gets its own answer; a missing or empty hash is one more value.
    command_line (a task's command): check_file gets the executable it starts
    and the command itself as before; `checked` counts the values sent and
    `not_checked` those that name no executable; a task whose Command has no
    term to read (see _no_term_tasks) fails the step, as in _too_long."""
    from opensearch_mcp.case_scope import Distinct

    sources = [{"v": {"terms": {"field": path_field}}}]
    sub = None
    if hash_field:  # one value per path and hash; a missing hash is one more
        sources.append({"h": {"terms": {"field": hash_field, "missing_bucket": True}}})
        sub = {"sizes": {"terms": {"field": "Size.keyword", "size": 1}}}
    pages = Distinct(
        client, index_pattern, sources, {"query_string": {"query": query}}, sub, deadline,
        track_total=command_line, allow_no_indices=False,
    )  # fmt: skip

    verdicts: dict = {}
    consecutive_failures = 0
    succeeded = False
    counts = _file_counts(command_line)
    last = None
    docs, read_all = 0, True
    for bucket in pages:
        if consecutive_failures >= _MAX_CONSECUTIVE_FAILURES:
            print(
                f"  WARNING: {consecutive_failures} consecutive gateway failures "
                f"— stopping {artifact_name}",
                file=sys.stderr,
            )
            read_all = False  # the breaker: the values left are unread
            break
        docs += bucket.get("doc_count", 0)
        path = bucket["key"]["v"]
        if path != last:  # a new value (Amcache's pages hold each path's hashes in turn)
            if on_progress and last is None:
                on_progress("triage_start", artifact=artifact_name)
            last = path
            # a command with nothing to send is counted, not checked
            sendable = not command_line or _sends(path, raw=_heads_sent(path))
            counts["checked" if sendable else "not_checked"] += 1
        if command_line:  # its executable, and the command as it was sent before
            sends = _sends(path, raw=_heads_sent(path))
            state = {"failures": consecutive_failures, "ok": succeeded}
            answer = _ask_all(sends, state)
            consecutive_failures, succeeded = state["failures"], state["ok"]
            if answer:
                verdicts[path] = answer
            continue
        # Skip non-path entries (AppX metadata, hex strings, empty)
        if not _heads_sent(path):
            continue
        if hash_field:  # one answer per hash: {hash: result}
            sha1 = str(bucket["key"]["h"] or "")
            size = (bucket.get("sizes", {}).get("buckets") or [{}])[0].get("key", "")
            args, note = _amcache_args(path, sha1, str(size))
            try:
                result = call_tool("check_file", args, timeout=15)
            except Exception:
                result = None
            if not (isinstance(result, dict) and result.get("verdict")):
                consecutive_failures += 1  # no verdict: a failed call
                continue
            consecutive_failures, succeeded = 0, True
            if note:
                result = dict(result, reasons=[*result.get("reasons", []), note])
            verdicts.setdefault(path, {})[sha1] = result
            continue
        try:
            result = call_tool("check_file", {"path": path}, timeout=15)
            answered = bool(result.get("verdict"))  # none: a failed call
            if answered:
                verdicts[path] = _flags_only(result) if flags_only else result
        except Exception:
            answered = False
        if not answered:
            consecutive_failures += 1
            continue
        consecutive_failures, succeeded = 0, True

    # the tasks with no term are in no bucket: their own count, after a whole read alone
    no_term = None
    if command_line and read_all and pages.error is None and not pages.stopped:
        no_term = _no_term_tasks(
            client, index_pattern, query, path_field, max(0, pages.total - docs), deadline
        )
    if last is None and not pages.stopped:
        from opensearchpy.exceptions import NotFoundError

        if pages.error is None:
            return _not_read(no_term, {"status": "empty", "checked": 0})
        if isinstance(pages.error, NotFoundError):
            return {"status": "skipped", "reason": "index not found"}
        print(f"  WARNING: {artifact_name} aggregation failed: {pages.error}", file=sys.stderr)
        return _search_outcome(pages.error)
    if not verdicts:
        return _not_read(
            no_term,
            _unread(_loop_result(consecutive_failures, succeeded, **counts, enriched=0), pages),
        )

    by_hash = {p: v for p, v in verdicts.items() if "verdict" not in v}
    plain = {p: v for p, v in verdicts.items() if "verdict" in v}
    unwritten: dict = {}
    cut: list = []
    answered = _Answers()
    enriched, write_failures = _batch_stamp_verdicts(
        client, index_pattern, path_field, plain, query, unwritten, write_deadline, cut, answered
    )
    if by_hash:
        more, failed = _stamp_by_hash(
            client,
            index_pattern,
            path_field,
            hash_field,
            by_hash,
            unwritten,
            write_deadline,
            cut,
            answered,
        )
        enriched, write_failures = enriched + more, write_failures + failed

    if on_progress:
        on_progress(
            "triage_done",
            artifact=artifact_name,
            checked=counts["checked"],
            enriched=enriched,
        )

    return _not_read(
        no_term,
        _unread(
            _loop_result(
                consecutive_failures, succeeded, write_failures, unwritten=unwritten, cut=cut,
                answered=answered, **counts, enriched=enriched,
            ),
            pages,
        ),
    )  # fmt: skip


def _no_term_tasks(
    client: OpenSearch,
    index_pattern: str,
    query: str,
    field: str,
    gap: int,
    deadline: float | None = None,
) -> tuple[int, str] | None:
    """The tasks with no `field` term (task.command, ignore_above 8191), so in
    no bucket, as (count, reason); None when there are none. They are counted
    by their own search after the read: those with a Command over the cap by
    process.command_line, a text field the parser fills whenever there is a
    Command; a task with no Command (a COM handler) has neither. When that
    count fails (see _count), the reason says so and why, and that some tasks
    may not have been checked; `gap`, the docs the read matched less those its
    pages held, is the number, given as the read's estimate (it can be low).
    That fails the step even at 0."""
    where = f"exists process.command_line and not exists {field}"
    has_command = {"exists": {"field": "process.command_line"}}
    n, failed = _count(
        client,
        index_pattern,
        {
            "bool": {
                "filter": [{"query_string": {"query": query}}, has_command],
                "must_not": [{"exists": {"field": field}}],
            }
        },
        deadline,
    )
    if failed:
        what = f"tasks with no {field} term (no Command, or one over 8191 characters)"
        return gap, _uncounted(what, failed, gap, f"find those with a Command with {where}")
    if not n:
        return None
    return n, (
        f"{n} tasks have a Command over 8191 characters, so no {field} term, and were not "
        f"checked; find them with {where}"
    )


def _count(
    client: OpenSearch, index: str, query: dict, deadline: float | None
) -> tuple[int, str | None]:
    """The docs `query` matches, from a search of its own, as (n, None); or
    (0, why) when that count failed, why in short and never empty: "timed
    out", "N shard(s) failed", "no time left", or the error's first line with
    text (else its type name, else "failed"). Under `deadline` it is given what
    is left, at least 1 s, as a Distinct page is, and with none left it isn't
    made. A connection that deadline kept from opening timed out too."""
    found, kw, why = None, {}, "no time left"
    if deadline is not None:
        left = deadline - time.monotonic()
        kw = {"request_timeout": TimeLeft(max(1.0, min(REQUEST_TIMEOUT, left)), deadline)}
    if deadline is None or left > 0:
        try:
            found = client.search(
                index=index,
                allow_no_indices=False,
                body={"query": query, "size": 0, "track_total_hits": True},
                **kw,
            )
        except Exception as e:
            timed_out = cut_by_time_limit(e) or isinstance(e, (TimeoutError, ConnectionTimeout))
            lines = [line.strip() for line in str(e).splitlines() if line.strip()]
            why = "timed out" if timed_out else [*lines, type(e).__name__][0] or "failed"
    if found is None:
        return 0, why
    # a count only some shards made (timed out, or shards failed) is no count: as one that failed
    failed = (found.get("_shards") or {}).get("failed")
    if found.get("timed_out") or failed:
        return 0, "timed out" if found.get("timed_out") else f"{failed} shard(s) failed"
    n = (found.get("hits") or {}).get("total") or 0
    return (n.get("value", 0) if isinstance(n, dict) else n), None


def _uncounted(what: str, why: str, estimate: int, find: str) -> str:
    """The reason when the count of `what` failed: it says so and why, that
    some may not have been checked, and the read's number only as its
    estimate (none at 0), which can be low when evidence was ingested during
    the read; never "0 ... were not checked"."""
    est = (
        f": the read's estimate is {estimate}, which can be low when evidence was ingested "
        "during the read"
        if estimate
        else ""
    )
    return f"the count of {what} failed ({why}), so some may not have been checked{est}; {find}"


def _not_read(no_term: tuple[int, str] | None, result: dict) -> dict:
    """A tasks result that also counts the tasks with no term. The rule
    _too_long applies to Run values: a value that is there but couldn't be
    read fails the step, counted in too_long, and the reason says how to find
    it (not_checked is only for values with nothing to check)."""
    if not no_term:
        return result
    n, why = no_term
    reason = f"{result['reason']}; {why}" if result.get("reason") else why
    return {**result, "status": "failed", "reason": reason, "too_long": n}


def _unread(result: dict, pages) -> dict:
    """The result, failed when its pages weren't all read: a search error or a
    page of only some shards, or the tool call's time limit."""
    if pages.error is not None:
        why = _search_outcome(pages.error)["reason"]
    elif pages.stopped:
        why = (
            f"stopped at the tool call's time limit after checking {result.get('checked', 0)} "
            "values; the rest get no stamp from this call, and a re-run stops at the same "
            "point. Tell the examiner this case's values exceed one triage call; the stamps "
            "for the rest come from the post-ingest background enrichment, if it ran"
        )
    else:
        return result
    reason = f"{result['reason']}; {why}" if result.get("reason") else why
    return {**result, "status": "failed", "reason": reason}


def _file_counts(command_line: bool) -> dict:
    """A file artifact's counts before its first value."""
    return {"checked": 0, **({"not_checked": 0} if command_line else {})}


class _NoPage:
    """The pages of a read the time limit stopped before the first."""

    error, stopped = None, True


def _batch_stamp_verdicts(
    client: OpenSearch,
    index_pattern: str,
    path_field: str,
    verdicts: dict,
    scope_query: str = "*",
    unwritten: dict | None = None,
    by: float | None = None,
    cut: list | None = None,
    answered: list | None = None,
) -> tuple[int, int]:
    """Batch-stamp verdicts by grouping paths with identical verdicts.

    Groups paths by (verdict, confidence, is_lolbin) and issues
    update_by_query per group using terms queries. Chunks to 500 paths
    per batch to avoid timeouts on large cases. Each write runs as a task
    the call waits on, so one that outlasts the client's read timeout is
    still counted as written. unwritten gets the paths not written, by verdict.
    by (a time.monotonic() value): each write starts only before it and is
    given what is left of it, at least 1 s; cut
    gets each chunk it stops, named; answered, what a failed write was answered with.
    """
    from collections import defaultdict

    # Group paths by stamp key: (verdict, confidence, lolbin)
    groups: dict[tuple, dict] = defaultdict(lambda: {"paths": [], "reasons": []})
    for path, result in verdicts.items():
        verdict_str = result.get("verdict", "UNKNOWN")
        confidence = result.get("confidence", "low")
        is_lolbin = bool(result.get("is_lolbin"))
        key = (verdict_str, confidence, is_lolbin)
        groups[key]["paths"].append(path)
        reasons = result.get("reasons", [])
        if reasons:
            groups[key]["reasons"].append("; ".join(reasons))

    total_updated = 0
    failed_values = 0
    for (verdict_str, confidence, is_lolbin), group in groups.items():
        script_lines = [
            "ctx._source['triage.verdict'] = params.verdict",
            "ctx._source['triage.checked'] = true",
            "ctx._source['triage.confidence'] = params.confidence",
            "ctx._source['triage.value'] = ctx._source[params.vf]",
        ]
        params: dict = {"verdict": verdict_str, "confidence": confidence}
        params["vf"] = path_field.removesuffix(".keyword")  # the value judged
        if is_lolbin:
            script_lines.append("ctx._source['triage.lolbin'] = true")
        else:  # an earlier run's flag, from an answer that no longer gives it
            script_lines.append("ctx._source.remove('triage.lolbin')")

        # For batched paths, stamp a generic reason (individual reasons
        # vary per path but the verdict is the same for all in this group)
        unique_reasons = sorted(set(group["reasons"]))
        if len(unique_reasons) == 1:
            script_lines.append("ctx._source['triage.reason'] = params.reason")
            params["reason"] = unique_reasons[0]
        elif unique_reasons:
            # Multiple distinct reasons in same verdict group — use per-doc
            # reason from a lookup map in params
            script_lines.append(
                "String p = ctx._source.getOrDefault(params.path_field, ''); "
                "if (params.reason_map.containsKey(p)) { "
                "ctx._source['triage.reason'] = params.reason_map.get(p); }"
            )
            params["path_field"] = path_field.replace(".keyword", "")
            params["reason_map"] = {
                p: "; ".join(verdicts[p].get("reasons", []))
                for p in group["paths"]
                if verdicts[p].get("reasons")
            }

        # Chunk paths to avoid timeouts on large cases
        all_paths = group["paths"]
        for i in range(0, len(all_paths), 500):
            chunk = all_paths[i : i + 500]
            chunk_params = dict(params)
            if "reason_map" in chunk_params:
                chunk_params["reason_map"] = {
                    p: params["reason_map"][p] for p in chunk if p in params["reason_map"]
                }
            paths_query = {"terms": {path_field: chunk}}
            try:
                total_updated += _ubq_to_completion(
                    client,
                    index_pattern,
                    {
                        "query": paths_query
                        if scope_query == "*"
                        else {
                            "bool": {
                                "filter": [paths_query, {"query_string": {"query": scope_query}}]
                            }
                        },
                        "script": {
                            "source": "; ".join(script_lines),
                            "lang": "painless",
                            "params": chunk_params,
                        },
                    },
                    by=by,
                    answered=answered,
                    requests_per_second=1000,
                )
            except Exception as e:
                failed_values += len(chunk)
                _answered(answered, e)
                if unwritten is not None:
                    unwritten[verdict_str] = unwritten.get(verdict_str, 0) + len(chunk)
                if cut is not None and (why := _cut(by, e)):
                    n = len(all_paths)
                    cut.append(f"{verdict_str} values {i + 1}-{i + len(chunk)} of {n}, {why}")
                print(
                    f"  WARNING: batch update_by_query failed for {verdict_str}: {e}",
                    file=sys.stderr,
                )

    return total_updated, failed_values


# ---------------------------------------------------------------------------
# Service enrichment (check_service)
# ---------------------------------------------------------------------------


_TRIAGE_FIELDS = [
    "triage.verdict",
    "triage.reason",
    "triage.checked",
    "triage.confidence",
    "triage.lolbin",
    "triage.expected_paths",
    "triage.op_id",  # the enrichment step that wrote them
    "triage.value",  # the value judged
]
_AMCACHE_HASH_LIMIT = 31457280  # Amcache's SHA1 covers only the first 30 MiB of a file


def _clear_stamps(client, case_ix, deadline=None):
    """Remove the stamps this version no longer writes. Its listings are limited
    by `deadline` and come before the first clear: one the limit stops raises
    ScopeTimeLimit with nothing cleared."""
    script = {
        "source": "for (f in params.f) { ctx._source.remove(f) }",
        "lang": "painless",
        "params": {"f": _TRIAGE_FIELDS},
    }
    stamped = {"exists": {"field": "triage.checked"}}
    scopes = [
        (
            _index(case_ix, "evtx", deadline=deadline),
            {
                "bool": {
                    "filter": [stamped],
                    "must_not": [{"terms": {"event.code": [4688, 1, 7045]}}],
                }
            },
        ),
        (
            _index(case_ix, "registry", deadline=deadline),
            {
                "bool": {
                    "filter": [stamped, {"wildcard": {"KeyPath.keyword": "*\\\\Services\\\\*"}}],
                    "must_not": [{"term": {"ValueName.keyword": "ImagePath"}}],
                }
            },
        ),
    ]
    from opensearchpy.exceptions import NotFoundError

    cleared, answered = 0, _Answers()
    for index, query in scopes:
        try:
            cleared += _ubq_to_completion(
                client,
                index=index,
                body={"query": query, "script": script},
                deadline=deadline,
                answered=answered,
            )
        except NotFoundError:
            continue  # no such index: no stamps in it to clear
        except Exception as e:
            return {"status": "failed", "reason": f"retired stamps could not be cleared: {e}"}
    if answered.conflicts:  # those keep their retired stamps
        return _conflicted(
            answered.conflicts, "retired stamps were cleared", cleared, {"cleared": cleared}
        )
    return {"status": "complete", "cleared": cleared}


_CLEAR_WAIT = 3600  # seconds a clear may take before triage gives up on it


def _ubq_to_completion(
    client, index, body, wait=_CLEAR_WAIT, poll=1.0, deadline=None, by=None, answered=None, **kw
) -> int:
    """Run an update_by_query as a task and wait for it, returning its count.

    Called synchronously, a large one outlives the client's read timeout
    (and its response, with one header per batch, can be misread), so the
    caller would carry on, and stamp, while it still runs. Polling the task
    gives the true count, and nothing after it starts first. A deadline (a
    time.monotonic() value) gives the wait what is left of it, and each request
    what is left of it, at least 1 s, as well. `by` is stricter, for a stamp
    write: one its first poll would cut doesn't start, every request it makes
    is given what is left of it, at least 1 s, and one it stops raises
    _TimeLimit.
    answered (an _Answers) gets the documents it left on a version conflict.
    A stamp the client sends in parts (ops.StampingClient.stamp_targets) runs one
    part after another, each its own task; one sent to no index writes nothing."""
    from opensearch_mcp.ops import StampingClient

    if isinstance(client, StampingClient):
        parts = client.stamp_targets(index, body)
        if len(parts) != 1:
            return sum(
                _ubq_to_completion(client, part, body, wait, poll, deadline, by, answered, **kw)
                for part in parts
            )
    if by is not None:
        if by - time.monotonic() < poll + 1:  # the cut below, at its first poll
            raise _TimeLimit(_NOT_STARTED)
        deadline = by

    def limit() -> dict:  # each request's own limit inside the deadline
        if deadline is None:
            return {}
        left = max(1.0, deadline - time.monotonic())
        left = left if by is None else min(REQUEST_TIMEOUT, left)
        return {"request_timeout": TimeLeft(left, deadline)}

    resp = client.update_by_query(
        index=index,
        body=body,
        conflicts="proceed",
        allow_no_indices=True,
        wait_for_completion=False,
        **limit(),
        **kw,
    )
    task = resp.get("task")
    if not task:  # nothing matched an index: no task was started
        return _applied(resp, answered).get("updated", 0)
    end = time.monotonic() + wait if deadline is None else min(time.monotonic() + wait, deadline)
    while True:
        status = client.tasks.get(task_id=task, **limit())
        if status.get("completed"):
            if error := status.get("error"):
                kind = error.get("type") if isinstance(error, dict) else None
                what = error.get("reason", error) if isinstance(error, dict) else error
                raise _Unapplied(str(what), [kind] if kind else [])
            return _applied(status.get("response", {}), answered).get("updated", 0)
        if by is not None and time.monotonic() + poll + 1 > end:  # no poll that would end past it
            raise _TimeLimit(_CUT_OFF)
        if time.monotonic() > end:
            raise TimeoutError(f"still running after {wait} s (task {task})")
        time.sleep(poll)


# What check_file can be given for a command line: the executable it starts
_EXE_EXTS = (".exe", ".com", ".bat", ".cmd", ".scr", ".dll", ".cpl", ".msc", ".ps1",
             ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".pif", ".msi")  # fmt: skip
_EXE_END = re.compile("(" + "|".join(map(re.escape, _EXE_EXTS)) + r")(?=\s)", re.I)


def _heads_sent(value: str) -> bool:
    """A value check_file is given as it is: one starting with \\, / or X:."""
    return bool(value) and (value[0] in "\\/" or (len(value) > 1 and value[1] == ":"))


def _a_path(value: str) -> bool:
    """A path windows-triage can read: rooted, on a drive, or %NAME%-led."""
    return _heads_sent(value) or bool(re.match(r"%[^%\s]+%", value))


def _executable_of(value: str) -> str | None:
    """The executable a command line starts (a RunOnceEx "||cmd" or
    "file|Function", a quoted path, or the shortest prefix ending in an
    executable extension before a space), or None when that isn't a path."""
    s = (value or "").strip()
    if "|" in s:
        s = s.lstrip("|").split("|", 1)[0].strip()
    if s.startswith('"'):
        s = s[1:].split('"', 1)[0]
    elif m := _EXE_END.search(s):
        s = s[: m.end()]
    return s if _a_path(s) else None


def _rundll32_runs(tail: str) -> str | None:
    """The DLL rundll32 loads, read from its command tail as rundll32 reads it
    (Wine's parse_arguments): a quoted name to its closing quote, commas and
    all; an unquoted one to the first space, comma or tab."""
    tail = tail.lstrip(" \t")
    if tail.startswith('"'):
        end = tail.find('"', 1)
        return tail[1:end] if end > 0 else None  # an unclosed quote names nothing
    return re.split(r"[ ,\t]", tail, maxsplit=1)[0] or None


# The file a program runs, by the program's name: one rule each, given the
# line after the program as the program itself reads it. A program with no
# rule here runs no file of its own (its line is still checked)
_RUNS = {"rundll32": _rundll32_runs, "rundll32.exe": _rundll32_runs}


def _target_of(value: str) -> str | None:
    """The file a command line runs, by its program's rule, when that is a
    path with an executable extension."""
    line = (value or "").strip()
    program, end = _program(line)
    rule = _RUNS.get(program.replace("/", "\\").rsplit("\\", 1)[-1].lower())
    target = rule(line[end:]) if rule else None
    return target if target and target.lower().endswith(_EXE_EXTS) and _a_path(target) else None


def _sends(value: str, raw: bool = True) -> list[str]:
    """What check_file is given for a command line: its executable, the file
    it runs by its program's rule, and the value itself when `raw` (as it was
    sent before, so no answer is lost)."""
    picks = [_executable_of(value), _target_of(value), value if raw else None]
    return list(dict.fromkeys(p for p in picks if p))


_WORSE = {"SUSPICIOUS": 2, "UNKNOWN": 1}
_SURER = {"high": 3, "medium": 2, "low": 1}


def _ask_all(values: list[str], state: dict) -> dict | None:
    """check_file on each value, flags only: the worse answer (SUSPICIOUS,
    then UNKNOWN, then the rest; of equal verdicts, the higher confidence),
    with the LOLBin flag if any answer had it. A raise, a reply that isn't
    a dict, or a reply with no verdict (windows-triage's own errors come
    back that way) is a failed call. A value is answered only when every
    reply carries a verdict; otherwise it fails as one failed call, and
    nothing is written. `state` carries the loop's consecutive call failures
    and whether any value was answered."""
    if not values or state["failures"] >= _MAX_CONSECUTIVE_FAILURES:
        return None
    replies = []
    for value in values:
        try:
            reply = call_tool("check_file", {"path": value}, timeout=15)
        except Exception:
            reply = None
        if not isinstance(reply, dict):
            state["failures"] += 1
            return None
        replies.append(reply)
    answers = [_flags_only(r) for r in replies if r.get("verdict")]
    if len(answers) < len(replies):
        state["failures"] += 1
        return None
    state["failures"], state["ok"] = 0, True
    worst = max(
        answers,
        key=lambda a: (_WORSE.get(a.get("verdict"), 0), _SURER.get(a.get("confidence"), 0)),
    )
    return dict(worst, is_lolbin=True) if any(a.get("is_lolbin") for a in answers) else worst


def _flags_only(result: dict) -> dict:
    """An entry that only names a file: keep SUSPICIOUS and the LOLBin flag, never EXPECTED."""
    if not str(result.get("verdict", "")).startswith("EXPECTED"):
        return result
    reasons = [
        "Target file: " + "; ".join(result.get("reasons", [])),
        "The entry itself is not compared to a baseline",
    ]
    return dict(result, verdict="UNKNOWN", confidence="low", reasons=reasons)


def _amcache_args(path: str, sha1: str, size: str) -> tuple[dict, str | None]:
    """check_file's arguments for one Amcache path and SHA1, and a note when
    the hash isn't passed (none recorded, or past what Amcache hashes)."""
    if len(sha1) != 40 or not all(c in "0123456789abcdefABCDEF" for c in sha1):
        return {"path": path}, "Hash not compared: Amcache recorded no SHA1 for this entry"
    if size.isdigit() and int(size) > _AMCACHE_HASH_LIMIT:
        return {"path": path}, "Hash not compared: Amcache hashes only the first 30 MiB of a file"
    return {"path": path, "hash": sha1}, None


def _stamp_by_hash(
    client,
    index_pattern,
    path_field,
    hash_field,
    by_hash,
    unwritten=None,
    by=None,
    cut=None,
    answered=None,
) -> tuple[int, int]:
    """Stamp each doc with the answer for its own path and hash; a doc with
    no hash, or an empty one, takes the "" answer. Each write runs as a task
    the call waits on; unwritten gets the paths not written, by verdict (a
    path whose hashes have different verdicts counts once, as "A/B"). by,
    cut and answered as for _batch_stamp_verdicts."""
    source_path = path_field.removesuffix(".keyword")
    source_hash = hash_field.removesuffix(".keyword")
    script = (
        "def m = params.m.get(ctx._source[params.pf]); "
        "def h = ctx._source[params.hf]; "
        "def r = m == null ? null : m.get(h == null ? '' : h.toString()); "
        "if (r == null) { ctx.op = 'noop' } else { "
        "ctx._source['triage.verdict'] = r.v; ctx._source['triage.checked'] = true; "
        "ctx._source['triage.value'] = ctx._source[params.pf]; "
        "ctx._source['triage.confidence'] = r.c; ctx._source['triage.reason'] = r.r; "
        "if (r.l) { ctx._source['triage.lolbin'] = true } "
        "else { ctx._source.remove('triage.lolbin') } }"
    )
    updated = failed = 0
    paths = list(by_hash)
    for i in range(0, len(paths), 500):
        chunk = paths[i : i + 500]
        m = {
            p: {
                h: {
                    "v": r["verdict"],
                    "c": r.get("confidence", "low"),
                    "r": "; ".join(r.get("reasons", [])),
                    "l": bool(r.get("is_lolbin")),
                }
                for h, r in by_hash[p].items()
            }
            for p in chunk
        }
        try:
            updated += _ubq_to_completion(
                client,
                index_pattern,
                {
                    "query": {"terms": {path_field: chunk}},
                    "script": {
                        "source": script,
                        "lang": "painless",
                        "params": {"m": m, "pf": source_path, "hf": source_hash},
                    },
                },
                by=by,
                answered=answered,
                requests_per_second=1000,
            )
        except Exception as e:
            print(f"  WARNING: update_by_query failed: {e}", file=sys.stderr)
            failed += len(chunk)
            _answered(answered, e)
            if cut is not None and (why := _cut(by, e)):
                cut.append(f"values {i + 1}-{i + len(chunk)} of {len(paths)} by hash, {why}")
            if unwritten is not None:
                for p in chunk:
                    v = "/".join(sorted({r["verdict"] for r in by_hash[p].values()}))
                    unwritten[v] = unwritten.get(v, 0) + 1
    return updated, failed


def _svc_from_registry(src):
    return src.get("KeyPath", "").replace("/", "\\").rsplit("\\", 1)[-1], src.get("ValueData", "")


def _svc_from_7045(src):
    ed = src.get("winlog.event_data", {})
    return (ed.get("ServiceName"), ed.get("ImagePath", "")) if isinstance(ed, dict) else (None, "")


def _svc_from_svcscan(src):
    """The registry's ImagePath first: the in-memory Binary still shows the old
    executable until a hijacked service restarts. Binary when it's the only one
    and names a file (a driver object isn't one)."""
    registry = (src.get("Binary (Registry)") or "").strip()
    memory = (src.get("Binary") or "").strip()
    is_file = memory and not memory.lower().startswith(("\\driver\\", "\\filesystem\\"))
    return src.get("Name"), registry or (memory if is_file else "")


class _PartialRead(RuntimeError):
    """A scroll failed after its first page: some matching docs were not read."""


class _ReadStopped(RuntimeError):
    """A read the tool call's time limit ended before its last page."""


def _services_stopped(where: str) -> str:
    """The reason of a services step the tool call's time limit stopped `where`."""
    return (
        f"stopped at the tool call's time limit {where}; the rest get no stamp from this "
        "call, and a re-run stops at the same point. Tell the examiner; their stamps come "
        "from the post-ingest background enrichment, if it ran"
    )


def _all_hits(client, index, query, deadline=None):
    """Every hit for the query, read in pages through a scroll. A failure
    after the first page raises _PartialRead. With a deadline (a time.monotonic()
    value), as a Distinct page: each request is given what is left of it, at least
    1 s, no
    page starts past it, and one that fails there, or that the client marked as the
    time limit's cut (stopped_by_time_limit), is a stop, raising _ReadStopped."""

    def limit() -> dict:
        if deadline is None:
            return {}
        left = deadline - time.monotonic()
        # Named limit: a services step can end up to ~2 s after its deadline
        # (1 s minimum per page request, plus a short scroll clear).
        return {"request_timeout": TimeLeft(max(1.0, min(REQUEST_TIMEOUT, left)), deadline)}

    def past() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    try:
        resp = client.search(
            index=index,
            allow_no_indices=False,
            scroll="2m",
            body={"query": query, "size": 1000},
            **limit(),
        )
    except Exception as e:
        if stopped_by_time_limit(e, deadline):
            raise _ReadStopped(str(e)) from e
        raise
    scroll_id = resp.get("_scroll_id")
    try:
        while resp["hits"]["hits"]:
            yield from resp["hits"]["hits"]
            if not scroll_id:
                break
            if past():
                raise _ReadStopped("no page starts past the time limit")
            try:
                resp = client.scroll(scroll_id=scroll_id, scroll="2m", **limit())
            except Exception as e:
                if stopped_by_time_limit(e, deadline):
                    raise _ReadStopped(str(e)) from e
                raise _PartialRead(str(e)) from e
            scroll_id = resp.get("_scroll_id", scroll_id)
    finally:
        if scroll_id:
            try:
                client.clear_scroll(scroll_id=scroll_id, **limit())
            except Exception:
                pass


def _enrich_services(
    client,
    index,
    query,
    extract,
    artifact_name,
    on_progress=None,
    deadline=None,
    write_deadline=None,
):
    """check_service once per (name, executable string); the verdict goes only
    to the docs that carry that pair. Every matching doc is read.

    deadline (a time.monotonic() value): the read's pages are given what is left
    of it, at least 1 s (_all_hits),
    and no service is asked about after it; a read it stops checks nothing, those
    left unasked are counted in not_asked, and either way the step fails, saying so.
    write_deadline (the same): each stamp write starts only before it and is
    given what is left of it, and one it stops is counted unwritten and named
    (_write_limit, _cut).
    None, and neither limits the step."""
    try:
        hits = list(_all_hits(client, index, query, deadline))
    except _ReadStopped:
        where = "while reading the services, before checking any"
        return {"status": "failed", "checked": 0, "reason": _services_stopped(where)}
    except _PartialRead as e:
        return {"status": "failed", "reason": f"not every matching document could be read: {e}"}
    except Exception as e:
        return _search_outcome(e)
    if not hits:
        return {"status": "empty", "checked": 0}
    groups: dict = {}
    for h in hits:
        name, image_path = extract(h["_source"])
        if name:
            groups.setdefault((name, image_path or ""), []).append(h["_id"])
    if on_progress:
        on_progress("triage_start", artifact=artifact_name)
    enriched = write_failures = consecutive_failures = unanswered = asked = 0
    answered = _Answers()
    cut: list = []
    succeeded = stopped = False
    for (name, image_path), ids in groups.items():
        if consecutive_failures >= _MAX_CONSECUTIVE_FAILURES:
            break
        if deadline is not None and time.monotonic() >= deadline:
            stopped = True
            break
        asked += 1
        args = {"service_name": name}
        if image_path:
            args["binary_path"] = image_path
        try:
            verdict = call_tool("check_service", args, timeout=15)
            consecutive_failures = 0
            succeeded = True
            if not verdict.get("verdict"):  # an error answer, not a verdict
                unanswered += 1
                continue
            params = {
                "verdict": verdict["verdict"],
                "confidence": verdict.get("confidence", "low"),
                "reason": "; ".join(verdict.get("reasons", [])),
                "value": image_path or name,
            }
            resp = _ubq(
                client,
                answered,
                index=index,
                body={
                    "query": {"ids": {"values": ids}},
                    "script": {
                        "source": "ctx._source['triage.verdict'] = params.verdict; "
                        "ctx._source['triage.checked'] = true; "
                        "ctx._source['triage.confidence'] = params.confidence; "
                        "ctx._source['triage.value'] = params.value; "
                        "ctx._source['triage.reason'] = params.reason",
                        "lang": "painless",
                        "params": params,
                    },
                },
                conflicts="proceed",
                requests_per_second=1000,
                **_write_limit(write_deadline),
            )
            enriched += resp.get("updated", 0)
        except (_WriteFailed, _TimeLimit) as e:
            write_failures += 1
            _answered(answered, e)
            if why := _cut(write_deadline, e):
                cut.append(f"the service {name!r}, {why}")
        except Exception:
            consecutive_failures += 1
    checked = asked if stopped else len(groups)
    if on_progress:
        on_progress("triage_done", artifact=artifact_name, checked=checked, enriched=enriched)
    left = {"not_asked": len(groups) - asked} if stopped else {}
    result = _loop_result(
        consecutive_failures,
        succeeded,
        write_failures,
        cut=cut,
        answered=answered,
        checked=checked,
        **left,
        enriched=enriched,
    )
    if stopped:
        why = _services_stopped(f"after checking {asked} of {len(groups)} services")
        reason = f"{result['reason']}; {why}" if result.get("reason") else why
        result = {**result, "status": "failed", "reason": reason}
    if unanswered:
        why = f"{unanswered} check_service calls returned no verdict"
        reason = f"{result['reason']}; {why}" if result.get("reason") else why
        result = {**result, "status": "failed", "reason": reason, "unanswered": unanswered}
    return result


# ---------------------------------------------------------------------------
# Registry Run keys (check_file on ValueData)
# ---------------------------------------------------------------------------


def _enrich_registry_run_keys(
    client, case_ix, on_progress=None, deadline=None, write_deadline=None
):
    """Enrich registry Run key entries (Run, RunOnce, RunOnceEx, RunServices,
    RunServicesOnce) with check_file: each value, and the executable it starts.
    A value over 256 characters has no keyword term, so the aggregation can't
    read it: those are counted (`too_long`) and fail the step."""
    from opensearch_mcp.case_scope import Distinct, ScopeTimeLimit

    try:  # a listing the limit stopped is a read stopped before its first page
        index = _index(case_ix, "registry", deadline=deadline)
    except ScopeTimeLimit:
        return _unread(_loop_result(0, False, checked=0, enriched=0), _NoPage)
    run_keys = [
        {"wildcard": {"KeyPath.keyword": f"*\\\\{key}"}}
        for key in ("Run\\\\*", "Run", "RunOnce", "RunOnce\\\\*", "RunOnceEx\\\\*",
                    "RunServices", "RunServicesOnce")
    ]  # fmt: skip
    query = {
        "bool": {
            "should": run_keys,
            "minimum_should_match": 1,
            "filter": [{"exists": {"field": "ValueData"}}],
        }
    }
    sources = [{"v": {"terms": {"field": "ValueData.keyword"}}}]
    pages = Distinct(
        client, index, sources, query, deadline=deadline, track_total=True,
        allow_no_indices=False,
    )  # fmt: skip

    enriched = 0
    write_failures = 0
    cut: list = []
    answered = _Answers()
    checked = docs = 0
    state = {"failures": 0, "ok": False}
    read_all = True
    for bucket in pages:
        if state["failures"] >= _MAX_CONSECUTIVE_FAILURES:
            read_all = False  # the breaker: the values left are unread, not too long
            break
        if on_progress and not checked:
            on_progress("triage_start", artifact="registry_run")
        checked, docs = checked + 1, docs + bucket.get("doc_count", 0)
        value_data = bucket["key"]["v"]
        if not value_data.strip():
            continue
        verdict = _ask_all(_sends(value_data), state)
        if verdict:
            reasons = verdict.get("reasons", [])
            script_lines = [
                "ctx._source['triage.verdict'] = params.verdict",
                "ctx._source['triage.checked'] = true",
                "ctx._source['triage.confidence'] = params.confidence",
                "ctx._source['triage.value'] = params.value",
            ]
            params: dict = {
                "verdict": verdict["verdict"],
                "confidence": verdict.get("confidence", "low"),
                "value": value_data,
            }
            if reasons:
                script_lines.append("ctx._source['triage.reason'] = params.reason")
                params["reason"] = "; ".join(reasons)
            if verdict.get("is_lolbin"):
                script_lines.append("ctx._source['triage.lolbin'] = true")
            else:  # an earlier run's flag, from an answer that no longer gives it
                script_lines.append("ctx._source.remove('triage.lolbin')")
            try:
                resp = client.update_by_query(
                    index=index,
                    body={
                        "query": {
                            "bool": {
                                "should": run_keys,
                                "minimum_should_match": 1,
                                "filter": [{"term": {"ValueData.keyword": value_data}}],
                            }
                        },
                        "script": {
                            "source": "; ".join(script_lines),
                            "lang": "painless",
                            "params": params,
                        },
                    },
                    conflicts="proceed",
                    requests_per_second=1000,
                    **_write_limit(write_deadline),
                )
                enriched += _applied(resp, answered).get("updated", 0)
            except Exception as e:
                write_failures += 1
                _answered(answered, e)
                if why := _cut(write_deadline, e):
                    cut.append(f"the value {value_data!r}, {why}")
                print(
                    f"  WARNING: update_by_query failed for Run key: {e}",
                    file=sys.stderr,
                )

    # values with no keyword term (over 256 characters) are in no bucket: their own count,
    # after a whole read alone; one that fails gives the read's gap and fails the step
    too_long, uncounted = 0, None
    if read_all and not (pages.error or pages.stopped):
        unkeyed = {"exists": {"field": "ValueData.keyword"}}
        n, uncounted = _count(
            client, index, {"bool": {**query["bool"], "must_not": [unkeyed]}}, deadline
        )
        too_long = max(0, pages.total - docs) if uncounted else n
    if not checked and not pages.stopped:
        if pages.error is not None:
            return _search_outcome(pages.error)
        return _too_long({"status": "empty", "checked": 0}, too_long, uncounted)
    if on_progress:
        on_progress(
            "triage_done",
            artifact="registry_run",
            checked=checked,
            enriched=enriched,
        )
    return _too_long(
        _unread(
            _loop_result(
                state["failures"], state["ok"], write_failures, cut=cut, checked=checked,
                answered=answered, enriched=enriched,
            ),
            pages,
        ),
        too_long, uncounted,
    )  # fmt: skip


def _too_long(result: dict, n: int, uncounted: str | None = None) -> dict:
    """A result that also says how many Run-key values were too long to read.
    `uncounted`: why their count failed; n is then the read's gap, given as
    its estimate, and the step fails even at 0."""
    if not n and not uncounted:
        return result
    find = "find them with exists ValueData and not exists ValueData.keyword under the Run keys"
    if uncounted:
        why = _uncounted("Run-key values over 256 characters", uncounted, n, find)
    else:
        why = f"{n} Run-key values are over 256 characters and were not checked; {find}"
    reason = f"{result['reason']}; {why}" if result.get("reason") else why
    return {**result, "status": "failed", "reason": reason, "too_long": n}


# ---------------------------------------------------------------------------
def _enrich_registry_check_file(
    client,
    case_ix,
    query_body,
    value_field,
    artifact_name,
    on_progress=None,
    dll_filter=False,
    deadline=None,
    write_deadline=None,
):
    """Enrich registry entries by calling check_file on a value field.

    Used for R15 (Active Setup StubPath) and R17 (NetSh helper DLLs).
    """
    from opensearch_mcp.case_scope import Distinct, ScopeTimeLimit

    try:  # a listing the limit stopped is a read stopped before its first page
        index = _index(case_ix, "registry", deadline=deadline)
    except ScopeTimeLimit:
        return _unread(_loop_result(0, False, checked=0, enriched=0), _NoPage)
    query = {"bool": {"must": [query_body, {"exists": {"field": value_field}}]}}
    sources = [{"v": {"terms": {"field": f"{value_field}.keyword"}}}]
    pages = Distinct(client, index, sources, query, deadline=deadline, allow_no_indices=False)

    enriched = 0
    write_failures = 0
    cut: list = []
    answered = _Answers()
    checked = 0
    state = {"failures": 0, "ok": False}
    for bucket in pages:
        if state["failures"] >= _MAX_CONSECUTIVE_FAILURES:
            break
        if on_progress and not checked:
            on_progress("triage_start", artifact=artifact_name)
        checked += 1
        value = bucket["key"]["v"]
        if not value.strip():
            continue
        if dll_filter and not value.lower().endswith(".dll"):
            continue
        # a StubPath is a command line: its executable and what it runs too; a NetSh
        # value is the DLL
        verdict = _ask_all([value] if dll_filter else _sends(value), state)
        if not verdict:
            continue
        try:
            reasons = verdict.get("reasons", [])
            script_lines = [
                "ctx._source['triage.verdict'] = params.verdict",
                "ctx._source['triage.checked'] = true",
                "ctx._source['triage.confidence'] = params.confidence",
                "ctx._source['triage.value'] = params.value",
            ]
            params: dict = {
                "verdict": verdict["verdict"],
                "confidence": verdict.get("confidence", "low"),
                "value": value,
            }
            if reasons:
                script_lines.append("ctx._source['triage.reason'] = params.reason")
                params["reason"] = "; ".join(reasons)
            if verdict.get("is_lolbin"):
                script_lines.append("ctx._source['triage.lolbin'] = true")
            else:  # an earlier run's flag, from an answer that no longer gives it
                script_lines.append("ctx._source.remove('triage.lolbin')")
            resp = _ubq(
                client,
                answered,
                index=index,
                body={
                    # Only the documents this loop selected: another rule's
                    # verdict on a document holding the same value stays
                    "query": {
                        "bool": {
                            "filter": [query_body, {"term": {f"{value_field}.keyword": value}}]
                        }
                    },
                    "script": {
                        "source": "; ".join(script_lines),
                        "lang": "painless",
                        "params": params,
                    },
                },
                conflicts="proceed",
                requests_per_second=1000,
                **_write_limit(write_deadline),
            )
            enriched += resp.get("updated", 0)
        except (_WriteFailed, _TimeLimit) as e:
            write_failures += 1
            _answered(answered, e)
            if why := _cut(write_deadline, e):
                cut.append(f"the value {value!r}, {why}")

    if not checked and not pages.stopped:
        if pages.error is not None:
            return _search_outcome(pages.error)
        return {"status": "empty", "checked": 0}
    if on_progress:
        on_progress(
            "triage_done",
            artifact=artifact_name,
            checked=checked,
            enriched=enriched,
        )
    return _unread(
        _loop_result(
            state["failures"],
            state["ok"],
            write_failures,
            cut=cut,
            answered=answered,
            checked=checked,
            enriched=enriched,
        ),
        pages,
    )


# Registry persistence R1-R17 (no gateway — pure update_by_query)
# ---------------------------------------------------------------------------

# The fields a persistence rule stamps
_RULE_STAMP_FIELDS = ["triage.verdict", "triage.reason", "triage.checked", "triage.value"]
# else-branch of a rule script: remove the rule's own earlier stamp, leave any other alone
_UNSTAMP_OWN = """{
    if (ctx._source['triage.reason'] instanceof String
            && ctx._source['triage.reason'].startsWith(params.prefix)) {
        for (String f : params.fields) { ctx._source.remove(f); }
    } else { ctx.op = 'noop'; }
}"""


def _enrich_registry_persistence(client, case_ix, on_progress=None, deadline=None):
    """Flag registry persistence mechanisms via update_by_query.

    Implements R1-R14, R16. R15 (Active Setup) and R17 (NetSh) use
    check_file gateway calls and are handled in enrich_remote().

    No gateway calls — queries OpenSearch directly. Runs even when
    gateway is unavailable. With a deadline (a time.monotonic() value), no
    rule starts after it and each is given what is left of it; a listing it
    stopped starts none.
    """
    from opensearch_mcp.case_scope import ScopeTimeLimit

    try:
        index = _index(case_ix, "registry", deadline=deadline)
    except ScopeTimeLimit:
        return {"status": "failed", "reason": _LIMIT_PASSED}
    total_updated = 0
    rules_failed = 0
    no_data: list[str] = []

    not_run = 0
    answered = _Answers()  # what OpenSearch answered failed rules with, and the conflicts

    def by_query(**kw):  # inside the tool call's time limit, when it has one
        nonlocal not_run
        if deadline is not None:
            if (left := deadline - time.monotonic()) < 1:
                not_run += 1
                raise TimeoutError
            kw["request_timeout"] = TimeLeft(min(left, REQUEST_TIMEOUT), deadline)
        try:
            # documents it failed: not applied; ones it left on a conflict: in answered
            return _applied(client.update_by_query(**kw), answered)
        except Exception as e:
            if cut_by_time_limit(e):  # the deadline stopped it, as it stops one not started
                not_run += 1
            _answered(answered, e)
            raise

    def _seen(resp, name):  # a rule whose query matched no row had nothing to check
        if not resp.get("total", 0):
            no_data.append(name)

    probe_limit = 10  # its own short limit, or less when the deadline is nearer
    if deadline is not None:
        probe_limit = TimeLeft(max(1, min(10, deadline - time.monotonic())), deadline)
    try:  # no registry index: say so, not "complete, 0"
        client.search(  # a probe: its own short limit
            index=index, body={"size": 0}, allow_no_indices=False, request_timeout=probe_limit
        )
    except Exception as e:
        if cut_by_time_limit(e):  # the deadline stopped it: no rule could start
            return {
                "status": "failed",
                "reason": (
                    f"{_NOT_STARTED}. Tell the examiner: a later run of the triage enrichment "
                    "applies the persistence rules when the cluster answers in time, as the "
                    "post-ingest background enrichment does, if it ran"
                ),
            }
        return _search_outcome(e)

    rules = [
        # R1: IFEO Debugger (T1546.012)
        {
            "query": {
                "bool": {
                    "must": [
                        {"wildcard": {"KeyPath.keyword": "*Image File Execution Options*"}},
                        {"term": {"ValueName.keyword": "Debugger"}},
                        {"exists": {"field": "ValueData"}},
                    ]
                }
            },
            "reason_prefix": "IFEO debugger: ",
        },
        # R2: Silent Process Exit Monitor (T1546.012)
        {
            "query": {
                "bool": {
                    "must": [
                        {"wildcard": {"KeyPath.keyword": "*SilentProcessExit*"}},
                        {"term": {"ValueName.keyword": "MonitorProcess"}},
                        {"exists": {"field": "ValueData"}},
                    ]
                }
            },
            "reason_prefix": "SilentProcessExit monitor: ",
        },
        # R3: AppInit_DLLs (T1546.010)
        {
            "query": {
                "bool": {
                    "must": [
                        {"wildcard": {"KeyPath.keyword": "*CurrentVersion\\\\Windows*"}},
                        {"term": {"ValueName.keyword": "AppInit_DLLs"}},
                        {"exists": {"field": "ValueData"}},
                    ]
                }
            },
            "reason_prefix": "AppInit_DLLs: ",
        },
        # R6: Winlogon mpnotify (T1547.004)
        {
            "query": {
                "bool": {
                    "must": [
                        {"wildcard": {"KeyPath.keyword": "*Winlogon*"}},
                        {"term": {"ValueName.keyword": "mpnotify"}},
                        {"exists": {"field": "ValueData"}},
                    ]
                }
            },
            "reason_prefix": "Winlogon mpnotify: ",
        },
        # R11: Print Monitors (T1547.010)
        # NOTE: R8-R10 (LSA packages) handled separately below (need Painless set logic)
        {
            "query": {
                "bool": {
                    "must": [
                        {"wildcard": {"KeyPath.keyword": "*Print\\\\Monitors*"}},
                        {"term": {"ValueName.keyword": "Driver"}},
                        {"exists": {"field": "ValueData"}},
                    ]
                }
            },
            "reason_prefix": "Print Monitor DLL: ",
            # the monitors Windows itself registers (bare names, loaded from System32)
            "known": [
                "localspl.dll",
                "tcpmon.dll",
                "usbmon.dll",
                "apmon.dll",
                "appmon.dll",
                "fxsmon.dll",
            ],
        },
        # R12: Command Processor AutoRun (T1546)
        {
            "query": {
                "bool": {
                    "must": [
                        {"wildcard": {"KeyPath.keyword": "*Command Processor*"}},
                        {"term": {"ValueName.keyword": "AutoRun"}},
                        {"exists": {"field": "ValueData"}},
                    ]
                }
            },
            "reason_prefix": "cmd.exe AutoRun: ",
        },
        # R13: Explorer Load (T1547.001)
        {
            "query": {
                "bool": {
                    "must": [
                        {"wildcard": {"KeyPath.keyword": "*CurrentVersion\\\\Windows*"}},
                        {"term": {"ValueName.keyword": "Load"}},
                        {"exists": {"field": "ValueData"}},
                    ]
                }
            },
            "reason_prefix": "Explorer Load: ",
        },
        # R16: Terminal Services InitialProgram (T1547.001)
        {
            "query": {
                "bool": {
                    "must": [
                        {"wildcard": {"KeyPath.keyword": "*Terminal Services*"}},
                        {"term": {"ValueName.keyword": "InitialProgram"}},
                        {"exists": {"field": "ValueData"}},
                    ]
                }
            },
            "reason_prefix": "TS InitialProgram: ",
        },
    ]

    # Simple rules: a non-empty value, not one Windows itself sets → SUSPICIOUS. A value
    # that no longer qualifies loses this rule's earlier stamp (and only this rule's).
    for rule in rules:
        try:
            resp = by_query(
                index=index,
                body={
                    "query": rule["query"],
                    "script": {
                        "source": """
                            String v = ctx._source['ValueData'].toString().trim();
                            if (v.length() > 0 && !params.known.contains(v.toLowerCase())) {
                                ctx._source['triage.verdict'] = 'SUSPICIOUS';
                                ctx._source['triage.value'] = ctx._source['ValueData'];
                                ctx._source['triage.reason'] =
                                    params.prefix + ctx._source['ValueData'];
                                ctx._source['triage.checked'] = true;
                            } else """
                        + _UNSTAMP_OWN,
                        "lang": "painless",
                        "params": {
                            "prefix": rule["reason_prefix"],
                            "known": rule.get("known", []),
                            "fields": _RULE_STAMP_FIELDS,
                        },
                    },
                },
                conflicts="proceed",
                requests_per_second=1000,
            )
            total_updated += resp.get("updated", 0)
            _seen(resp, rule["reason_prefix"].removesuffix(": "))
        except Exception:
            rules_failed += 1

    # R8-R10: LSA packages — flag non-default entries
    _LSA_DEFAULTS = (
        "msv1_0 kerberos schannel wdigest tspkg pku2u cloudap negoextender scecli rassfm"
    ).split()
    for lsa_value_name, lsa_label in [
        ("Authentication Packages", "Authentication Packages"),
        ("Security Packages", "Security Packages"),
        ("Notification Packages", "Notification Packages"),
    ]:
        try:
            resp = by_query(
                index=index,
                body={
                    "query": {
                        "bool": {
                            "must": [
                                {"wildcard": {"KeyPath.keyword": "*Control\\\\Lsa*"}},
                                {"term": {"ValueName.keyword": lsa_value_name}},
                                {"exists": {"field": "ValueData"}},
                            ]
                        }
                    },
                    "script": {
                        "source": """
                            String val = ctx._source['ValueData'].toString().toLowerCase();
                            val = val.replace('"', '').trim();
                            String[] entries = /[\\n| ]+/.split(val);
                            List unknown = new ArrayList();
                            for (String e : entries) {
                                String trimmed = e.trim();
                                if (trimmed.length() > 0 && !params.known.contains(trimmed)) {
                                    unknown.add(trimmed);
                                }
                            }
                            if (unknown.size() > 0) {
                                ctx._source['triage.verdict'] = 'SUSPICIOUS';
                                ctx._source['triage.value'] = ctx._source['ValueData'];
                                String r = params.label + ': ' + String.join(', ', unknown);
                                ctx._source['triage.reason'] = r;
                                ctx._source['triage.checked'] = true;
                            } else """
                        + _UNSTAMP_OWN,
                        "lang": "painless",
                        "params": {
                            "known": _LSA_DEFAULTS,
                            "label": f"Non-default {lsa_label}",
                            "prefix": f"Non-default {lsa_label}: ",
                            "fields": _RULE_STAMP_FIELDS,
                        },
                    },
                },
                conflicts="proceed",
                requests_per_second=1000,
            )
            total_updated += resp.get("updated", 0)
            _seen(resp, lsa_label)
        except Exception as exc:
            rules_failed += 1
            logger.debug("Registry rule failed: %s", exc)

    # R4: Winlogon Shell — conditional (not explorer.exe → SUSPICIOUS)
    try:
        resp = by_query(
            index=index,
            body={
                "query": {
                    "bool": {
                        "must": [
                            {"wildcard": {"KeyPath.keyword": "*Winlogon*"}},
                            {"term": {"ValueName.keyword": "Shell"}},
                            {"exists": {"field": "ValueData"}},
                        ]
                    }
                },
                "script": {
                    "source": """
                        String val = ctx._source['ValueData'].toLowerCase().trim();
                        if (val.length() == 0) { ctx.op = 'noop'; return; }
                        int idx = val.lastIndexOf('\\\\');
                        String filename = idx >= 0 ? val.substring(idx + 1) : val;
                        if (!filename.equals('explorer.exe')) {
                            ctx._source['triage.verdict'] = 'SUSPICIOUS';
                            ctx._source['triage.value'] = ctx._source['ValueData'];
                            String vd = ctx._source.getOrDefault('ValueData', '');
                            ctx._source['triage.reason'] = params.prefix + vd;
                            ctx._source['triage.checked'] = true;
                        } else {
                            ctx.op = 'noop';
                        }
                    """,
                    "lang": "painless",
                    "params": {"prefix": "Winlogon Shell: "},
                },
            },
            conflicts="proceed",
            requests_per_second=1000,
        )
        total_updated += resp.get("updated", 0)
        _seen(resp, "Winlogon Shell")
    except Exception as exc:
        rules_failed += 1
        logger.debug("Registry rule failed: %s", exc)

    # R5: Winlogon Userinit — conditional (not userinit.exe → SUSPICIOUS)
    try:
        resp = by_query(
            index=index,
            body={
                "query": {
                    "bool": {
                        "must": [
                            {"wildcard": {"KeyPath.keyword": "*Winlogon*"}},
                            {"term": {"ValueName.keyword": "Userinit"}},
                            {"exists": {"field": "ValueData"}},
                        ]
                    }
                },
                "script": {
                    "source": """
                        String val = ctx._source['ValueData'].toLowerCase().trim();
                        if (val.length() == 0) { ctx.op = 'noop'; return; }
                        if (val.endsWith(',')) { val = val.substring(0, val.length() - 1).trim(); }
                        if (!val.endsWith('userinit.exe')) {
                            ctx._source['triage.verdict'] = 'SUSPICIOUS';
                            ctx._source['triage.value'] = ctx._source['ValueData'];
                            String vd = ctx._source.getOrDefault('ValueData', '');
                            ctx._source['triage.reason'] = params.prefix + vd;
                            ctx._source['triage.checked'] = true;
                        } else {
                            ctx.op = 'noop';
                        }
                    """,
                    "lang": "painless",
                    "params": {"prefix": "Winlogon Userinit: "},
                },
            },
            conflicts="proceed",
            requests_per_second=1000,
        )
        total_updated += resp.get("updated", 0)
        _seen(resp, "Winlogon Userinit")
    except Exception as exc:
        rules_failed += 1
        logger.debug("Registry rule failed: %s", exc)

    # R7: BootExecute — conditional (anything but Windows' own autochk entries → SUSPICIOUS)
    try:
        resp = by_query(
            index=index,
            body={
                "query": {
                    "bool": {
                        "must": [
                            {"wildcard": {"KeyPath.keyword": "*Session Manager*"}},
                            {"term": {"ValueName.keyword": "BootExecute"}},
                            {"exists": {"field": "ValueData"}},
                        ]
                    }
                },
                "script": {
                    "source": """
                        String val = ctx._source['ValueData'].toString().trim();
                        // Windows' own entries, one or more: `autocheck autochk`, its
                        // switches (/q, /k:C, /p), then all volumes (*) or one (\\??\\C:)
                        String[] t = val.length() == 0 ? new String[0]
                            : /\\s+/.split(val.toLowerCase());
                        boolean dflt = true;
                        int i = 0;
                        while (dflt && i < t.length) {
                            dflt = i + 2 < t.length
                                && t[i] == 'autocheck' && t[i + 1] == 'autochk';
                            i += 2;
                            while (dflt && i < t.length && t[i].startsWith('/')) { i++; }
                            dflt = dflt && i < t.length
                                && (t[i] == '*' || (t[i].startsWith('\\\\??\\\\')
                                    && t[i].length() > 4));
                            i++;
                        }
                        if (!dflt) {
                            ctx._source['triage.verdict'] = 'SUSPICIOUS';
                            ctx._source['triage.value'] = ctx._source['ValueData'];
                            ctx._source['triage.reason'] = params.prefix + val;
                            ctx._source['triage.checked'] = true;
                        } else """
                    + _UNSTAMP_OWN,
                    "lang": "painless",
                    "params": {"prefix": "BootExecute: ", "fields": _RULE_STAMP_FIELDS},
                },
            },
            conflicts="proceed",
            requests_per_second=1000,
        )
        total_updated += resp.get("updated", 0)
        _seen(resp, "BootExecute")
    except Exception as exc:
        rules_failed += 1
        logger.debug("Registry rule failed: %s", exc)

    # R14: Screensaver — conditional (non-.scr or outside System32 → SUSPICIOUS)
    try:
        resp = by_query(
            index=index,
            body={
                "query": {
                    "bool": {
                        "must": [
                            {"wildcard": {"KeyPath.keyword": "*Control Panel\\\\Desktop*"}},
                            {"term": {"ValueName.keyword": "SCRNSAVE.EXE"}},
                            {"exists": {"field": "ValueData"}},
                        ]
                    }
                },
                "script": {
                    "source": """
                        String val = ctx._source['ValueData'].toLowerCase().trim();
                        if (val.length() == 0) { ctx.op = 'noop'; return; }
                        boolean suspicious = false;
                        String reason = '';
                        if (!val.endsWith('.scr')) {
                            suspicious = true;
                            reason = 'Screensaver non-.scr: ' + ctx._source['ValueData'];
                        } else if (val.contains('\\\\') && !val.contains('system32')
                                   && !val.contains('winsxs')) {
                            suspicious = true;
                            reason = 'Screensaver outside System32: ' + ctx._source['ValueData'];
                        }
                        if (suspicious) {
                            ctx._source['triage.verdict'] = 'SUSPICIOUS';
                            ctx._source['triage.value'] = ctx._source['ValueData'];
                            ctx._source['triage.reason'] = reason;
                            ctx._source['triage.checked'] = true;
                        } else {
                            ctx.op = 'noop';
                        }
                    """,
                    "lang": "painless",
                },
            },
            conflicts="proceed",
            requests_per_second=1000,
        )
        total_updated += resp.get("updated", 0)
        _seen(resp, "Screensaver")
    except Exception as exc:
        rules_failed += 1
        logger.debug("Registry rule failed: %s", exc)

    if on_progress:
        on_progress(
            "triage_done",
            artifact="registry_persistence",
            checked=0,
            enriched=total_updated,
        )
    result: dict = {"status": "complete", "enriched": total_updated}
    if no_data:
        result["rules_without_data"] = no_data
        result["note"] = (
            f"{len(no_data)} of 15 rules had no registry values to check "
            f"({', '.join(no_data)}): the value is absent, or the ingested registry data "
            "doesn't include it (the scan doesn't read user hives, NTUSER.DAT)"
        )
    if rules_failed:
        reason = f"{rules_failed} persistence rules could not be applied"
        if answered:
            reason += f" ({_said(answered)})"
        if not_run:
            reason += (
                f"; {not_run} of them were stopped by the tool call's time limit, before they "
                "started or while they ran, so the registry values they check have no "
                "persistence verdict from this run, and a rule running at the limit may "
                "still finish on the cluster. "
                "Tell the examiner: a later run of the triage enrichment applies them when "
                "the cluster answers in time, as the post-ingest background enrichment does, "
                "if it ran; that has no overall deadline, though each of its requests keeps "
                "its own limit"
            )
        result.update(status="failed", reason=reason, rules_failed=rules_failed)
    if answered.conflicts:  # incomplete, or failed when no rule's write was applied
        what = _conflicted(answered.conflicts, "persistence flags were written", total_updated, {})
        if result["status"] == "failed":
            result["reason"] += f"; {what['reason']}"
        else:
            result.update(status=what["status"], reason=what["reason"])
        result["version_conflicts"] = answered.conflicts
    return result
