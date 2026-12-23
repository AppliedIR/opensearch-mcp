"""OpenSearch MCP server — 17 tools for forensic evidence querying, ingest, and enrichment."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import time
from pathlib import Path

import pydantic_core
from mcp.server.fastmcp import FastMCP
from opensearchpy.exceptions import (
    AuthenticationException,
    AuthorizationException,
    ConnectionTimeout,
    RequestError,
    TransportError,
)
from opensearchpy.exceptions import ConnectionError as OSConnectionError
from sift_common import NOTE as _SHOWN_NOTE
from sift_common import (
    REPLY_BYTES,
    close_tool_arguments,
    fit_reply,
    show_tool_replies,
    visible_surrogates,
)
from sift_common.audit import AuditWriter, CaseResolution, is_case

from opensearch_mcp.client import REQUEST_TIMEOUT, TimeLeft, get_client
from opensearch_mcp.ingest_counts import NOTE as _COUNTS_NOTE
from opensearch_mcp.ingest_counts import describe as _describe_counts
from opensearch_mcp.ingest_status import _LIVE, left_out
from opensearch_mcp.ingest_status import MAX_RUNNING as _MAX_RUNNING
from opensearch_mcp.paths import members

logger = logging.getLogger(__name__)


def _validate_index(index: str) -> str | None:
    """Validate all index segments start with 'case-'. Returns error or None."""
    if not index or not index.strip():
        return "Index parameter must not be empty"
    for segment in index.split(","):
        segment = segment.strip()
        if not segment:
            continue
        if not segment.startswith("case-"):
            return (
                f"Index segment '{segment}' must start with 'case-' "
                "(security: blocks access to system indices)"
            )
    return None


server = FastMCP("opensearch-mcp")
audit = AuditWriter(mcp_name="opensearch-mcp")

# --- Enrichment Token Budget: Layer 11 shimcache/amcache decay ---
_shimcache_reminder_count = 0


def _add_shimcache_reminder(resp: dict, index_pattern: str, docs: list) -> None:
    """Add discipline reminder when query hits shimcache/amcache indices."""
    global _shimcache_reminder_count
    hits = (
        "shimcache" in index_pattern
        or "appcompatcache" in index_pattern
        or "amcache" in index_pattern
    )
    if not hits and docs:
        hits = any(
            "shimcache" in d.get("_index", "")
            or "appcompatcache" in d.get("_index", "")
            or "amcache" in d.get("_index", "")
            for d in docs
        )
    if not hits:
        return
    _shimcache_reminder_count += 1
    if _shimcache_reminder_count <= 2:
        resp["discipline_reminder"] = (
            "IMPORTANT: Shimcache and Amcache prove FILE PRESENCE only, "
            "never execution. The 'Executed' column in AppCompatCacheParser "
            "is unreliable on all Windows versions — do not use it to prove "
            "or disprove execution. To prove execution: check Prefetch, "
            "RegRipper BAM plugin (rip.pl -r SYSTEM -p bam — Windows 10 1709+ only, "
            "entries expire after 7 days, local executables only), UserAssist "
            "(rip.pl -r NTUSER.DAT -p userassist), or process creation "
            "events (EID 4688, Sysmon EID 1)."
        )
    else:
        resp["discipline_reminder"] = "Shimcache/Amcache = PRESENCE only, not execution."


def _elapsed_seconds(ing: dict) -> float:
    """A finished run's own elapsed_seconds. A live run's status writes don't
    pass it, so its time is counted from `started` (UTC when it names no zone)."""
    stored = ing.get("elapsed_seconds", 0)
    if ing.get("status") not in _LIVE:
        return stored
    from datetime import datetime, timezone

    try:
        started = datetime.fromisoformat(str(ing.get("started", "")))
    except ValueError:
        return stored
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    return max(stored, (datetime.now(timezone.utc) - started).total_seconds())


# --- Enrichment Token Budget: Layer 9 investigation hints decay ---
_hints_delivered: set[tuple[str, str]] = set()  # (case, hint) already returned


def _add_investigation_hints(resp: dict, artifacts: dict, case: str) -> None:
    """Add investigation hints to idx_case_summary. Each hint is given once per
    case, the first time its artifact type is there; the pointer after."""
    hints = []
    art_keys = set(artifacts.keys())
    has_mft = any("mft" in k for k in art_keys)
    has_usn = any("usn" in k or "usnjournal" in k for k in art_keys)
    has_evtx = any("evtx" in k for k in art_keys)
    has_prefetch = any("prefetch" in k or "pecmd" in k for k in art_keys)
    if has_mft:
        hints.append(
            "MFT indexed: timestomped, deleted and alternate-stream files. suggest_tools for "
            "mft gives its patterns; idx_case_summary with include_fields, its fields."
        )
    if has_usn:
        hints.append(
            "USN journal indexed: file creates, renames and deletes. "
            + (  # only the EZ usn index has no event time; delim-/json- copies map one
                "It has no event time, so time windows skip it: search its own index by its "
                "update time. "
                if "usn" in art_keys
                else ""
            )
            + "suggest_tools for usn gives its patterns."
        )
    if has_evtx:
        hints.append(
            "EVTX indexed: logons, process creation, service installs. suggest_tools for evtx "
            "gives its patterns; idx_aggregate on event.code, the overview."
        )
    if has_prefetch and has_mft:
        hints.append(
            "Prefetch and MFT indexed: a prefetched program whose MFT entry is no longer in use "
            "ran and was then deleted. suggest_tools for prefetch gives its cross-checks."
        )

    if not hints:
        return
    hints = [h for h in hints if (case, h) not in _hints_delivered]
    if not hints:  # the pointer names only the types this case has
        held = [n for n, has in (("MFT", has_mft), ("USN", has_usn), ("evtx", has_evtx)) if has]
        resp["investigation_hints"] = [
            f"{'/'.join(held)} indexed: suggest_tools for each gives its investigation patterns"
        ]
        return

    # Budget: sort by doc count, keep top 3, cap at 500 chars
    def _doc_count(hint: str) -> int:
        for art_name, art_info in artifacts.items():
            if isinstance(art_info, dict) and art_name in hint.lower():
                return art_info.get("docs", 0)
        return 0

    hints.sort(key=_doc_count, reverse=True)
    kept: list[str] = []
    total = 0
    for hint in hints:
        if total + len(hint) > 500 and kept:
            break
        kept.append(hint)
        total += len(hint)
        if len(kept) >= 3:
            break

    resp["investigation_hints"] = kept
    _hints_delivered.update((case, h) for h in kept)


# Where the rules' alerts are, in words (the leads count them at _HAYABUSA_TOP_QUERY's levels)
_HAYABUSA_ROUTE = (
    "idx_search over the case's Hayabusa indices finds the alerts of level high and above"
)
_LEADS_ADVICE = {
    "suspicious": (
        "Values triage judged SUSPICIOUS on this host: the artifacts of up to three of the "
        "indices holding each, its records and why; a fifth number counts the other indices "
        "holding it, when there are any. SUSPICIOUS says a value is not the Windows default at "
        "that place, not that it is malicious: check each one before it becomes a finding. "
        "list_playbooks on forensic-mcp names the playbook that fits it."
    ),
    "rules": (
        "The Hayabusa rules high and above that fired most on this host, by count. A rule match "
        f"is a lead to check, not a finding: {_HAYABUSA_ROUTE}."
    ),
}
_UNREAD_ADVICE = (
    "The leads in these artifacts' indices could not be counted, so they are missing from these "
    "leads, not absent: look in each with idx_search for the records triage judged SUSPICIOUS."
)
_UNVALUED_ADVICE = (  # 8,191: triage.value's ignore_above (triage_remote and the templates)
    "Values triage judged SUSPICIOUS in these artifacts are missing from these leads, not "
    "absent, for one of two causes. Triage judged them before it recorded which value it judged: "
    "running idx_enrich_triage again records them. Or a value is longer than 8,191 characters, "
    "so a search for it finds nothing: once its records are found another way, by host, time "
    "or a shorter field, in the indices named, idx_get_event reads them; for a value this long, "
    "name triage.value as its field to get it whole, in parts."
)
_DETECTIONS_ADVICE = (
    "The Hayabusa alerts in these indices could not be counted, so their rules are missing from "
    f"these leads, not absent: {_HAYABUSA_ROUTE}."
)
_LEADS_LEFT_OUT = (
    "The leads (each host's suspicious values and top rules) are left out to fit beside the "
    "first artifact type: {}."
)
_LEADS_ELSEWHERE = {  # by include_fields: where the AI finds them then
    True: "this tool returns them with include_fields false",
    False: f"{_HAYABUSA_ROUTE}, and idx_search finds the records triage judged SUSPICIOUS",
}


def _case_leads(client, cid: str, scope, names=(), beside=None) -> dict | None:
    """Per host, the top 3 values triage judged SUSPICIOUS (the value each stamp records) and
    the top 3 Hayabusa rules high and above, fitted to a quarter of the reply, and to `beside`
    (the reply's size with them, when given): each list shortens before any host is left out.
    An artifact stamped before triage recorded the value it judged, or that a count could not
    read, is named with what to do for what it holds: never left out silently. {} when there
    are none; None when even the shortest leads don't fit beside (the caller says so)."""
    from fnmatch import fnmatchcase

    from opensearch_mcp.case_scope import artifact_type
    from opensearch_mcp.triage_remote import _index

    unread: set = set()
    dark: set = set()  # the Hayabusa indices the rules count could not read

    def covered(index) -> set:  # the case's indices (names) an index expression reads
        return {n for n in names if any(fnmatchcase(n, p) for p in index.split(","))}

    def ask(index, query, aggs, into=unread) -> dict:
        if not index:  # no scope: never the whole cluster
            return {}
        try:
            got = client.search(index=index, body={"size": 0, "query": query, "aggs": aggs})
        except Exception as e:  # the shards it names, else all it read (a timeout, a reset)
            info = getattr(e, "info", None)
            info = info.get("error", {}) if isinstance(info, dict) else {}
            failed = info.get("failed_shards", []) if isinstance(info, dict) else []
            named = {f.get("index") for f in failed if isinstance(f, dict)}
            into.update(covered(index) if not named or None in named else named)  # as "?" below
            return {}
        parts, gap = _gap_parts(got)  # the indices it names, else all it read
        named = set(gap["failed_indices"])  # (a timeout, a red index, a failure with no index)
        into.update(covered(index) if len(parts) > bool(named) or "?" in named else named)
        return got.get("aggregations", {})

    def per_host(index, query, field, inner=None, into=unread, wide=False):
        terms = {"field": field, "size": 3, **({"shard_size": 100} if wide else {})}
        top = {"terms": terms, **({"aggs": inner} if inner else {})}
        aggs = {"h": {"terms": {"field": "host.id", "size": 1000}, "aggs": {"v": top}}}
        found = ask(index, query, aggs, into).get("h", {}).get("buckets", [])
        return [
            (h["key"], h.get("doc_count", 0), h.get("v", {}).get("buckets", [])) for h in found
        ]

    hosts: dict = {}
    # Each shard returns at most shard_size values per host (100 here), so the values chosen
    # can miss one and the counts beside them can miss records: a second pass over exactly the
    # values chosen counts them whole. a: up to three of the indices holding a value; m: how
    # many hold it (approximate above 3000, the cardinality's precision_threshold)
    why = {"r": {"top_hits": {"size": 1, "_source": ["triage.reason"]}},
           "a": {"terms": {"field": "_index", "size": 3}},
           "m": {"cardinality": {"field": "_index"}}}  # fmt: skip
    judged = {"term": {"triage.verdict": "SUSPICIOUS"}}
    picked = per_host(_index(cid), judged, "triage.value", wide=True)
    chosen = {h: [v["key"] for v in vs] for h, _, vs in picked if vs}
    each = {h: {"bool": {"filter": [{"term": {"host.id": h}}, {"terms": {"triage.value": vs}}]}}
            for h, vs in chosen.items()}  # fmt: skip
    exact = {"p": {"filters": {"filters": each}, "aggs": {"v": {"terms": {
        "field": "triage.value", "size": 3}, "aggs": why}}}}  # fmt: skip
    gap: set = set()  # pass 2 from only some shards: a lower bound, so no row
    # pass 2 leaves out the indices pass 1 could not read: named already, they'd drop every row
    again = ",".join([_index(cid), *(f"-{n}" for n in sorted(unread))])
    counted = ask(again, judged, exact, gap).get("p", {}).get("buckets", {}) if each else {}
    gap |= covered(_index(cid)) if gap else set()  # every row goes: name every index it asked
    unread |= gap
    counted = {} if gap else counted
    for host in chosen:
        found = counted.get(host, {}) if isinstance(counted, dict) else {}
        values = found.get("v", {}).get("buckets", [])
        for v in sorted(values, key=lambda b: (-b["doc_count"], b["key"])):  # the exact counts
            hit = (v["r"]["hits"]["hits"] or [{}])[0].get("_source", {})
            where = sorted({artifact_type(a["key"], scope) for a in v["a"]["buckets"]})
            row = [v["key"], where, v["doc_count"], hit.get("triage.reason", "")]
            more = v.get("m", {}).get("value", 0) - len(v["a"]["buckets"])
            row += [more] if more > 0 else []  # the other indices holding it
            hosts.setdefault(host, {}).setdefault("suspicious", []).append(row)
    top = {"query_string": {"query": _HAYABUSA_TOP_QUERY}}
    rules_ix = _hayabusa_index(case_id=cid, client=client)
    alerts: dict = {}  # each host's alerts high and above, more than its top 3 rules can hold
    for host, n, rules in per_host(rules_ix, top, "RuleTitle", into=dark, wide=True):
        if rules:
            alerts[host] = n
            hosts.setdefault(host, {})["rules"] = [[b["key"], b["doc_count"]] for b in rules]
    unvalued = {"bool": {"filter": [judged], "must_not": [{"exists": {"field": "triage.value"}}]}}
    stamped = ask(_index(cid), unvalued, {"a": {"terms": {"field": "_index", "size": 1000}}})
    old = {b["key"] for b in stamped.get("a", {}).get("buckets", [])} - unread - dark
    named = [(sorted({artifact_type(i, scope) for i in ixs if i}), advice)
             for ixs, advice in ((unread - dark - covered(rules_ix), _UNREAD_ADVICE),
                                 (dark, _DETECTIONS_ADVICE), (old, _UNVALUED_ADVICE))]  # fmt: skip
    named = [(a, advice) for a, advice in named if a]
    if not hosts and not named:
        return {}
    order = sorted(hosts, key=lambda h: (-alerts.get(h, 0), h))
    cap = lambda r: len(json.dumps(r)) * 4  # noqa: E731 (fit_reply holds the whole reply's limit)
    size = lambda r: max(cap(r), beside(r) if beside else 0)  # noqa: E731

    def note(m: int) -> dict:  # the first m artifacts of each
        more = lambda a: {"artifacts_left_out": len(a) - m} if len(a) > m else {}  # noqa: E731
        return {"n": [{"artifacts": a[:m], "advice": t, **more(a)} for a, t in named]}

    longest = max((len(a) for a, _ in named), default=0)
    told = fit_reply(note, longest, lambda r: cap(r) * 2)[0]["n"]  # half the room at most

    def cut(k: int, n: int = len(order)) -> dict:
        kept = {h: {key: v[:k] for key, v in hosts[h].items()} for h in order[:n]}
        out = {"advice": _LEADS_ADVICE, "hosts": kept, **({"not_counted": told} if told else {})}
        return {**out, "hosts_left_out": len(order) - n} if n < len(order) else out

    out, k = fit_reply(cut, 3, size)
    if k == 0:  # one each does not fit: the hosts with the most alerts first
        out, _ = fit_reply(lambda n: cut(1, n), len(order), size)
    if beside and beside(out) > REPLY_BYTES:  # the page's first type comes before the leads
        return None
    return out


# --- Field name mismatch detection (cached per case) ---
_case_index_cache: dict[str, set[str]] = {}

_FIELD_HINT_EVTX_EVTXECMD = (
    "This case has EvtxECmd CSV indices alongside native evtx indices. "
    "EvtxECmd uses different field names — key mappings:\n"
    "SAFE ALIASES: event.code (evtx) = EventId (EvtxECmd). "
    "@timestamp (evtx) = TimeCreated (EvtxECmd). host.name = same.\n"
    "FIELDS THAT DON'T MAP 1:1 — EvtxECmd PayloadData is POSITIONAL:\n"
    "  UserName = Subject account (NOT the target user)\n"
    "  RemoteHost = Source IP (when present)\n"
    "  ExecutableInfo = Process path (when present)\n"
    "  EID 4624 (Logon): PayloadData1='Target: DOMAIN\\User', "
    "PayloadData2='LogonType N' (3=network, 10=RDP)\n"
    "  EID 4688 (Process): PayloadData1='Parent process: path', "
    "ExecutableInfo=new process\n"
    "  EID 7045 (Service): PayloadData1='Name: ServiceName', "
    "PayloadData2='StartType: ...'\n"
    "  EID 4648 (Explicit Creds): PayloadData1='Target: DOMAIN\\User', "
    "PayloadData2='TargetServerName: host'\n"
    "  EID 4672 (Special Privs): PayloadData1='PrivilegeList: ...'\n"
    "EvtxECmd queries: EventId:4624 AND PayloadData1:*username*, "
    "EventId:4688 AND ExecutableInfo:*process*, "
    "EventId:7045 AND PayloadData1:*servicename*, "
    'EventId:4624 AND PayloadData2:"LogonType 3" (lateral movement).\n'
    "Prefer native evtx when available — proper ECS fields. For native evtx records "
    "only, query (<your query>) AND _exists_:winlog.channel; omit index, and pass "
    "case_id unless this case is active."
)

_field_hint_delivered = False


def _get_case_indices(index_pattern: str, client) -> set[str]:
    """Get index names for a pattern, cached per case prefix.

    Handles comma-separated patterns (e.g., 'case-x-evtx-*,case-x-delim-*').
    """
    cache_key = index_pattern
    if cache_key in _case_index_cache:
        return _case_index_cache[cache_key]
    names: set[str] = set()
    # Handle comma-separated patterns
    for segment in index_pattern.split(","):
        segment = segment.strip()
        if not segment:
            continue
        try:
            cat_result = client.cat.indices(index=segment, format="json", h="index")
            if cat_result:
                names.update(i["index"] for i in cat_result)
        except Exception:
            pass
    if names:
        _case_index_cache[cache_key] = names
    return names


def invalidate_index_cache() -> None:
    """Clear the index cache after ingest operations."""
    _case_index_cache.clear()


def _add_field_hint(resp: dict, index_pattern: str, client) -> None:
    """Add field_hint when query targets indices with different field names.

    Full hint on first delivery, one-line pointer after (token budget).
    """
    global _field_hint_delivered
    if "*" not in index_pattern:
        return
    idx_names = _get_case_indices(index_pattern, client)
    # per-file stems use "_" since 0.6.4 (delim-evtxecmd_<file>), "-" before
    has_evtx = any("-evtx-" in n for n in idx_names)
    has_evtxecmd = any(re.search(r"-delim-evtxecmd[-_]", n) for n in idx_names)
    if not (has_evtx and has_evtxecmd):
        return
    if _field_hint_delivered:
        resp["field_hint"] = (
            "Mixed evtx/EvtxECmd indices — query (<your query>) AND _exists_:winlog.channel "
            "for ECS fields, or (<your query>) AND _exists_:EventId for CSV fields; omit "
            "index, and pass "
            "case_id unless this case is active."
        )
    else:
        resp["field_hint"] = _FIELD_HINT_EVTX_EVTXECMD
        _field_hint_delivered = True


def reset_enrichment_state() -> None:
    """Reset enrichment counters for test isolation."""
    global _shimcache_reminder_count, _field_hint_delivered
    _shimcache_reminder_count = 0
    _hints_delivered.clear()
    _field_hint_delivered = False
    _case_index_cache.clear()


_client = None
_client_verified = False
# After saying what it saw (no answer, the user refused, or the request refused), a reply gives
# the examiner's command that shows the service's state; never one that starts it
_ASK_STATUS = "Ask the examiner to run: vhir service status"


def _answered_text(e: Exception) -> str | None:
    """What to say of an HTTP error the cluster returned: it answered, so it's
    running, with the error type the response body names, if any. None for no
    answer: a connection error or a timeout has no HTTP status."""
    if not isinstance(e, TransportError) or isinstance(e, OSConnectionError):
        return None
    status = e.args[0] if e.args else None
    if not isinstance(status, int):
        return None
    info = e.args[2] if len(e.args) > 2 else None
    error = info.get("error") if isinstance(info, dict) else None
    kind = error.get("type") if isinstance(error, dict) else None
    named = f" ({kind})" if isinstance(kind, str) and kind else ""
    return (
        f"OpenSearch answered with HTTP {status}{named}; "
        "it is running but could not serve this request."
    )


def _tool_client():
    """A client for a tool call: each work request it sends (a search, count,
    get, write or by-query request) and that request's retries share one
    limit, set under the gateway's tool limit. Every client server.py
    makes comes from here."""
    client = get_client()
    client.transport.tool_call = True
    return client


def _get_os(by: float | None = None):
    """Get cached OpenSearch client. Health check on first call only.

    If the cached client hits a connection error (OpenSearch went down),
    the next _get_os() call will create a fresh client and re-verify.

    by (a time.monotonic() value, the triage tool call's deadline): the health
    probe's retries share it, and every step of the template install is limited
    by it; what it cut is left in _install_cut for the call's reply. None, and
    each keeps its own limit, as before.
    """
    global _client, _client_verified, _install_settled, _install_at, _install_cut
    if _client is None:
        try:
            _client = _tool_client()
        except FileNotFoundError as e:
            raise RuntimeError(str(e)) from e
    if not _client_verified:
        try:
            if by is None:
                _client.cluster.health(request_timeout=10)  # a probe: its own short limit
            else:  # the same 10 s, its retries sharing the call's deadline
                left = min(10.0, by - time.monotonic())
                _client.cluster.health(request_timeout=TimeLeft(left, by))
            _client_verified = True
            _install_settled, _install_at = False, None  # each verified connection installs
        except AuthenticationException as e:  # a 401: the user wasn't accepted
            _client = None
            raise RuntimeError(
                "OpenSearch answered but refused the credentials in ~/.vhir/opensearch.yaml: "
                f"{e}\n{_ASK_STATUS}"
            ) from e
        except AuthorizationException as e:  # a 403: the user was accepted, the request wasn't
            _client = None
            raise RuntimeError(
                "OpenSearch accepted the user in ~/.vhir/opensearch.yaml but it lacks "
                f"permission for this request: {e}\n{_ASK_STATUS}"
            ) from e
        except Exception as e:
            _client = None
            answered = _answered_text(e)  # any HTTP status but 401 and 403
            if answered is not None:
                raise RuntimeError(answered) from e
            raise RuntimeError(f"OpenSearch is not answering: {e}\n{_ASK_STATUS}") from e
    if by is None:
        _install_templates(_client)
    else:
        _install_cut = _install_templates(_client, by)
    return _client


_install_settled = False  # the template install succeeded, or an operator template governs evtx
_install_at: float | None = None  # time.monotonic() of its last attempt
_INSTALL_RETRY_SECONDS = 60
_install_cut: dict[str, str] = {}  # what the triage call's limit cut of the install, by reply key
# One global is enough only while idx_enrich_triage stays a sync tool: mcp 1.30.0 runs a
# sync tool inline on the event loop (func_metadata.py:115), so no other call runs
# between _get_os setting it and triage taking it.

# The install's steps a limit can cut, in install order: (reply key, where the
# step's failed entries are in the install's result, what it left undone, the
# name for a read of many indices: None keeps the read's own)
_CUT_STEPS = (
    (
        "_index_templates",
        (("other_templates", "components"), ("other_templates",)),
        "did not put every index template",
        None,
    ),
    (
        "_dynamic_rules",
        (("other_templates", "patched_indices"),),
        "left the case indices' old dynamic rules in place",
        "the case indices",
    ),
    (
        "_stamp_fields",
        (("other_templates", "stamp_fields"),),
        "left the stamp's fields unmapped",
        None,
    ),
    (
        "_template_fields",
        (("other_templates", "case_indices"),),
        "left the templates' fields unmapped",
        "the case indices",
    ),
    (
        "_evtx_install",
        (("evtx_install",),),
        "did not finish the evtx pipeline, its template and the evtx indices' limits",
        "the evtx indices",
    ),
)


def _install_templates(client, by: float | None = None) -> dict[str, str]:
    """Install the winlog pipeline, the evtx template and the other index
    templates on each verified connection, and again on a later call, at
    most once a minute, until an install is ok. An operator's template on the
    evtx pattern isn't retried (a retry can't change it), and only the first
    attempt gives the active case's indices the stamp fields (one audit
    entry, not one a minute). Idempotent: validate-before-PUT means a broken
    pipeline body never replaces the running one.

    by: each request of the steps of _CUT_STEPS is limited by it. An install where
    one of them timed out isn't kept as done, nor as tried: the next call, of
    any tool, installs again as the first. Returns what timed out or the
    limit cut, by reply key, said for the examiner ({} for nothing)."""
    global _install_settled, _install_at
    now = time.monotonic()
    if _install_settled or (
        _install_at is not None and now - _install_at < _INSTALL_RETRY_SECONDS
    ):
        return {}
    first, _install_at = _install_at is None, now
    try:
        from opensearch_mcp import triage_remote as tr
        from opensearch_mcp.mappings import ensure_winlog_pipeline

        stamp = _active_case_indices() if first else ""
        limited = {} if by is None else {"limit": lambda: tr._write_limit(by)}
        result = ensure_winlog_pipeline(client, audit, stamp, **limited)
        if _install_timed_out(result):
            _install_settled, _install_at = False, None
            cuts = _install_cuts(result)
            logger.warning(
                "template install timed out (tried again on the next call): %s",
                cuts or result.get("other_templates"),
            )
            return cuts
        _install_settled = result.get("status") == "ok" or bool(result.get("operator_template"))
        if result.get("status") != "ok":
            logger.warning(
                "winlog pipeline install reported %s%s: %s",
                result.get("status"),
                "" if _install_settled else " (tried again in a minute)",
                result.get("error") or result.get("other_templates"),
            )
    except Exception as _install_e:
        logger.warning("winlog pipeline auto-install failed (non-fatal): %s", _install_e)
    return {}


def _step_failures(result: dict, paths: tuple) -> list:
    """The failed entries of one step of an install's result, from each of
    its `paths` (keys from the result's top)."""
    failed: list = []
    for path in paths:
        node = result
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict):
            failed += node.get("failed") or []
    return failed


def _install_timed_out(result: dict) -> bool:
    """Whether a request of a step of _CUT_STEPS timed out: marked "again" by
    the step, which marks only when the install was given a limit."""
    return any(
        f.get("again") for _, paths, _, _ in _CUT_STEPS for f in _step_failures(result, paths)
    )


def _install_cuts(result: dict) -> dict[str, str]:
    """From an install where a request timed out (_install_timed_out): each
    step of _CUT_STEPS that failed anything, by reply key, said for the
    examiner, a step whose only failures were refusals too. Each failed index
    (or template) is named in order: one the time limit cut with the limit's
    reason (those with the same reason together), one that had no answer in
    time with its error, both as the next call's, and a refused one as
    refused (its refusal comes again)."""
    cuts = {}
    for key, paths, what, many in _CUT_STEPS:
        failed = _step_failures(result, paths)
        clauses: dict[str, list[str]] = {}  # each clause's text, and the names it has
        for f in failed:
            index = str(f.get("index", f.get("template")))
            name = many if many and "*" in index else index
            if f.get("cut"):
                text = f"{f['cut']}; it will be tried again on the next call"
            elif f.get("again"):
                text = (
                    f"{name} had no answer in time: {f.get('error')}; "
                    "it will be tried again on the next call"
                )
            else:
                text = f"{name} was refused: {f.get('error')}"
            names = clauses.setdefault(text, [])
            if f.get("cut") and name not in names:
                names.append(name)
        said = [f"{', '.join(n)}: {text}" if n else text for text, n in clauses.items()]
        if said:
            cuts[key] = (
                f"not done: the server's template install {what}. "
                + ". ".join(said)
                + ". Tell the examiner"
            )
    return cuts


def _take_install_cut() -> dict[str, str]:
    """What the triage tool call's limit cut of the install, by reply key, once."""
    global _install_cut
    cut, _install_cut = _install_cut, {}
    return cut


def _active_case_indices() -> str:
    """`case-<c12>-*` of the active case, the one the server's audit writes
    to: the indices its template install gives the stamp fields ("" for none)."""
    try:
        c12 = _case_c12(_get_active_case() or "")
    except Exception:
        c12 = ""
    return f"case-{c12}-*" if c12 else ""


def _os_call(fn, *args, ask_status: bool = True, **kwargs):
    """Call an OpenSearch client method, resetting cache on connection failure.
    ask_status=False: the caller is idx_status, so a late reply doesn't point to it."""
    global _client, _client_verified
    try:
        return fn(*args, **kwargs)
    except ConnectionTimeout as e:  # the connection was made: the client is kept
        limit = getattr(e, "limit", kwargs.get("request_timeout") or REQUEST_TIMEOUT)
        status = ": idx_status shows whether it is answering" if ask_status else ""
        raise RuntimeError(
            f"OpenSearch gave no reply before this request ran past its {limit} s limit. "
            f"The cluster may still be running it{status}. If it was a search, narrow the "
            "query or the time range and search again. If not, the cluster is answering "
            "slowly: tell the examiner."
        ) from e
    except OSConnectionError as e:
        _client = None
        _client_verified = False
        raise RuntimeError(
            "OpenSearch connection temporarily lost — client reset. OpenSearch is not "
            "answering at the host set in ~/.vhir/opensearch.yaml, so this tool has failed: "
            "stop and tell the examiner."
        ) from e
    except AuthorizationException as e:
        _client = None
        _client_verified = False
        raise RuntimeError(
            "OpenSearch authentication failed. Check opensearch.yaml credentials."
        ) from e
    except TransportError as e:
        # 400 Bad Request — malformed query, missing field, etc. — or a search
        # OpenSearch's status blames on the query: 500 (too many nested
        # clauses), or any status when it asked for too many buckets (503).
        # Any other status is the cluster's (no shard, a breaker): raised as is.
        info = getattr(e, "info", None) or {}
        err = info.get("error", {}) if isinstance(info, dict) else {}
        cause = err.get("caused_by") if isinstance(err, dict) else None
        buckets = isinstance(cause, dict) and cause.get("type") == "too_many_buckets_exception"
        if not isinstance(e, RequestError) and not (
            e.error == "search_phase_execution_exception" and (e.status_code == 500 or buckets)
        ):
            raise
        reason = err.get("reason", str(e)) if isinstance(err, dict) else str(e)
        root = (err.get("root_cause") or [{}])[0] if isinstance(err, dict) else {}
        if isinstance(root, dict) and root.get("reason"):  # what failed, and where
            where = f"{root['reason']}" + (f" ({root['index']})" if root.get("index") else "")
            reason = f"{reason}: {where}" if reason else where
        if buckets and cause.get("reason"):
            reason = f"{reason}: {cause['reason']}" if reason else str(cause["reason"])
        named = []  # each failed index whose own reason has a repair, with it
        shards = err.get("failed_shards") if isinstance(err, dict) else None
        for f in shards if isinstance(shards, list) else ():
            index, cause = (f.get("index"), f.get("reason")) if isinstance(f, dict) else (0, 0)
            if isinstance(index, str) and isinstance(cause, dict) and index not in dict(named):
                if fix := _repair(str(cause.get("reason", "")), "", index):
                    named.append((index, fix))
        if named:
            more = f"; and {len(named) - 5} more indices" if len(named) > 5 else ""
            reason += f" ({'; '.join(i + fix for i, fix in named[:5])}{more})"
        if buckets:
            reason += _BUCKETS
        raise ValueError(f"Query error: {reason}") from e


# Fields excluded from idx_search results by default (token optimization).
# These are duplicated content, raw unparsed data where parsed equivalents
# exist, or metadata with zero triage value. Full docs via idx_get_event.
_SEARCH_EXCLUDE_FIELDS = frozenset(
    {
        # Duplicated content (parsed equivalents exist)
        "ExtraFieldInfo",  # Hayabusa: duplicates Details
        "Payload",  # EvtxECmd: raw XML, PayloadData1-6 already extracted
        "FilesLoaded",  # PECmd: bulk DLL list
        "Directories",  # PECmd: bulk directory list
        "task.xml",  # Scheduled tasks: full XML
        "wer.full_text",  # WER: full crash report text
        # EvtxECmd duplicate/metadata
        "SourceFile",  # duplicates vhir.source_file
        "Computer",  # duplicated to host.name by parse_delimited
        # Metadata (available via idx_get_event, zero triage value)
        "ExtraDataOffset",
        "HiddenRecord",
        "Keywords",
        "ChunkNumber",
        "pipeline_version",
        "vhir.source_file",
        "vhir.ingest_audit_id",
        "vhir.parse_method",
        # MFT structural fields (low triage value, high field count)
        "UpdateSequenceNumber",
        "LogfileSequenceNumber",
        "SecurityId",
        "ReferenceCount",
        "NameType",
        "IsAds",
        "Is256",
        # --- EvtxECmd low-value fields ---
        "RecordNumber",
        "EventRecordId",
        "ProcessId",
        "ThreadId",
        "UserId",
    }
)

_MAX_FIELD_CHARS = 500
_MAX_LIST_ITEMS = 100
# an object or list this deep comes back as its JSON text: the reply's serializer
# refuses nesting past about 255, and 3.10's stack ends near 500
_MAX_NESTING = 64


def _host_review(case_id: str = "", res: CaseResolution | None = None) -> tuple[set[str], str]:
    """The machine keys the examiner hasn't confirmed (proposed by Start now,
    or new), and the rename-incomplete note while a host operation is
    unfinished. Both empty when the case has no host logs."""
    from sift_common import host_identity as hi

    case_dir = _scan_case_dir(case_id, res)
    if case_dir is None:
        return set(), ""
    try:
        state = hi.load(case_dir)
        op = hi.unfinished_op(case_dir)
    except hi.HostLogError as e:
        return set(), f"host logs unreadable: {e}"
    keys = {k for m in state.machines.values() if m.state != hi.CONFIRMED for k in m.keys}
    from opensearch_mcp.host_ops import unfinished_note

    note = unfinished_note(op) if op else ""
    return keys, note


def _annotate_hosts(resp: dict, case_id: str, client=None, index="", query_body=None,
                    field: str = "", hits=None, res=None) -> dict:  # fmt: skip
    """Mark what came from machines the examiner hasn't confirmed: each search
    hit (`host_unconfirmed`), or for a count, aggregate or timeline the number
    of documents, per bucket for an aggregate. Adds the rename-incomplete note.
    A query passes its case as it started (`case_id`, and `res`: `_call_case`),
    so a case switched mid-call doesn't mark its hits with another case's
    machines."""
    keys, note = _host_review(case_id, res)
    if note:
        resp["host_note"] = note
    if not keys:
        return resp
    if hits is not None:  # the documents of a search, in the order of its hits
        for doc, hit in zip(resp["results"], hits):
            if (hit.get("_source") or {}).get("vhir.host_key") in keys:
                doc["host_unconfirmed"] = True
        return resp
    try:  # a separate count: the answer above stands whatever this gives
        body: dict = {
            "query": {"bool": {"must": [query_body], "filter": [
                {"terms": {"vhir.host_key": sorted(keys)}}]}},
            "size": 0,
            "track_total_hits": True,
        }  # fmt: skip
        if field:
            body["aggs"] = {"agg": {"terms": {"field": field, "size": 500}}}
        result = client.search(index=index, body=body, ignore_unavailable=True)
        total = int(result["hits"]["total"]["value"])
        per = {b["key"]: int(b["doc_count"]) for b in result.get("aggregations", {})
               .get("agg", {}).get("buckets", [])} if field else {}  # fmt: skip
    except Exception as e:  # said, never dropped: the answer above stands
        resp["host_unconfirmed_error"] = (
            f"documents from machines not yet confirmed couldn't be counted: "
            f"{type(e).__name__}: {e}"
        )
        return resp
    if total:
        resp["host_unconfirmed"] = total
        resp["host_unconfirmed_note"] = (
            f"{total:,} document(s) come from machines the examiner hasn't confirmed"
        )
    for b in resp.get("buckets", []):
        if per.get(b.get("key")):
            b["host_unconfirmed"] = per[b["key"]]
    return resp


_JSON_END = object()


def _json_members(val):
    """(text before it, member) for each member of a list or object, then its
    closing bracket paired with _JSON_END."""
    if isinstance(val, dict):
        for i, (k, v) in enumerate(val.items()):
            # the key as json writes one, or json's TypeError for a key it refuses
            key = json.dumps({k: 0}, ensure_ascii=False)[1:-4]
            yield ("{" if i == 0 else ", ") + key + ": ", v
        yield ("}" if val else "{}"), _JSON_END
    else:
        for i, v in enumerate(val):
            yield ("[" if i == 0 else ", "), v
        yield ("]" if val else "[]"), _JSON_END


def _json_text(val, chars: int) -> str:
    """`json.dumps(val, ensure_ascii=False, default=str)`, stopped once it is
    past `chars` characters. Lists and objects are walked from a stack, not by
    recursion, so no depth of nesting runs out of Python's stack."""
    out: list[str] = []
    size = 0
    todo = [iter([("", val)])]
    while todo and size <= chars:
        step = next(todo[-1], None)
        if step is None:
            todo.pop()
            continue
        text, v = step
        if isinstance(v, (dict, list, tuple)):
            todo.append(_json_members(v))
        elif v is not _JSON_END:
            text += json.dumps(v, ensure_ascii=False, default=str)
        out.append(text)
        size += len(text)
    return "".join(out)


def _cut_leaves(
    val,
    path: str,
    chars: int,
    items: int | None,
    cut: list[str],
    depth: int | None = None,
    level: int = 0,
):
    """`val` with each string over `chars` cut and each list over `items`
    kept to its first ones; objects and lists keep their shape. Each cut's
    path (`a.b`, `a[0]`, `a[100:]`) is added to `cut`. An object or list
    nested `depth` deep becomes its JSON text, cut as a string is, and its
    path is added with that reason whatever the text's length."""
    if depth is not None and level >= depth and isinstance(val, (dict, list)):
        text = _json_text(val, chars)
        why = f"{path} (as JSON text: nested {depth} levels deep"
        if len(text) > chars:
            cut.append(f"{why}; cut at {chars} characters)")
            return text[:chars] + "..."
        cut.append(why + ")")
        return text
    if isinstance(val, str):
        if len(val) > chars:
            cut.append(path)
            return val[:chars] + "..."
        return val
    if isinstance(val, dict):
        return {
            k: _cut_leaves(v, f"{path}.{k}", chars, items, cut, depth, level + 1)
            for k, v in val.items()
        }
    if isinstance(val, list):
        keep = val if items is None else val[:items]
        out = [
            _cut_leaves(v, f"{path}[{i}]", chars, items, cut, depth, level + 1)
            for i, v in enumerate(keep)
        ]
        if len(keep) < len(val):
            cut.append(f"{path}[{items}:]")
        return out
    return val


def _strip_hits(
    hits: list[dict],
    exclude_fields: frozenset[str] = _SEARCH_EXCLUDE_FIELDS,
    max_chars: int = _MAX_FIELD_CHARS,
    max_items: int | None = _MAX_LIST_ITEMS,
    max_depth: int | None = _MAX_NESTING,
) -> list[dict]:
    """Extract _source from hits with field exclusion and truncation.

    Default behavior (compact): excludes bloat fields; long text values
    (over 500 characters) are cut, and lists keep their first 100 elements;
    `_truncated` lists each cut by its path; an object or list nested
    `max_depth` deep comes back as its JSON text, listed with that reason.
    Pass empty exclude_fields, large max_chars and no max_items or max_depth
    for full documents.
    """
    results = []
    for hit in hits:
        src = hit.get("_source", {})
        idx_name = hit.get("_index", "")
        doc: dict = {"_id": hit.get("_id"), "_index": idx_name}
        # Note: _type extraction via rsplit is unreliable for dashed hostnames
        # (e.g., evtx-web-server-01 → type=evtx-web-server). Use _index for
        # authoritative artifact type. Removed _type field from results.

        truncated_fields = []
        for key, val in src.items():
            if key in exclude_fields:
                continue
            doc[key] = _cut_leaves(val, key, max_chars, max_items, truncated_fields, max_depth)

        if truncated_fields:
            doc["_truncated"] = truncated_fields

        results.append(doc)
    return results


def _resolve_index(index: str, case_id: str, client=None) -> tuple[str, str]:
    """(index expression, error): the case's indices (`case_id`, or the
    active case), or an explicit expression when it stays inside that case."""
    from opensearch_mcp.case_scope import CaseScopeError, confine

    err = _validate_index(index) if index else None
    if err:
        return "", err
    try:
        return confine(index, case_id or _get_active_case() or "", client), ""
    except CaseScopeError as e:
        return "", str(e)


def _call_case(case_id: str = "") -> tuple[str, CaseResolution]:
    """A query's case, taken as the call starts, before it searches: the
    active case's id when no `case_id` is given (what an implicit query
    searches), and the case its entry and saved response go to. Neither is
    read again, so a case switched mid-call moves neither."""
    return ("" if case_id else _get_active_case() or ""), audit.resolve()


def _search_index(index: str, case_id: str, client, active: str) -> tuple[str, str]:
    """(index expression, error) a search tool queries. Only an implicit
    search is refused with no active case: an explicit `index` is then
    searched as given, and a `case_id` names its indices from its case
    folder. With an active case (`active`, read once as the call starts), an
    `index` stays inside it, so the check and the expression agree."""
    if case_id:
        from opensearch_mcp.write_context import case_dir_for

        folder = case_dir_for(case_id)
        if folder is None or not (folder / "CASE.yaml").is_file():
            return "", (
                f"Case {case_id!r} has no folder on this box, so its indices can't be "
                "resolved; pass index= or activate it."
            )
        return _resolve_index(index, case_id, client)
    case_id = active
    if not case_id:
        if not index:
            return "", "No active case. Run 'vhir case activate' first, or pass case_id or index."
        err = _validate_index(index)  # the examiner's own expression, as asked
        return ("", err) if err else (index, "")
    return _resolve_index(index, case_id, client)


# OpenSearch's metadata fields, as 3.5.0's field_caps lists them: part of every
# index, never in its mapping's properties.
_METADATA_FIELDS = frozenset({
    "_id", "_index", "_routing", "_ignored", "_doc_count", "_field_names", "_source",
    "_seq_no", "_version", "_nested_path", "_data_stream_timestamp", "_feature",
})  # fmt: skip


def _mapping_of(client, index: str, field: str, seen: dict) -> dict[str, dict]:
    """{index: its mapping of `field`} for the open indices `index` names that
    map it (a multi-field such as Path.keyword too). get_mapping returns a red
    index's mapping; _mapping/field and field_caps leave that index out."""
    top, *rest = field.split(".")
    if top not in seen:  # one read per top-level name: Path and Path.keyword share it
        seen[top] = client.indices.get_mapping(
            index=index,
            expand_wildcards="open",
            allow_no_indices=True,
            ignore_unavailable=True,
            filter_path=f"*.mappings.properties.{top}",
        )
    out = {}
    for name, body in (seen[top] or {}).items():
        m = body["mappings"]["properties"][top]
        for part in rest:
            m = (m.get("properties") or m.get("fields") or {}).get(part) if m else None
        if m:
            out[name] = m
    return out


def _field_holders(
    client, index: str, field: str, seen: dict | None = None
) -> tuple[dict[str, list[str]], set[str], list[str]]:
    """How the open indices `index` names map `field`: {type: [indices]} where
    it is a field (an alias as its target's type), its fields where it is an
    object, and every index named, a red one included, as a search counts it.
    A metadata field is held by every index named."""
    seen = {} if seen is None else seen  # calls given one seen (same index) share reads
    if "." not in seen:  # no top-level name has a dot
        rows = client.cat.indices(index=index, format="json", h="index", expand_wildcards="open")
        seen["."] = sorted(r["index"] for r in rows or [])
    names = seen["."]
    if field in _METADATA_FIELDS:
        return {"metadata": names}, set(), names
    types: dict[str, list[str]] = {}
    subs: set[str] = set()
    for name, m in sorted(_mapping_of(client, index, field, seen).items()):
        if m.get("type") == "alias":
            m = _mapping_of(client, name, m.get("path", ""), {}).get(name) or {}
        if m.get("type") and "properties" not in m:
            types.setdefault(m["type"], []).append(name)
        else:
            subs.update(f"{field}.{sub}" for sub in m.get("properties") or {})
    return types, subs, names


def _field_refusal(client, index: str, field: str) -> tuple[dict | None, str]:
    """(an error or None, a note). Refused: not one field name, in none of the
    indices `index` names, an object there, or ip in some and keyword in
    others. The note names the indices without it when only some hold it."""
    why = ""
    if "*" in field or "," in field:
        why = "a terms aggregation on a wildcard or a list gives 0 buckets"
    elif not all(part.strip() for part in field.split(".")):
        why = "a part of it is empty"
    if why:
        return {"error": f"{field!r} is not one field name: {why}. Name one, e.g. host.id."}, ""
    types, subs, names = _os_call(_field_holders, client, index, field)
    held = sorted({n for ns in types.values() for n in ns})
    lack = [n for n in names if n not in held]
    err = ""
    if not names:  # no index matched: the search reply says so
        pass
    elif not held and subs:
        err = f"{field} is an object, not a field: aggregate one of its fields "
        err += f"({', '.join(sorted(subs)[:8])})."
    elif not held:
        err = f"{field} is in none of the {len(names)} searched indices ({index}): 0 buckets "
        err += "would not mean no values."
        if field.startswith("host"):
            err += " Hosts are host.id (the machine) and host.name (the raw name), both "
            err += "keyword with no .keyword sub-field."
    elif "ip" in types and "keyword" in types:
        err = f"{field} is mapped as ip in {types['ip']} and as keyword in {types['keyword']}: "
        err += "one aggregation can't combine them. Aggregate each set with index=<those "
        err += "names>, or narrow the pattern."
    elif lack:
        more = f", and {len(lack) - 5} more" if len(lack) > 5 else ""
        note = f"{field} is in {len(held)} of the {len(names)} searched indices; not in "
        return None, note + f"{', '.join(lack[:5])}{more}: 0 there is not 'no values'."
    return ({"error": err}, "") if err else (None, "")


def _sort_check(client, index: str, field: str, order: str, windowed: bool):
    """idx_search's sort, checked against how the indices `index` names map
    `field`: (an error, the unmapped_type to send, a sort_note, the @timestamp
    holders). The @timestamp holders, or what reading them raised, are read
    once, when the sort or a window needs them. @timestamp is never refused."""
    err = note = ""
    if order.lower() not in ("asc", "desc", ""):
        err = f"sort order must be asc or desc (got '{order}'): e.g. Created0x10:asc"
    elif not field or any(c in field for c in ", *"):
        err = "sort takes one field:order (e.g. Created0x10:asc)"
    elif field in _METADATA_FIELDS and field not in ("_id", "_index"):
        err = f"{field} is a metadata field; idx_search sorts by _score, _doc, _id, _index "
        err += "or a mapped field"
    if err:
        return err, "", "", None
    ts = None
    if field == "@timestamp" or windowed:
        try:
            ts = _field_holders(client, index, "@timestamp")
        except Exception as e:  # searched as today, with the couldn't-check note
            ts = e
    if field == "@timestamp" and isinstance(ts, Exception) and not windowed:  # else time_note
        why = "sort after the others, in no order"
        note = f"{_UNCHECKED} ({type(ts).__name__}); EZ-tool CSV indices {why}"
    elif field == "@timestamp" and isinstance(ts, tuple) and ts[2] and not ts[0]:
        own = sorted({_time_field_of(n) for n in ts[2]} - {None})[:3]
        see = "its own date field (see idx_case_summary(include_fields=true))"
        eg = f"the index's own date field, e.g. {', '.join(f + ':asc' for f in own)}"
        note = "No searched index has @timestamp, so results are in no order. Sort by "
        note += f"{eg if own else see}."
    if field in ("@timestamp", "_score", "_doc", "_id", "_index"):
        return "", "date", note, ts

    def some(ns: list[str]) -> str:
        return ", ".join(ns[:5]) + (f", and {len(ns) - 5} more" if len(ns) > 5 else "")

    seen: dict = {}  # the field, its parent and its .keyword: one read

    def sortable(f: str) -> dict:  # f's holders, if a hint to sort by f passes the rules
        if f in _METADATA_FIELDS and f not in ("_id", "_index"):
            return {}
        t = _os_call(_field_holders, client, index, f, seen)[0]
        return t if len(t) == 1 and "text" not in t else {}

    types, _, names = _os_call(_field_holders, client, index, field, seen)
    held = sorted({n for ns in types.values() for n in ns})
    if names and not held:  # (no index matched: the search reply says so)
        err = f"{field} is in no searched index's mapping ({index})"
        parent = field.removesuffix(".keyword")
        pt = sortable(parent) if parent != field else {}
        if pt:
            want = f"{parent}:{order.lower() or 'desc'}"
            err += f"; {parent} is ({next(iter(pt))}) there: sort by {want}"
        else:
            err += ": find a sortable field with idx_case_summary(include_fields=true)"
    elif "text" in types:
        err = f"{field} is text in {some(types['text'])}: text fields can't sort"
        if sortable(f"{field}.keyword"):
            err += f"; sort by {field}.keyword:{order.lower() or 'desc'}"
    elif len(types) > 1:
        sets = " and ".join(f"as {t} in {some(ns)}" for t, ns in sorted(types.items()))
        err = f"{field} is mapped {sets}: one sort can't combine them. Sort each set with "
        err += "index=<those names>, or narrow the pattern."
    if err or not held:
        return err, "date", "", ts
    lack = [n for n in names if n not in held]
    if windowed and isinstance(ts, tuple):  # the window leaves the untimed indices out
        timed = {n for ns in ts[0].values() for n in ns}
        if not timed & set(held):
            note = f"{field} is only in {some(held)}, which the time range leaves out (they have "
            note += "no @timestamp): results are in no order. Search those indices without "
            note += f"time_from/time_to to sort by {field}."
            return "", next(iter(types)), note, ts
        lack = [n for n in lack if n in timed]
    note = f"{field} is in {len(held)} of the {len(names)} searched indices; documents from "
    note += f"{some(lack)}, if any match, come after the sorted ones, in no order"
    return "", next(iter(types)), note if lack else "", ts


def _hayabusa_index(case_id: str = "", client=None) -> str:
    """The Hayabusa alert indices of case_id, or of the active case; ""
    when there's no case."""
    from opensearch_mcp.case_scope import CaseScopeError, case_read_scope

    if client is None:  # a pre-0.6.4 case's alerts are named only with the cluster's answer
        try:
            client = _get_os()
        except Exception:
            client = None
    try:
        cid = case_id or _get_active_case() or ""
        return case_read_scope(cid, client, artifact_type="hayabusa")
    except CaseScopeError:
        return ""


def _hayabusa_query(query: str, expr: str, case_id: str = "", client=None) -> str:
    """An idx_search call over the Hayabusa alerts `expr` names, in a form its
    `index` accepts: an expression it would refuse (an exclusion, or a
    pre-0.6.4 wildcard another case's indices could match) becomes the
    indices it names, and the index is left out when those can't be named."""
    from opensearch_mcp.case_scope import CaseScopeError, confine

    if not expr:
        return f"idx_search(query='{query}')"
    if client is None:
        try:
            client = _get_os()
        except Exception:
            client = None
    try:
        if _validate_index(expr) is None:
            confine(expr, case_id or _get_active_case() or "", client)
            return f"idx_search(query='{query}', index='{expr}')"
    except CaseScopeError:
        pass
    try:
        expr = ",".join(sorted(client.indices.get(index=expr, expand_wildcards="open")))
    except Exception:
        expr = ""
    return f"idx_search(query='{query}'" + (f", index='{expr}')" if expr else ")")


_GATE_ANSWER_SECONDS = 10.0  # how long a launch waits to say whether the run waits


def _awaited_names(data: dict):
    """The raw names an awaiting status waits on; a unit with no name shows
    as `(no name) <locator>`. A status written without the raw field gives
    its host's name."""
    for h in data.get("hosts") or []:
        for a in h.get("artifacts") or []:
            if "locator" not in a:
                yield str(h.get("hostname", ""))
            else:
                yield str(a.get("raw") or f"(no name) {a['locator']}")


def _answer_after_gate(resp: dict, case_id: str, pid: int, run_id: str) -> dict:
    """Say whether a just-started run waits for host confirmation: watch its
    status until the worker passes the gate, waits at it, or ends. A run
    whose hosts can't be known yet (an archive being extracted) says so."""
    import json as _json
    import time as _time

    from opensearch_mcp.ingest_status import AWAITING, _status_path_safe

    path = _status_path_safe(case_id, pid, run_id)
    deadline = _time.monotonic() + _GATE_ANSWER_SECONDS
    while True:
        try:
            data = _json.loads(path.read_text())
        except (OSError, ValueError):
            data = {}
        if data.get("status") == AWAITING:
            hosts = [
                a.get("note", "")
                for h in data.get("hosts") or []
                for a in h.get("artifacts") or []
            ]
            if not resp.get("hosts"):  # each raw name it waits on, once
                resp["hosts"] = list(dict.fromkeys(_awaited_names(data)))
            resp.update(
                status=AWAITING,
                unresolved=(data.get("totals") or {}).get("unresolved", len(hosts)),
                unresolved_hosts=hosts,
                message=(
                    f"Nothing is written yet: {data.get('message', '').rstrip('.')}. "
                    "Then call idx_ingest_status() to follow the run."
                ),
            )
            return resp
        if data.get("status") in ("failed", "cancelled"):  # what happened, not "started"
            error = data.get("error", "")
            resp.update(
                status=data["status"],
                error=error,
                message=(
                    f"The run {data['status']}: {error}. idx_ingest_status() shows what it did."
                ),
            )
            return resp
        if data.get("hosts_confirmed") or data.get("status") == "complete":
            return resp
        if _time.monotonic() >= deadline:
            resp["hosts_note"] = (
                "Its host names are checked once the run reads them; if they need the "
                f"examiner, idx_ingest_status() shows '{AWAITING}'."
            )
            return resp
        _time.sleep(0.2)


def _launch_summary(resp: dict, started: str) -> str:
    """The audit's summary of a launch, once the gate answer is in: a run that
    already failed or was cancelled is named so, never "started"."""
    if resp.get("status") in ("failed", "cancelled"):
        return f"run {resp['status']} (pid {resp.get('pid')}): {resp.get('error', '')}"
    return started


def _with_host_list_hint(resp: dict, case_id: str = "") -> dict:
    """Add the host-list encouragement while the case has no list loaded."""
    from sift_common.host_gate import host_list_hint

    case_dir = _scan_case_dir(case_id)
    hint = host_list_hint(case_dir) if case_dir is not None else ""
    if hint:
        resp["host_list_hint"] = hint
    return resp


def _scan_case_dir(case_id: str = "", res: CaseResolution | None = None):
    """The folder of `case_id` (else the active case) when it holds a
    CASE.yaml. With `res`, a call's case as it started, that case's own
    folder is used when it has this name, and the active case is never read
    again: a call that started with no case has no folder, even if a case is
    activated while it runs."""
    from opensearch_mcp.write_context import case_dir_for

    cid = case_id if res is not None else case_id or _get_active_case() or ""
    if res is not None and res.outcome == "case" and cid and Path(res.path).name == cid:
        d = Path(res.path)
    else:
        d = case_dir_for(cid) if cid else None
    return d if d is not None and (d / "CASE.yaml").is_file() else None


def _folder_scan(hosts: list, case_id: str) -> list[dict]:
    """The names scan of a folder's hosts, recorded in the case's host logs."""
    from opensearch_mcp import names_scan

    case_dir = _scan_case_dir(case_id)
    units = [names_scan.host_folder_unit(h, case_dir) for h in hosts]
    return names_scan.record(case_dir, units) if case_dir else [u.summary() for u in units]


def _container_scan(image: Path, container_type: str, case_id: str) -> dict:
    """What a container's scan can say before anything is mounted or
    extracted: a disk image's volumes as candidates (read without mounting),
    or, for an archive, that its names arrive after extraction."""
    from opensearch_mcp import names_scan

    if container_type == "archive":
        return {"note": "names arrive after extraction: the run scans what the archive holds"}
    from opensearch_mcp.parse_plaso import volume_inventory

    leaves, error = volume_inventory(image)
    case_dir = _scan_case_dir(case_id)
    units = names_scan.image_candidates(image, leaves, case_dir)
    out: dict = {
        "volumes": names_scan.record(case_dir, units)
        if case_dir
        else [u.summary() for u in units],
        "note": "each volume is a candidate machine; its names are read when the run reaches it",
    }
    if error:
        out["error"] = error
    return out


def _memory_scan(image: Path, hostname: str, case_id: str = "") -> list[dict]:
    """The names scan of a memory image (or an archive of them: names
    arrive after extraction), in `case_id` (else the active case)."""
    from opensearch_mcp import names_scan

    case_dir = _scan_case_dir(case_id)
    if image.suffix.lower() in (".7z", ".zip"):
        return [{"locator": str(image), "note": "names arrive after extraction"}]
    unit = names_scan.memory_unit(image, image, "", hostname or "", case_dir)
    return names_scan.record(case_dir, [unit]) if case_dir else [unit.summary()]


def _detect_preparsed_csvs(path: Path) -> str | None:
    """Check for pre-parsed CSV output and suggest the right ingest tool."""
    # Scan flat + one level of subdirs (avoid full tree walk on USB)
    # Single-pass scan: collect CSVs and subdirs together
    csv_files = []
    subdirs = []
    for entry in path.iterdir():
        if entry.is_file() and entry.suffix.lower() == ".csv":
            csv_files.append(entry)
        elif entry.is_dir() and not entry.name.startswith("."):
            subdirs.append(entry)
    for d in subdirs:
        csv_files.extend(f for f in d.iterdir() if f.suffix.lower() == ".csv")
        if len(csv_files) >= 100:
            break
    csv_files = csv_files[:100]
    if not csv_files:
        return None

    # ZimmermanTools patterns
    zt_patterns = {
        "amcache": "Amcache",
        "shimcache": "AppCompatCache",
        "evtxecmd": "EvtxECmd",
        "mft": "MFTECmd",
        "prefetch": "PECmd",
        "registry": "RECmd",
        "shellbags": "SBECmd",
        "usn": "UsnJrnl",
    }
    found_zt: set[str] = set()
    for f in csv_files:
        name_lower = f.name.lower()
        for key, pattern in zt_patterns.items():
            if pattern.lower() in name_lower:
                found_zt.add(key)

    # Hayabusa detection (check header of first few CSVs)
    hayabusa = False
    for f in csv_files[:5]:
        try:
            with open(f, "r", errors="replace") as fh:
                header = fh.read(200).lower()
            if "ruletitle" in header and "eventid" in header:
                hayabusa = True
                break
        except OSError:
            pass

    parts = []
    if found_zt:
        parts.append(
            f"Detected ZimmermanTools CSV output "
            f"({', '.join(sorted(found_zt))}). "
            "Use idx_ingest_delimited(path=..., hostname=...) "
            "to ingest."
        )
    if hayabusa:
        parts.append(
            "Detected Hayabusa CSV output. "
            "Use idx_ingest_delimited(path=..., hostname=...) "
            "to ingest."
        )
    if not parts and csv_files:
        parts.append(
            f"Found {len(csv_files)} CSV files but no raw Windows "
            "artifacts. If these are pre-parsed tool output, use "
            "idx_ingest_delimited(path=..., hostname=...)."
        )
    return " ".join(parts) if parts else None


_OTHER_LAYOUTS = (
    "It also takes a triage package or mounted volume (a Windows, Linux or "
    "macOS root, or a folder of host folders that each hold one), and a "
    "container image (E01, VHDX, VHD, VMDK, raw/dd/img/iso, zip, 7z, tar, dmg)."
)


def _evtx_layout_hint(path: Path) -> str | None:
    """How to pass event logs, for a refused .evtx file or a folder holding
    .evtx files; None for anything else."""
    if path.is_file():
        if path.suffix.lower() != ".evtx":
            return None
        return (
            "idx_ingest takes .evtx files as a folder: put this file in a folder "
            "of its own and pass that folder, with hostname set to the machine "
            "the log came from. " + _OTHER_LAYOUTS
        )
    try:
        has_evtx = any(f.suffix.lower() == ".evtx" and f.is_file() for f in path.iterdir())
    except OSError:
        return None
    if not has_evtx:
        return None
    return (
        "idx_ingest takes a folder of .evtx files when hostname names the machine "
        "they came from: pass this folder again with hostname set. " + _OTHER_LAYOUTS
    )


def _kept(folder: Path, keep, skipped: list, prefix: str = "") -> list[Path]:
    """A folder's entries `keep` takes, never a link; each link `keep` would
    take is added to `skipped` (as `prefix` + its name), to be named."""
    kept, links = members(folder)
    skipped += [prefix + f.name for f in links if keep(f)]
    return [f for f in kept if keep(f)]


def _named(skipped: list) -> dict:
    """`{"skipped_links": [...]}` for a preview, {} when nothing was skipped."""
    return {"skipped_links": sorted(skipped)} if skipped else {}


def _detect_hostnames_from_filenames(path: Path, skipped: list | None = None) -> set[str]:
    """Best-effort hostname detection from forensic CSV naming.

    Supports two patterns:
    - Suffix: EvtxECmd-hostname.csv (ZimmermanTools)
    - Prefix: hayabusa-caseid-hostname.csv (Hayabusa pipeline output)
    Each file's host is names_scan.filename_host's, its folder the context:
    Kansa's hostname-Module.csv in a folder named for the host, or under
    Kansa's Output_<14 digits>/<Module>/, gives the host, not the module.
    """
    if not path.is_dir():
        return set()
    from collections import Counter

    exts = {".csv", ".tsv"}
    files = _kept(path, lambda f: f.suffix.lower() in exts, [] if skipped is None else skipped)
    files = files[:50]
    if not files:
        return set()
    from opensearch_mcp.names_scan import filename_host

    suffix_counts: Counter = Counter()
    for f in files:
        named = filename_host(f)
        if named:
            suffix_counts[named.lower()] += 1
    threshold = len(files) * 0.3
    return {h for h, c in suffix_counts.items() if c >= threshold}


# Where evidence may be ingested from, beside the user's home folder
ALLOWED_ROOTS = ("/mnt", "/media", "/run/media", "/evidence", "/cases", "/tmp")

# Path("") is the current folder: an empty or blank path names no evidence
_EMPTY_PATH = (
    "Refused: the path is empty or blank, so it names no evidence. Give the evidence "
    "file or folder to ingest (e.g. evidence/...)."
)


def _case_path(path: str, active=None) -> tuple[str, str | None]:
    """(path, refusal): a relative path is read in the active case's folder,
    the one its pointer names (as case-mcp reads it), joined as case-mcp's
    evidence_register joins it (not normalised, no realpath: a `..` after a
    link is the kernel's), never in this server's cwd. One that is empty or
    blank, leaves the case folder by its own `..`, or names the folder itself,
    is refused before anything is read. An absolute path is returned as
    given. `active`: the call's one read of `_active_case()`."""
    if not str(path).strip():
        return path, _EMPTY_PATH
    if os.path.isabs(path):
        return path, None
    case_id, case_dir = active if active is not None else _active_case()
    if not case_id or not case_dir.is_dir():
        return path, "No active case. Run 'vhir case activate' first."
    rel = os.path.normpath(path)
    if rel == ".":
        return path, (
            f"{path!r} names the case folder itself; give the evidence file or folder "
            "in it (e.g. evidence/...)."
        )
    if rel == ".." or rel.startswith(".." + os.sep):
        return path, (
            f"{path} leaves the case folder ({case_dir}); give a path inside the case, "
            "or an absolute path."
        )
    return str(case_dir / path), None


def _validate_path(path: str) -> str | None:
    """Validate path is in allowed locations, or is an original registered in
    the active case wherever it lies (never home or its hidden folders).
    Returns error string or None."""
    from opensearch_mcp.paths import vhir_home

    if not str(path).strip():
        return _EMPTY_PATH
    p = Path(path).resolve()
    home = vhir_home().resolve()
    # HOME itself, and the hidden files and folders directly in it, hold credentials
    if p.is_relative_to(home):
        below = p.relative_to(home).parts
        if not below or below[0].startswith("."):
            return (
                f"Refused: {path} (resolved target: {p}) is your home folder, or is in your "
                "home folder's hidden configuration area, which can hold credentials, so it "
                "isn't ingested. Copy or move the evidence into a folder that isn't hidden, "
                "such as the case's evidence/ folder, and ingest it from there; if your cases "
                "folder is itself inside a hidden folder, move it to a folder that isn't "
                "hidden first."
            )
    allowed = [home, *(Path(a).resolve() for a in ALLOWED_ROOTS)]
    if not any(p.is_relative_to(a) for a in allowed) and not _registered_original(p):
        return (
            f"Path not in allowed locations "
            f"(~/, /mnt/, /media/, /run/media/, /evidence/, /cases/, /tmp/): {path} "
            f"(resolved target: {p}). The target must be under one of these; copy it in, "
            "or mount or bind it under /mnt, /media or /evidence, or register it where it "
            "lies (a link in the case's evidence/ folder) and ingest it then."
        )
    return None


def _registered_original(p: Path) -> bool:
    """`p` (resolved) is an original registered in the active case, wherever it
    lies: a file, a folder, or a file in a registered folder. case-mcp records
    the target of a link in evidence/, so evidence on read-only storage is
    registered where it is. Never one in the system's folders or Valhuntir's
    keys, registered or not."""
    import json

    from sift_common import SYSTEM_DIRS

    from opensearch_mcp.write_context import case_dir_for

    if any(p.is_relative_to(Path(d).resolve()) for d in SYSTEM_DIRS):
        return False
    try:
        # the case the ingest writes to: ~/.vhir/active_case, as the tools read it
        case_dir = case_dir_for(_get_active_case() or "")
        if case_dir is None:  # no active case: never the working folder's registry
            return False
        registry = json.loads((case_dir / "evidence.json").read_text())
    except Exception:  # noqa: BLE001 - no case or registry: nothing registered
        return False
    files = registry.get("files") if isinstance(registry, dict) else registry
    for e in files if isinstance(files, list) else []:
        if isinstance(e, dict) and e.get("path"):
            root = (case_dir / str(e["path"])).resolve()
            if p == root or (e.get("kind") == "folder" and p.is_relative_to(root)):
                return True
    return False


def _searched_nothing(result: dict) -> bool:
    """Whether the pattern matched no open index: the reply then has no aggregations."""
    return (result.get("_shards") or {}).get("total") == 0


def _no_index_matched(
    result: dict, index: str, tool: str, params: dict, res: CaseResolution, queried: str = ""
) -> dict | None:
    """An error when nothing was searched, audited as tool's call in its case
    (`res`, taken as it started); a query naming another case (`queried`) says
    which case it read, as `_logged_query` does."""
    if not _searched_nothing(result):
        return None
    why = f"No open index matches {index!r}: nothing was searched. "
    why += "Check the case id or index pattern."
    return _refused(why, tool, params, res, queried, "no open index matched")


def _refused(why: str, tool: str, params: dict, res, queried: str = "", summary: str = "") -> dict:
    """The error reply `why`, audited as tool's call in its case (`res`, taken as
    it started), naming the case a query named (`queried`)."""
    err = {"error": why}
    entry = {"params": params}
    _entry_case(res, queried, entry)
    if aid := audit.log(tool=tool, result_summary=summary or why, case_dir=res, **entry):
        err["audit_id"] = aid
    return err


_PARTIAL_LOW = (
    "Totals, counts and buckets are a lower bound: they cover only the shards that "
    "answered, and 0 is not 'no match'."
)
_TEXT_FIELD = re.compile(r"fielddata=true on \[([^\]]+)\]")
_UNFIELDED = (
    (
        "matches too many fields",
        "; a term with no field named, or a field pattern, expanded to more fields "
        "than that index allows: name one field (field:value; in evtx, "
        "winlog.event_data.<Name>:<value>)",
    ),
    (
        "too many nested clauses",
        "; the query expanded past OpenSearch's clause limit: name the fields, or "
        "quote a path or URL (a /.../ is read as a regular expression)",
    ),
)
_BUCKETS = "; use a larger interval or a shorter time window (time_from/time_to)"


def _repair(reason: str, case: str, index: str) -> str:
    """What repairs a shard failure: a term with no field named that expands
    past OpenSearch's limits, or a field that is text where a keyword was
    meant. A vhir.* field is text only in an index made without its template;
    any other is aggregated through a keyword form, in that index alone (a
    case-wide aggregation leaves out every index without it)."""
    for text, fix in _UNFIELDED:
        if text in reason:
            return fix
    m = _TEXT_FIELD.search(reason)
    if not m:
        return ""
    field = m.group(1)
    if field.startswith("vhir."):
        return (
            f"; {field} is text there: the index was made without its template, "
            "delete the index and re-ingest it"
        )
    return (
        f"; {field} is text there: aggregate on a keyword form of {field} "
        f"with index={index}, if that index has one"
    )


def _gap_parts(result: dict, case: str = "") -> tuple[list[str], dict]:
    """What a reply's shards didn't answer, as clauses with this reply's own
    counts (none when every shard answered in time: a skipped shard answered,
    it can't match), and its shard numbers."""
    shards = result.get("_shards") or {}
    total, failed = int(shards.get("total") or 0), int(shards.get("failed") or 0)
    # a red index's shards are neither successful nor failed, with no failures entry
    lost = max(0, total - int(shards.get("successful", total) or 0) - failed)
    timed_out = bool(result.get("timed_out"))
    names, why = [], []
    for f in shards.get("failures") or []:  # grouped: one per index and reason
        index = str(f.get("index") or "?")  # a node's failure has none
        if index in names:
            continue
        cause = f.get("reason") if isinstance(f.get("reason"), dict) else {}
        reason = str(
            cause.get("reason")
            or (cause.get("caused_by") or {}).get("reason")
            or cause.get("type")
            or "no reason given"
        )
        names.append(index)
        why.append(f"{index}: {reason.split('. ')[0][:200]}{_repair(reason, case, index)}")
    parts = []
    if failed:
        named = f" in {'; '.join(why[:5])}" if why else ""
        more = f"; and {len(why) - 5} more indices" if len(why) > 5 else ""
        parts.append(f"{failed} of {total} shard(s) failed{named}{more}")
    if lost:
        parts.append(f"{lost} of {total} shard(s) unavailable")
    if timed_out:
        parts.append("the search timed out")
    numbers = {"total": total, "failed": failed, **({"unavailable": lost} if lost else {})}
    return parts, {"shards": numbers, "failed_indices": names, "timed_out": timed_out}


def _shard_gap(result: dict, case: str = "") -> dict:
    """{} when every shard answered in time. Otherwise `partial: true`, the
    shard counts, the indices that failed, and a warning naming each with its
    reason and what repairs it: an answer from only some shards is a lower
    bound."""
    parts, numbers = _gap_parts(result, case)
    if not parts:
        return {}
    return {
        "partial": True,
        **numbers,
        "partial_warning": f"Incomplete answer: {'; '.join(parts)}. {_PARTIAL_LOW}",
    }


# A wildcard on an IPv4 address: 10.1.2.*, 172.16.5.1?
_IP_WILDCARD = re.compile(r"\b\d{1,3}\.[\d.]*[*?]")
_IP_WILDCARD_HINT = (
    "IP-typed fields return nothing for wildcards: use CIDR, "
    'source.ip:"10.1.2.0/24", ORed with the wildcard across older indices.'
)


def _stale_dates_hint(client, scope: str, query: str, time_field: str = "") -> str:
    """A hint for each index of `scope` that maps an EZ date field the query
    (or `time_field`) names without its own template's format: a date range on it
    matches none of that index's records, or, mapped without ignore_malformed,
    the index rejected each record with a value in the EZ tools' format. ""
    for any other query, and when the csv template's file can't be read: the
    hint never fails the query."""
    from opensearch_mcp.mappings import REJECTED, csv_date_fields, stale_date_indices

    try:
        ez = csv_date_fields()
    except Exception:
        return ""
    named = {f for f in ez if f == time_field
             or re.search(rf"(?<![\w.]){re.escape(f)}\s*:", query or "")}  # fmt: skip
    if not named:
        return ""
    rejecting: set = set()
    stale = stale_date_indices(client, scope, named, rejecting)
    return " ".join(
        (
            f"{index} has an older date mapping; its EZ date fields' {REJECTED}:"
            if index in rejecting
            else f"{index} has an older date mapping; its EZ date fields aren't read as dates, so "
            "date ranges on them miss its records:"
        )
        + " delete the index and re-ingest, then re-run idx_enrich_triage/intel"
        for index in stale
    )


def _add_hint(resp: dict, hint: str) -> None:
    if hint:
        resp["hint"] = hint + (f" {resp['hint']}" if resp.get("hint") else "")


def _query_clause(query: str) -> dict:
    """The AI's query string as the clause the query tools search with, built
    here alone so that _query_note asks OpenSearch about the clause that ran."""
    return {"query_string": {"query": query}}


_OPTIONAL = (
    "OpenSearch read this query with some clauses optional: beside AND (or +), a clause "
    "joined only by OR doesn't have to match, so it neither widens nor narrows the result. "
    "To match A and either B or C, write A AND (B OR C); A AND B OR C AND D requires all "
    "four, so write (A AND B) OR (C AND D) for either pair. OpenSearch's reading "
    "(+ = must match): "
)
_NOT_CHECKED = "The query's AND/OR grouping wasn't checked ({})."
_UNMAPPED = 'MatchNoDocsQuery("unmapped fields ['
_CLAUSE = re.compile(r" [+#-]|[:(]")  # from the first space: a space, then a mark, or a : or (


def _levels(text: str) -> list[dict]:
    """The levels of one OpenSearch explanation, innermost first: the whole of
    it and each (...) group not inside a term (a "(" after a letter, digit or _
    is a term's, as in ConstantScore(...)). Each has the marks its clauses
    start with ("" for none) and where " | " joins them. A backslash-escaped
    character, the space included, a phrase (a "..." after a colon, with any ~N),
    a regex (a /.../ after a colon, to its first unescaped / when a space, a ")"
    or the end follows that and nothing after a space in it may start a clause:
    a mark, or a : or ( later) and a
    MatchNoDocsQuery("...") reason belong to their clause. A value that only
    may be a regex (a prefix renders as f:/etc*) is read as plain text, so an
    unsure reading keeps the note."""
    stack = [{"at": 0, "marks": set(), "bars": [], "term": False}]
    done: list[dict] = []
    i, start = 0, True
    while i < len(text):
        top, ch = stack[-1], text[i]
        if start and not top["term"] and ch != " ":
            top["marks"].add(ch if ch in "+-#" else "")
            start = False
        if ch == "\\":
            i += 2
            continue
        close = '")' if text.startswith('MatchNoDocsQuery("', i) else ""
        if ch == '"' and text[i - 1 : i] == ":":
            close = '"'
        if ch == "/" and text[i - 1 : i] == ":":
            end = i + 1
            while end < len(text) and text[end] != "/":
                end += 2 if text[end] == "\\" else 1
            space = text.find(" ", i, end)
            if (
                end < len(text)
                and text[end + 1 : end + 2] in " )"
                and (space < 0 or not _CLAUSE.search(text, space, end))
            ):
                i = end + 1
                continue
        if close:
            end = text.find(close, i + 1)
            i = len(text) if end < 0 else end + len(close)
            continue
        if ch == "(":
            term = text[i - 1 : i].isalnum() or text[i - 1 : i] == "_"
            stack.append({"at": i + 1, "marks": set(), "bars": [], "term": term})
            start = True
        elif ch == ")" and len(stack) > 1:
            done.append({**stack.pop(), "end": i})
            start = False
        elif ch == " " and not top["term"]:
            start = True
            if text.startswith(" | ", i):
                top["bars"].append(i)
        i += 1
    done += [{**level, "end": len(text)} for level in reversed(stack)]
    return [level for level in done if not level["term"]]


def _reading(text: str, level: dict, levels: list[dict]) -> str:
    """The level that fired, each " | " group in it (a field expansion) shown
    as its field count and first member, cut at 300 characters."""
    groups, last = [], -1
    for g in sorted(levels, key=lambda g: g["at"]):
        if g["bars"] and g["at"] > max(level["at"], last) and g["end"] < level["end"]:
            groups.append(g)
            last = g["end"]
    out = text[level["at"] : level["end"]]
    for g in reversed(groups):
        a, b = g["at"] - 1 - level["at"], g["end"] + 1 - level["at"]
        out = f"{out[:a]}({len(g['bars']) + 1} fields: {text[g['at'] : g['bars'][0]]}){out[b:]}"
    return out if len(out) <= 300 else out[:300] + "…"


def _grouping_note(answer: dict) -> str:
    """query_note from OpenSearch's _validate/query?explain=true answer alone,
    never the query string. When a level of any valid explanation has a + or #
    clause beside an unmarked one, the unmarked one is optional: OpenSearch's
    reading of that level, from the explanation with the fewest unmapped-field
    leaves (a field its index lacks), the first on a tie. Otherwise, when an
    index wasn't read, the grouping wasn't checked, and how many weren't. ""
    when every index was read."""
    explained = answer.get("explanations") or []
    trapped = []
    for e in explained:
        text = e.get("explanation") if e.get("valid") is True else None
        levels = _levels(text) if isinstance(text, str) else []
        for level in levels:
            if level["marks"] & {"+", "#"} and "" in level["marks"]:
                trapped.append((text.count(_UNMAPPED), text, level, levels))
                break
    if trapped:
        _, text, level, levels = min(trapped, key=lambda t: t[0])
        return _OPTIONAL + _reading(text, level, levels)
    bad = [e for e in explained
           if e.get("valid") is not True or not isinstance(e.get("explanation"), str)]  # fmt: skip
    if bad:
        why = str(bad[0].get("error") or "no reading").rsplit("Exception: ", 1)[-1][:150]
        return _NOT_CHECKED.format(f"{len(bad)} of {len(explained)} indices: {why}")
    if not explained:
        return _NOT_CHECKED.format("no index checked: OpenSearch gave no reading")
    if answer.get("valid") is not True:
        return _NOT_CHECKED.format("OpenSearch called the query invalid")
    return ""


def _query_note(resp: dict, client, index: str, clause: dict) -> None:
    """Once per query tool call, after its search succeeded: how OpenSearch
    read `clause` on the same `index` (_grouping_note), as `query_note`. Its
    own 5 s limit; a check that fails says so and changes nothing else."""
    try:
        answer = client.indices.validate_query(
            index=index, body={"query": clause}, explain=True, request_timeout=5
        )
        note = _grouping_note(answer)
    except ConnectionTimeout:
        note = _NOT_CHECKED.format("no index checked: it timed out after 5 s")
    except Exception as e:
        note = _NOT_CHECKED.format(f"no index checked: {type(e).__name__}")
    if note:
        resp["query_note"] = note


_INGEST_AGG_CAP = 1000
# The ingests a search that found nothing lists: one host's triage is some 400 steps, so
# a case of many hosts needs more than the ids kept on an entry; saved beside its reply.
# With the aggregations beside it, still far below OpenSearch's 65,535 buckets a request
_SEARCHED_INGEST_CAP = 10_000


def _ingest_aggs() -> dict:
    """Sibling aggregations that record which ingests a query's records came
    from: their distinct `vhir.ingest_audit_id` (capped) and how many carry
    none."""
    field = "vhir.ingest_audit_id"
    return {
        "result_ingests": {"terms": {"field": field, "size": _INGEST_AGG_CAP}},
        "result_ingests_missing": {"missing": {"field": field}},
    }


def _ingest_params(result: dict) -> dict:
    """The audit params from `_ingest_aggs`: the sorted ids, and, when not
    zero, the records with no id and those past the cap: never dropped
    silently."""
    aggs = result.get("aggregations") or {}
    terms = aggs.get("result_ingests") or {}
    ids = sorted(
        b["key"] for b in terms.get("buckets", []) if isinstance(b.get("key"), str) and b["key"]
    )
    out: dict = {"result_ingests": ids}
    missing = (aggs.get("result_ingests_missing") or {}).get("doc_count", 0)
    if missing:
        out["result_ingests_missing"] = missing
    overflow = terms.get("sum_other_doc_count", 0)
    if overflow:
        out["result_ingests_overflow"] = overflow
        out["result_ingests_cap"] = _INGEST_AGG_CAP
    return out


# The aggregations on vhir.ingest_audit_id that record which ingests a query read
_TRACE_AGGS = ("searched", "result_ingests", "result_ingests_missing")


def _traced_search(client, index: str, body: dict) -> tuple[dict, list[str]]:
    """The search, and the indices it couldn't trace. An index that keeps
    vhir.ingest_audit_id as text (hand-made or reindexed) fails the aggregations
    on it, on its shards or in the whole request: then the same search again
    without them, so its answer never depends on them. One request otherwise."""
    field = "vhir.ingest_audit_id"
    try:
        result = _os_call(client.search, index=index, body=body)
        failures = (result.get("_shards") or {}).get("failures") or []
        names = sorted({str(f.get("index") or "?") for f in failures if field in str(f)})
    except RuntimeError:
        raise  # no reply: _os_call says why
    except Exception as e:  # every shard failed: an error naming the field
        # _os_call's ValueError carries the client's RequestError as its cause
        info = getattr(e, "info", None) or getattr(e.__cause__, "info", None)
        if field not in str(e) + str(info or "") or not set(_TRACE_AGGS) & set(
            body.get("aggs") or {}
        ):
            raise
        error = (info.get("error") or {}) if isinstance(info, dict) else {}
        failed = [f for f in error.get("failed_shards") or [] if isinstance(f, dict)]
        causes = failed or [c for c in error.get("root_cause") or [] if isinstance(c, dict)]
        names = sorted({str(c.get("index") or "?") for c in causes or [{}]})
    if not names or not set(_TRACE_AGGS) & set(body.get("aggs") or {}):
        return result, []
    aggs = {k: v for k, v in body["aggs"].items() if k not in _TRACE_AGGS}
    again = {k: v for k, v in body.items() if k != "aggs"} | ({"aggs": aggs} if aggs else {})
    return _os_call(client.search, index=index, body=again), names


def _closed(client, index: str) -> list[str] | None:
    """The closed indices `index` names, which a search leaves out without a
    word; None when that couldn't be read."""
    try:
        rows = client.cat.indices(
            index=index, format="json", h="index,status", expand_wildcards="closed"
        )
        return sorted(r["index"] for r in rows or [] if r.get("status") == "close")
    except Exception:
        return None


def _searched_aggs() -> dict:
    """One `global` aggregation, in the query's own request, over every record
    in the indices it searched (not only those the query matched): records per
    index (and those with no @timestamp, which a window leaves out, in
    time_from/time_to or in the query itself) and per ingest, and those with
    no ingest. A search that finds nothing is
    then traced through what it searched."""
    field = "vhir.ingest_audit_id"
    indices: dict = {
        "terms": {"field": "_index", "size": _INGEST_AGG_CAP},
        "aggs": {"untimed": {"missing": {"field": "@timestamp"}}},
    }
    return {
        "searched": {
            "global": {},
            "aggs": {
                "indices": indices,
                "ingests": {"terms": {"field": field, "size": _SEARCHED_INGEST_CAP}},
                "ingests_missing": {"missing": {"field": field}},
            },
        }
    }


def _searched_params(result: dict, client=None, index: str = "", untraceable=()) -> dict:
    """The audit params from `_searched_aggs` and the reply's own counts: how
    many records matched and whether every shard answered; when none matched,
    every index and ingest searched, with their records (and those with no
    @timestamp, for a window), those with no ingest and those past the cap, the
    closed indices it left out, and the indices it couldn't trace. A part left
    out reads as not searched."""
    shards = result.get("_shards") or {}
    total = (result.get("hits") or {}).get("total") or {}
    out: dict = {
        "v": 1,
        "hits": total.get("value"),
        "hits_relation": total.get("relation"),
        "shards": {k: shards.get(k) for k in ("total", "successful", "skipped", "failed")},
        "timed_out": result.get("timed_out"),
    }
    agg = (result.get("aggregations") or {}).get("searched")
    if out["hits"] == 0 and isinstance(agg, dict):

        def terms(name: str, key: str) -> tuple[list, int | None]:
            got = agg.get(name) or {}
            rows = [
                {
                    key: b["key"],
                    "records": b.get("doc_count"),
                    **({"untimed": b["untimed"].get("doc_count")} if "untimed" in b else {}),
                }
                for b in got.get("buckets", [])
                if isinstance(b.get("key"), str) and b["key"]
            ]
            return rows, got.get("sum_other_doc_count")

        out["records"] = agg.get("doc_count")
        out["indices"], out["indices_overflow"] = terms("indices", "index")
        out["ingests"], out["ingests_overflow"] = terms("ingests", "id")
        out["ingests_missing"] = (agg.get("ingests_missing") or {}).get("doc_count")
        out["cap"] = _SEARCHED_INGEST_CAP
    if untraceable:
        out["untraceable"] = list(untraceable)
    if out["hits"] == 0:
        out["closed"] = _closed(client, index) if client is not None else None
    return {"searched": out}


def _save_searched(folder: Path, entry: dict) -> Path | None:
    """The ingests a search that found nothing searched, moved off its entry
    into `searched.json` beside its reply: the entry keeps the file's path,
    SHA-256 and count (`ingests_file`), so it stays small however many they
    are. The file, or None when the entry lists none."""
    import hashlib

    params = entry.get("params") or {}
    searched = params.get("searched") or {}
    if not isinstance(searched.get("ingests"), list):
        return None
    rows = searched["ingests"]
    data = json.dumps(rows, ensure_ascii=False).encode("utf-8")
    path = folder / "searched.json"
    path.write_bytes(data)
    kept = {k: v for k, v in searched.items() if k != "ingests"}
    kept["ingests_file"] = {
        "path": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "count": len(rows),
    }
    entry["params"] = {**params, "searched": kept}
    return path


def _entry_case(res, queried: str, entry: dict) -> Path | None:
    """The case a call's entry goes to (beside VHIR_AUDIT_DIR, or the case while
    it is one), or None; the entry is then that case's, and a query naming
    another case (`queried`, the tool's case_id) says which case it read."""
    root = Path(res.audit_dir).parent if res.audit_dir else Path(res.path)
    if not (res.audit_dir or (res.outcome == "case" and is_case(root))):
        return None
    if is_case(root):  # a folder with no CASE.yaml: its name is no case's id
        entry.setdefault("case_id", root.name)  # that case's, too
    if queried and queried != root.name:
        entry["params"] = {**(entry.get("params") or {}), "queried_case": queried}
    return root


def _reply_bytes(resp: dict) -> int:
    """The reply's size as sent: FastMCP's own serialization of a tool's dict in
    the shown form show_tool_replies sends, with its NOTE block when that changed it."""
    seen = visible_surrogates(resp)
    note = len(_SHOWN_NOTE.encode("utf-8")) if seen != resp else 0
    return len(pydantic_core.to_json(seen, fallback=str, indent=2)) + note


_HITS_REACHED = 10_000  # OpenSearch's max_result_window: the hits a search reaches by offset
_CUT_FLOOR = 100  # no string is cut shorter: a status or a name reads whole
# the reply's own ids, what a fetch or page keys on: never cut, whatever their length. Only the
# reply's: at its top level (a document's field there, under `docs`, is not) and in the entries
# of a list `ids` names (_cut_to); a document's own field of the same name is cut like any other
_WHOLE_KEYS = frozenset({"_id", "_index", "run_id", "audit_id", "next_offset"})
_HIT_IDS = frozenset({"_id", "_index"})  # a hit's, in each entry of idx_search: idx_get_event's
_AGAIN = "this tool returns them from its offset parameter set to this reply's next_offset"
_NARROW = ("ask this tool for fewer, by the parameters its description gives for how much "
           "it returns")  # fmt: skip
_ONE_CUT = "the entry returned is cut deeper to fit, the rest of each value or name cut left out"
_ONE_HELD = "this reply's _note says where each value cut is whole, or that no place holds it"
_HIT_HELD = "its _index and _id are whole: idx_get_event returns it whole by them"
_OWN_KEYS = ("next_offset returned page_note too_large audit_id _cut _cut_names _note "
             "_as_json_text").split()  # fmt: skip


def _cut_name(k, n: int, v: dict, out: dict, tries: dict):
    """k as shown in out, v's keys cut to n: over n, cut to n and "...", and a number after it
    when another key of v or out reads the same."""
    if not isinstance(k, str) or len(k) <= n:
        return k
    base = shown = k[:n] + "..."
    i = tries.get(base, 1)
    while shown in v or shown in out:
        i += 1
        shown = f"{base}{i}"
    tries[base] = i
    return shown


def _cut_strings(v, n: int, cuts: dict, at: str = "", names: dict | None = None, keep=()):
    """v with each string over n cut to n and "...", its path and length in cuts; each name over
    n cut so too (_cut_name), its path as shown and its length in names. A key in `keep`, of v or
    of each entry of v when v is a list, keeps its value whole: no deeper."""
    if isinstance(v, str) and len(v) > n:
        cuts[at] = len(v)
        return v[:n] + "..."
    if isinstance(v, list):
        return [_cut_strings(x, n, cuts, f"{at}[{i}]", names, keep) for i, x in enumerate(v)]
    if not isinstance(v, dict):
        return v
    out: dict = {}
    tries: dict = {}
    for k, x in v.items():
        shown = _cut_name(k, n, v, out, tries)
        path = f"{at}.{shown}" if at else str(shown)
        if shown != k and names is not None:
            names[path] = len(k)
        out[shown] = x if k in keep else _cut_strings(x, n, cuts, path, names)
    return out


_ROOM = ", with more room for each value"
_LOWER = ": this tool's limit parameter set lower returns fewer {}" + _ROOM
_APART = (": narrow this tool's query parameter, or set its field parameter to another field, "
          "to tell them apart")  # fmt: skip
_CUT_TIPS = {  # each route's next step for a value no place holds whole: its own parameters
    "idx_search": _LOWER.format("results"),
    "idx_aggregate": _APART,
    "idx_field_values": _APART,
    "idx_timeline": ": this tool's interval parameter set wider, or its time_from and time_to "
                    "parameters set closer, returns fewer buckets" + _ROOM,
    "idx_status": ": each index it names is listed whole in the indices of this reply and of "
                  "the pages this tool's offset parameter returns",
    "idx_case_summary": ": this tool's offset parameter set to a later artifact type returns "
                        "fewer types" + _ROOM,
    "idx_ingest_status": ": this tool's run_id parameter set to a run_id in this reply returns "
                         "that run alone" + _ROOM,
    "idx_list_detections": _LOWER.format("findings"),
    "idx_host_inventory": _LOWER.format("entries of each list"),
}  # fmt: skip


def _cut_to(reply: dict, n: int, docs=(), tool="", deep=None, ids=None) -> dict:
    """Strings and names over n cut (under a key of `deep`, over its own number), in _cut and
    _cut_names; whole from idx_get_event under `docs`, else `tool`'s. The reply's own ids stay
    whole: _WHOLE_KEYS at its top level, but for a field under `docs`, and in each entry of a
    list under a key of `ids`, that key's."""
    tip = _CUT_TIPS.get(tool, "")
    own = {k: reply[k] for k in ("page_note", "too_large") if k in reply}  # the tool's: whole
    each: dict = {k: {} for k in reply if k not in own}  # each key's cut paths and lengths
    named: dict = {k: {} for k in each}  # each key's cut names, by path as shown: their lengths
    out: dict = {}
    tries: dict = {}
    for k, x in reply.items():  # its own names cut too
        if k in own:
            continue
        shown = _cut_name(k, n, reply, out, tries)
        named[k].update({shown: len(k)} if shown != k else {})
        at, keep = (deep or {}).get(k, n), (ids or {}).get(k, ())
        mine = k in _WHOLE_KEYS and k not in docs  # the reply's id, not a document's field
        out[shown] = x if mine else _cut_strings(x, at, each[k], str(shown), named[k], keep)
    cuts = {p: m for c in each.values() for p, m in c.items()}
    names = {p: m for c in named.values() for p, m in c.items()}
    if not cuts and not names:
        return reply
    tops = [k for k, c in each.items() if (c or named[k]) and k in docs]  # held whole elsewhere
    others = any(c or named[k] for k, c in each.items() if k not in tops)  # any other cut
    note = ". ".join(
        ["Values in _cut (path: length) are cut to fit the reply, to their first characters "
         "and '...', the rest of each left out: none to filter or count by"] * bool(cuts)
        + ["Names in _cut_names (path as shown: length) are cut the same way, a number after "
           "the '...' when two would read the same"] * bool(names)
    )  # fmt: skip
    doc = "idx_get_event returns a document's value whole when its field parameter names it"
    if any(named[k] for k in tops):  # a cut name: field set to it as shown
        doc += ", and each whole name a cut name stands for when it is set to that name as shown"
    if tops and not others:
        note += f". {doc}"
    elif tops:
        note += f". Those under {', '.join(tops)}: {doc}. This reply names no place that holds "
        note += f"the others whole{tip}"
    else:
        note += f", and this reply names no place that holds them whole{tip}"
    said = {"_cut": cuts} if cuts else {}
    return {**out, **own, **said, **({"_cut_names": names} if names else {}), "_note": note}


def _scalars(v, gone: set):
    """v with its lists of values left out, the keys of those not empty put in gone: what a reply
    says of itself."""
    if isinstance(v, dict):
        lists = {k for k, x in v.items()
                 if isinstance(x, list) and not any(isinstance(i, dict) for i in x)}  # fmt: skip
        gone.update(k for k in lists if v[k])
        return {k: _scalars(x, gone) for k, x in v.items() if k not in lists}
    if isinstance(v, list):
        return [_scalars(x, gone) for x in v if isinstance(x, dict)]
    return v


def _stated(r: dict, size=_reply_bytes) -> dict:
    """r with the size its too_large states made the size r is, that number's digits counted."""
    if not str(r.get("too_large", "")).startswith("this reply is "):
        return r
    k, t = -1, r
    while k != (k := size(t)):
        t = {**r, "too_large": re.sub(r"[\d,]+", f"{k:,}", r["too_large"], count=1)}
    return t


def _fit_pages(
    build,
    most: int,
    offset,
    how="",
    size=_reply_bytes,
    narrow="",
    cut=_cut_to,
    listed="",
    one=True,
    named=False,
    held="",
) -> tuple[dict, int | None]:
    """build(n), n of its most entries, cut to REPLY_BYTES by the steps below while over, by size;
    with the entries kept (None: not cut). `how` names or counts them; `narrow`: ask for less;
    `listed`: the key of the list a page's returned counts, when not its n entries; `one`: no page
    is empty while one entry, cut, fits, its page_note saying so and `held`, where it is whole
    (else _ONE_HELD); `named`: an entry left out is named in the reply, so that one entry is cut
    deeper only in its own lists, never the reply's own fields."""

    def page(n: int) -> dict:
        if n == most or how is None:  # None: build(n) says itself what it cut
            return build(n)
        more = {"next_offset": offset + n} if offset is not None and n else {}
        some = f"{n} of {most}" if n else "none of the"
        cut = how(n) if callable(how) else f"{some} {how or 'entries'}"
        ways = [_AGAIN] * bool(more) + [narrow or _NARROW] * bool(narrow or not more)
        left = f"; {'the rest are' if n else 'they are'} left out: {', or '.join(ways)}"
        own = f"; {b['page_note']}" if "page_note" in (b := build(n)) else ""  # its own, after
        note = f"{cut} fit the {REPLY_BYTES:,}-byte reply limit{left}{own}"
        return {**b, "returned": len(b[listed]) if listed else n, **more, "page_note": note}

    whole, top = page(most), _MAX_FIELD_CHARS
    if size(whole) <= REPLY_BYTES:
        return whole, None
    if how == "characters":  # its entries are one value's characters: none is cut
        return fit_reply(page, most, size)
    measured = cut(whole, 0)  # each string and name a cut shortens, with the reply's ids whole
    longest = max([*measured.get("_cut", {}).values(), *measured.get("_cut_names", {}).values()],
                  default=0)  # fmt: skip
    if longest > top:  # every entry, its longest strings and names cut
        out, _ = fit_reply(lambda k: cut(whole, top + k), longest - top, size)
        if size(out) <= REPLY_BYTES:
            return out, most
    out, kept = fit_reply(lambda n: cut(page(n), top), most, size)
    if size(out) <= REPLY_BYTES and kept != 0:
        return out, kept
    if one and most:  # one entry cut deeper, the rest from its next_offset, before none
        first, none = page(1), page(0) if named else {}
        lists = [k for k, x in first.items() if isinstance(x, list) and x != none.get(k)]
        said = f"{_ONE_CUT}; {held or _ONE_HELD}"  # after the page's own note, if any
        first = {**first, "page_note": f"{first['page_note']}; {said}" if "page_note" in first
                 else said}  # fmt: skip

        def deeper(k: int) -> dict:  # named: the reply's own fields stay as cut to top
            if not named:  # nothing names it if left out: the whole page cut deeper
                return cut(first, _CUT_FLOOR + k)
            return cut(first, top, deep=dict.fromkeys(lists, _CUT_FLOOR + k))

        got, _ = fit_reply(deeper, top - _CUT_FLOOR, size)
        if size(got) <= REPLY_BYTES:
            return got, 1
    if size(out) <= REPLY_BYTES:
        return out, kept
    out, _ = fit_reply(lambda k: cut(page(0), _CUT_FLOOR + k), top - _CUT_FLOOR, size)
    if size(out) <= REPLY_BYTES:
        return out, 0
    was = f"it was {size(out):,} bytes, over the {REPLY_BYTES:,} a client is sure to show whole"
    gone: set = set()

    def told(r, what, where):  # r with its note, which states the size r is sent at
        said = f"this reply is 0 bytes; with {what} {was}, so they are left out: {where}"
        return _stated({**r, "too_large": said}, size)

    out = cut(_scalars(page(0), gone), _CUT_FLOOR)  # what it says of each listed
    out = told(out, f"its {', '.join(sorted(gone))}" if gone else "its entries", narrow or _NARROW)
    if size(out) <= REPLY_BYTES:
        return out, 0
    keep = {k: whole[k] for k in ("total", "total_docs", "audit_id") if k in whole}
    return told(cut(keep, _CUT_FLOOR), "its entries and its other fields", _NARROW), 0


def _logged_query(
    resp: dict,
    res: CaseResolution,
    queried: str = "",
    items: str = "",
    offset=None,
    hits=None,
    pages=None,
    records=None,
    docs=(),
    narrow="",
    entry_ids=None,
    **entry,
) -> dict:
    """Write a query's audit entry, and save its response, as returned to the
    AI, beside it: `extractions/<audit id>/response.json`, its SHA-256 on the
    entry, so a quote of the response can be checked against what the AI was
    given; with the ingests searched, when it found nothing (_save_searched).
    All go to the call's case (`res`, taken as it started: `_call_case`). A
    query naming another case (`queried`, the tool's case_id) says which case it read.
    Returns the response with its audit id; without an entry, the response saying why, and
    nothing saved. Cut by `items` or
    `pages` (_fit_pages), whose notes give `narrow` as the way to ask for less; the ids in the
    entries of a list `entry_ids` names (_cut_to's ids), and each hit's _id and _index, whole."""
    import contextlib
    import hashlib

    from sift_common.audit import AuditOutcome, mkdir_in_case

    # The id is minted for the call's case, and the response and the entry go
    # to it only while it is still a case
    aid = audit._next_audit_id()
    rows = resp.get(items) if items else None
    if not pages and isinstance(rows, list):
        cap = {"truncated": True} if "truncated" in resp else {}  # only when rows are left out
        pages = (lambda n: {**resp, items: rows[:n], **(cap if n < len(rows) else {})}, len(rows))
    build, most, *how = pages or (lambda n: resp, 0, None)  # (build, most), then how, then bare
    bare = how.pop() if len(how) == 2 else None  # its page with every host list left out

    whole_ids = {**(entry_ids or {}), **({items: _HIT_IDS} if hits is not None and items else {})}

    def cut(r, n, deep=None):
        return _cut_to(r, n, docs, entry.get("tool", ""), deep, whole_ids)

    def fit(say, build=build) -> tuple[dict, int | None]:  # cut with say's words, then those whole
        out, kept = _fit_pages(build, most, offset, *how, size=lambda r: _reply_bytes(say({**r})),
                               cut=cut, narrow=narrow, one=bare in (None, build), named=bool(hits),
                               held=_HIT_HELD * bool(hits and items))  # fmt: skip
        if kept == 0 and most and bare not in (None, build):  # no entry fits with the hosts
            return fit(say, bare)
        if kept == 0 and hits:  # each hit not returned, by what idx_get_event takes
            ids = [{"_index": h.get("_index"), "_id": h.get("_id")} for h in hits]

            def told(r, k=1):  # r with k ids and the words naming them, all counted
                said = "page_note" if "page_note" in r else "too_large"
                whom = "each hit left out" if k == len(ids) else "each hit listed"
                tell = f"{r.get(said, 'none')}; idx_get_event returns {whom}, by its "
                tell += "_index and _id in not_returned"
                more = {"next_offset": offset + k} if offset is not None and k < len(ids) else {}
                if k < len(ids):  # the list cut too: where the hits not in it are
                    tell += f"; {len(ids) - k} more hits left out are not listed: {_NARROW}"
                    tell += f", or {_AGAIN}" * bool(more)
                return _stated(say({**r, said: tell, "not_returned": ids[:k], **more}))

            got, _ = _fit_pages(build, most, offset, *how, cut=cut, narrow=narrow, one=False,
                                size=lambda r: _reply_bytes(told(r)))  # fmt: skip
            if _reply_bytes(told(got)) <= REPLY_BYTES:  # else as it was: its note says narrow
                return fit_reply(lambda k: told(got, k), len(ids), _reply_bytes)[0], kept
        return say({**out}), kept

    out, kept = fit(lambda r: {**r, "audit_id": aid})
    if kept is not None:  # the entry says how much of the answer was returned
        entry["result_summary"] = f"{entry.get('result_summary', '')}; {kept} returned to fit"
    if hits is not None:  # the records the AI was given, one per result
        entry["params"] = {**entry.get("params", {}), **_hit_params(hits[:kept])}
    if records:  # the same, for entries other than hits
        entry["params"] = {**entry.get("params", {}), **records(kept)}
    saved = searched = None
    # Beside VHIR_AUDIT_DIR (not a case: made as needed), or in the case
    if root := _entry_case(res, queried, entry):
        try:
            if res.audit_dir:
                folder = root / "extractions" / aid
                folder.mkdir(parents=True)
            else:
                folder = mkdir_in_case(root, "extractions", aid)
            shown = visible_surrogates(out)  # as the reply shows it (\udcxx)
            data = json.dumps(shown, ensure_ascii=False, default=str).encode("utf-8")
            (folder / "response.json").write_bytes(data)
            searched = _save_searched(folder, entry)
            saved = {"path": str(folder / "response.json"),
                     "sha256": hashlib.sha256(data).hexdigest()}  # fmt: skip
        except OSError as e:
            logger.warning("query response not saved: %s", e)
            if res.audit_dir or is_case(root):  # not a case moved away
                why = f"its response was not saved ({e}), so this reply is the only copy of it"
                return fit(AuditOutcome("write_failed", detail=why).note)[0]
    extra = {"response": saved} if saved else None
    outcome = audit.record(audit_id=aid, extra=extra, case_dir=res, **entry)
    if outcome.audit_id is None:
        if saved:  # an entry that wasn't written leaves no file of its own
            Path(saved["path"]).unlink(missing_ok=True)
            if searched:
                searched.unlink(missing_ok=True)
            with contextlib.suppress(OSError):  # gone with its case
                Path(saved["path"]).parent.rmdir()
        return fit(outcome.note)[0]
    return out


def _related_doc_params(client, related: list[dict]) -> dict:
    """The documents the findings matched, as a search's records are recorded
    (ingest, content hash, original), read with one mget."""
    docs = [{"_index": r["index"], "_id": d} for r in related for d in r["related_doc_ids"]]
    if not docs:
        return {}
    fields = ["vhir.ingest_audit_id", "vhir.content_hash", "vhir.original.sha256",
              "triage.op_id", "threat_intel.iocs"]  # fmt: skip
    try:
        got = client.mget(body={"docs": docs}, _source_includes=fields)
    except Exception as e:  # recorded, not dropped: the findings still name them
        return {"result_docs_error": str(e)[:200]}
    return _hit_params([d for d in got.get("docs", []) if d.get("found")])


def _enrichment_ops(src: dict) -> dict:
    """The enrichment groups on a record and the step that wrote each: the
    triage group's `triage.op_id`, each threat-intel entry's `op_id`."""
    out: dict = {}
    triage = _field(src, "triage.op_id")
    if isinstance(triage, str) and triage:
        out["triage"] = triage
    iocs = _field(src, "threat_intel.iocs")
    ids = sorted({e["op_id"] for e in iocs if isinstance(e, dict) and e.get("op_id")}) if (
        isinstance(iocs, list)
    ) else []  # fmt: skip
    if ids:
        out["threat_intel"] = ids
    return out


def _field(src: dict, dotted: str):
    """`dotted` in a record, given dotted or nested."""
    if dotted in src:
        return src[dotted]
    node = src
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _hit_params(hits: list) -> dict:
    """What a query returned, for its audit entry: the ingests its records
    came from, how many carry none (never dropped silently), and each record
    (its index, id, ingest, content hash and original) so a finding citing it
    can be checked against the stored record."""
    ids: set = set()
    missing = 0
    docs = []
    for h in hits:
        src = h.get("_source") if isinstance(h.get("_source"), dict) else {}
        aid = _field(src, "vhir.ingest_audit_id")
        if isinstance(aid, str) and aid:
            ids.add(aid)
        else:
            missing += 1
        doc = {
            "_index": h.get("_index", ""),
            "_id": h.get("_id", ""),
            "ingest_audit_id": aid if isinstance(aid, str) else "",
            "content_hash": _field(src, "vhir.content_hash") or "",
            "original_sha256": _field(src, "vhir.original.sha256") or "",
        }
        enrichment = _enrichment_ops(src)
        if enrichment:  # the enrichment groups on it, with the step that wrote each
            doc["enrichment"] = enrichment
        docs.append(doc)
    out: dict = {"result_ingests": sorted(ids), "result_docs": docs}
    if missing:
        out["result_ingests_missing"] = missing
    return out


def _time_field_of(name: str) -> str | None:
    """The time field of index `name`'s EZ tool, if it has one."""
    from opensearch_mcp.tools import TOOLS
    from opensearch_mcp.write_context import artifact_type_of

    fields = {c.index_suffix: c.time_field for c in TOOLS.values() if c.time_field}
    return fields.get(artifact_type_of(name))


def _untimed_note(client, index: str, why: str, held=None) -> str:
    """The indices `index` names whose mapping has no @timestamp (the EZ-tool
    CSV indices idx_ingest makes; other routes' templates map it), which a
    window, the default timeline and the case time range leave out: a note
    naming them, or "". Read from the mapping, so an index whose records all
    fall outside a window isn't named. A failed read says so. `held` is
    idx_search's own read of the @timestamp holders (or what it raised)."""
    try:
        if isinstance(held, Exception):
            raise held
        types, _, every = held or _field_holders(client, index, "@timestamp")
    except Exception as e:
        return f"{_UNCHECKED} ({type(e).__name__}); EZ-tool CSV indices {why}"
    names = sorted(set(every) - {n for ns in types.values() for n in ns})
    if not names:
        return ""

    def one(n: str) -> str:
        f = _time_field_of(n)
        return f"{n} (time field {f})" if f else n

    more = f", and {len(names) - 5} more indices" if len(names) > 5 else ""
    return (
        f"{len(names)} index(es) have no event time and {why}: "
        + ", ".join(one(n) for n in names[:5])
        + f"{more}; query them by their own field with index="
    )


def _agg_time(agg: dict) -> str | None:
    """A min/max date aggregation's time, as OpenSearch writes it. Over indices
    some of which lack the field, 3.5.0 gives only `value` (epoch ms): that time
    is written the same way."""
    if agg.get("value_as_string"):
        return agg["value_as_string"]
    if not isinstance(agg.get("value"), (int, float)):
        return None
    from datetime import datetime, timezone

    t = datetime.fromtimestamp(agg["value"] / 1000, tz=timezone.utc)
    return t.isoformat(timespec="milliseconds").replace("+00:00", "Z")


_WINDOW = "are left out of time_from/time_to"
_UNCHECKED = "couldn't check which indices lack an event time"  # the failed-read note's start


def _floor() -> str:  # memory's plausible-time floor: a zero FILETIME (1601) leads no range
    from opensearch_mcp.parse_memory import _EARLIEST_TIME

    return _EARLIEST_TIME.date().isoformat()


def _ceiling() -> str:  # memory's plausible-time ceiling: no later time ends a range
    from opensearch_mcp.parse_memory import _latest_time

    return _latest_time().strftime("%Y-%m-%dT%H:%M:%SZ")


def _within(edge: str, query: str, bound: str) -> str:
    """A note's query finds what its count counted: the caller's query and window, and the edge."""
    return " AND ".join([*([f"({query})"] if query.strip() not in ("", "*") else []),
                         *([bound] if bound else []), edge])  # fmt: skip


def _early_note(n: int, why: str, query: str = "*", bound: str = "") -> str:
    day = _floor()
    find = _within(f"@timestamp:<{day}", query, bound)
    return (f"{n} record(s) have @timestamp before {day} (a zero FILETIME reads as "
            f"1601-01-01) and {why}; idx_search query='{find}' finds them")  # fmt: skip


def _late_note(n: int, top: str, why: str, query: str = "*", bound: str = "") -> str:
    find = _within(f'@timestamp:{{"{top}" TO *]', query, bound)
    return (f"{n} record(s) have @timestamp after {top}, a day past now (a placeholder date, or "
            f"a source clock set ahead) and {why}; "
            f"idx_search query='{find}' finds them")  # fmt: skip


@server.tool()
def idx_search(
    query: str,
    index: str = "",
    case_id: str = "",
    limit: int = 50,
    offset: int = 0,
    sort: str = "@timestamp:desc",
    time_from: str = "",
    time_to: str = "",
    compact: bool = True,
) -> dict:
    """Search indexed evidence using OpenSearch query_string syntax.

    Hosts: filter and group by host.id, the machine's name (what comes from a
    machine the examiner hasn't confirmed is marked host_unconfirmed);
    host.name is the raw name a record carried (one machine can carry several).
    Index names carry no host (case-<id>-<type>-…), so never pick an index for
    a host. idx_host_inventory lists the machines.

    Results are compact by default -- bloat fields excluded; long text
    values (over 500 characters) are cut, and lists keep their first 100
    elements; `_truncated` lists each cut by its path. Use compact=False for
    full documents, or idx_get_event(event_id, index) to fetch individual full
    documents.

    IMPORTANT: a keyword field (most of winlog.event_data.*) holds the whole value as
    one case-sensitive term, so a wildcard covers the rest of the value:
    winlog.event_data.NewProcessName:*lsass.exe finds C:\\Windows\\System32\\lsass.exe;
    lsass.exe or *LSASS.EXE there finds nothing. On evtx, process.name is the file
    name (process.name:cmd.exe) and process.executable its path; records ingested
    before 0.6.6.2 hold the path in process.name. A text field
    (script_block_text) is split into words: quote a phrase,
    script_block_text:"Set-Alias"; a wildcard matches within one word
    (script_block_text:set*), so script_block_text:*Set?Alias* finds nothing. IP-typed fields
    (source.ip on most indices) return nothing for wildcards: use CIDR,
    source.ip:"10.1.2.0/24". Across a case with older indices, OR the two:
    source.ip:10.1.2.* OR source.ip:"10.1.2.0/24".
    A comparison (>, <, >=, <=) needs a field: '@timestamp:>2024-01-25'. On
    evtx indices an unfielded one ('>2024-01-25') compares no dates: any hits
    come from other fields' text.

    Args:
        query: OpenSearch query_string (e.g., 'event.code:4624 AND user.name:admin').
            Quote values with special chars: source.ip:"::1" (IPv6 needs quotes).
        index: Index pattern. Overrides case_id if provided.
        case_id: Case ID — auto-constructs case-{id}-* pattern. Default: the
            active case; with no index, case_id or active case, it refuses.
        limit: Max results (default 50, max 200).
        offset: Skip first N results for pagination (default 0).
        sort: Sort field:order, order asc or desc (default @timestamp:desc). One
            field. A text field sorts only by its .keyword sub-field. EZ-tool CSV
            indices have no @timestamp: sort them by their own date field (e.g.
            Created0x10:asc).
        time_from: Start time (ISO 8601, e.g., '2023-01-25T14:00:00Z').
        time_to: End time (ISO 8601).
    """
    requested = index
    client = _get_os()
    active, res = _call_case(case_id)
    index, err = _search_index(index, case_id, client, active)
    if err:
        return {"error": err}
    limit, offset = min(limit, 200), max(0, int(offset))
    params = {"query": query, "index": requested, "scope": index, "limit": limit,
              "offset": offset, "sort": sort, "compact": compact,
              "time_from": time_from, "time_to": time_to}  # fmt: skip
    if offset >= _HITS_REACHED:  # OpenSearch refuses a search that reaches past it
        return _refused(f"offset {offset} is past the first {_HITS_REACHED:,} hits, the most "
                        "this tool reaches by offset: narrow the query, by a time range or a "
                        "filter on a field, to reach the hits after them",
                        "idx_search", params, res, case_id)  # fmt: skip
    limit = params["limit"] = min(limit, _HITS_REACHED - offset)

    sort_field, colon, sort_order = sort.rpartition(":")
    if not colon:  # no order word
        sort_field, sort_order = sort, ""
    err, unmapped, sort_note, ts = _sort_check(
        client, index, sort_field, sort_order, bool(time_from or time_to)
    )
    if err:
        return _refused(err, "idx_search", params, res, case_id)
    sort_spec = {"order": sort_order.lower() or "desc"}
    if sort_field not in ("_score", "_doc"):  # not fields: no unmapped_type
        sort_spec["unmapped_type"] = unmapped
    sort_body = [{sort_field: sort_spec}]

    clause = _query_clause(query)
    query_body: dict = clause
    if time_from or time_to:
        range_filter: dict = {"@timestamp": {}}
        if time_from:
            range_filter["@timestamp"]["gte"] = time_from
        if time_to:
            range_filter["@timestamp"]["lte"] = time_to
        query_body = {"bool": {"must": [clause, {"range": range_filter}]}}

    search_body: dict = {
        "query": query_body,
        "sort": sort_body,
        "size": limit,
        "aggs": _searched_aggs(),
    }
    if offset > 0:
        search_body["from"] = offset

    result, untraceable = _traced_search(client, index, search_body)
    if err := _no_index_matched(result, index, "idx_search", params, res, case_id):
        return err

    total = result["hits"]["total"]["value"]
    total_capped = result["hits"]["total"].get("relation") == "gte"
    if compact:
        docs = _strip_hits(result["hits"]["hits"])
    else:
        docs = _strip_hits(
            result["hits"]["hits"],
            exclude_fields=frozenset(),
            max_chars=999999,
            max_items=None,
            max_depth=None,
        )

    resp: dict = {"total": total, "returned": len(docs), "results": docs, "compact": compact}
    gap = _shard_gap(result, case_id)
    resp.update(gap)
    if total_capped:
        resp["total_capped"] = True
        resp["total_note"] = f"At least {total} results. Use idx_count for exact total."
    if (time_from or time_to) and (note := _untimed_note(client, index, _WINDOW, ts)):
        resp["time_note"] = note
    if sort_note:
        resp["sort_note"] = sort_note
    # "have none" only when the window found nothing and the note names the indices:
    # never on a failed read, nor on a page past the end of what the window found,
    # nor when some shards didn't answer
    if not total and not gap and not resp.get("time_note", _UNCHECKED).startswith(_UNCHECKED):
        resp["hint"] = (
            "No results with an event time in the window. The indices in time_note "
            "have none, so the window left them out."
        )
    elif not total and not gap:  # partial, or past the last page: never "No results"
        resp["hint"] = (
            "No results. A keyword field (most of winlog.event_data.*) matches the whole value, "
            "case-sensitive: wildcard the rest, winlog.event_data.NewProcessName:*lsass.exe. "
            "A text field (script_block_text) matches words: quote a phrase, "
            'script_block_text:"Set-Alias". ' + _IP_WILDCARD_HINT
        )
    elif _IP_WILDCARD.search(query):
        # Hits from indices that keep the address as text don't mean the
        # IP-typed ones matched: there the wildcard silently matches nothing.
        resp["hint"] = _IP_WILDCARD_HINT
    _add_hint(resp, _stale_dates_hint(client, index, query))
    if compact:
        resp["note"] = (
            "Results are compact — bloat fields excluded; long text values (over 500 "
            "characters) are cut, and lists keep their first 100 elements; `_truncated` "
            "lists each cut by its path. Use idx_get_event(event_id, index) for full documents."
        )

    # Detect when query targets indices with different field naming.
    # Check existing index names (cached per case), not results, because
    # field-specific queries silently miss index types using different names.
    _add_field_hint(resp, index, client)

    _add_shimcache_reminder(resp, index, docs)
    _query_note(resp, client, index, clause)
    _annotate_hosts(resp, case_id or active, hits=result["hits"]["hits"], res=res)
    return _logged_query(
        resp,
        res,
        tool="idx_search",
        queried=case_id,
        items="results",
        docs=("results",),
        offset=offset,
        hits=result["hits"]["hits"],
        params={**params, **_searched_params(result, client, index, untraceable)},
        result_summary=f"{total} total, {len(docs)} returned",
    )


@server.tool()
def idx_count(
    query: str = "*",
    index: str = "",
    case_id: str = "",
) -> dict:
    """Count matching documents.

    Hosts: filter and group by host.id, the machine's name (what comes from a
    machine the examiner hasn't confirmed is marked host_unconfirmed);
    host.name is the raw name a record carried (one machine can carry several).
    Index names carry no host (case-<id>-<type>-…), so never pick an index for
    a host. idx_host_inventory lists the machines.

    Args:
        query: OpenSearch query_string (default: all).
        index: Index pattern. Overrides case_id if provided.
        case_id: Case ID — auto-constructs case-{id}-* pattern. Default: the
            active case; with no index, case_id or active case, it refuses.
    """
    requested = index
    client = _get_os()
    active, res = _call_case(case_id)
    index, err = _search_index(index, case_id, client, active)
    if err:
        return {"error": err}
    # a search of no records, so the same request records the ingests counted
    clause = _query_clause(query)
    result, untraceable = _traced_search(
        client,
        index,
        {
            "query": clause,
            "aggs": {**_ingest_aggs(), **_searched_aggs()},
            "size": 0,
            "track_total_hits": True,
        },
    )
    params = {"query": query, "index": requested, "scope": index}
    if err := _no_index_matched(result, index, "idx_count", params, res, case_id):
        return err
    count = result["hits"]["total"]["value"]
    resp = {"count": count, **_shard_gap(result, case_id)}
    _add_hint(resp, _stale_dates_hint(client, index, query))
    _query_note(resp, client, index, clause)
    _annotate_hosts(resp, case_id or active, client, index, clause, res=res)
    return _logged_query(
        resp,
        res,
        tool="idx_count",
        queried=case_id,
        params={
            **params,
            **_ingest_params(result),
            **_searched_params(result, client, index, untraceable),
        },
        result_summary=f"count={count}",
    )


@server.tool()
def idx_aggregate(
    field: str,
    query: str = "*",
    index: str = "",
    case_id: str = "",
    limit: int = 50,
) -> dict:
    """Aggregate (group by) a field with optional query filter.

    Hosts: filter and group by host.id, the machine's name (what comes from a
    machine the examiner hasn't confirmed is marked host_unconfirmed);
    host.name is the raw name a record carried (one machine can carry several).
    Index names carry no host (case-<id>-<type>-…), so never pick an index for
    a host. idx_host_inventory lists the machines.

    Args:
        field: Field to aggregate on (e.g., 'host.id', 'event.code').
        query: OpenSearch query_string filter (default: all).
        index: Index pattern. Overrides case_id if provided.
        case_id: Case ID — auto-constructs case-{id}-* pattern. Default: the
            active case; with no index, case_id or active case, it refuses.
        limit: Max buckets (default 50, max 500).
    """
    requested = index
    client = _get_os()
    active, res = _call_case(case_id)
    index, err = _search_index(index, case_id, client, active)
    if err:
        return {"error": err}
    limit = min(limit, 500)
    params = {"field": field, "query": query, "index": requested, "scope": index, "limit": limit}
    refusal, note = _field_refusal(client, index, field)
    if refusal:
        return _refused(refusal["error"], "idx_aggregate", params, res, case_id)

    clause = _query_clause(query)
    result, untraceable = _traced_search(
        client,
        index,
        {
            "query": clause,
            "aggs": {
                "agg": {"terms": {"field": field, "size": limit}},
                **_ingest_aggs(),
                **_searched_aggs(),
            },
            "size": 0,
            "track_total_hits": True,  # total_docs is reported; otherwise it stops at 10,000
        },
    )
    if err := _no_index_matched(result, index, "idx_aggregate", params, res, case_id):
        return err

    buckets = [
        {"key": b["key"], "count": b["doc_count"]}
        for b in result["aggregations"]["agg"]["buckets"]
    ]

    resp = {
        "field": field,
        "total_docs": result["hits"]["total"]["value"],
        "buckets": buckets,
        "truncated": len(buckets) >= limit,
        **({"field_note": note} if note else {}),
        **_shard_gap(result, case_id),
    }
    _query_note(resp, client, index, clause)
    _annotate_hosts(resp, case_id or active, client, index, clause, field, res=res)
    return _logged_query(
        resp,
        res,
        tool="idx_aggregate",
        queried=case_id,
        items="buckets",
        params={
            **params,
            **_ingest_params(result),
            **_searched_params(result, client, index, untraceable),
        },
        result_summary=f"{len(buckets)} buckets",
    )


@server.tool()
def idx_get_event(
    event_id: str,
    index: str,
    field: str = "",
    offset: int = 0,
) -> dict:
    """Retrieve a single document by its _id.

    A document too long for one reply has its longest values cut, named in
    _cut; field returns one value whole, a part at a time. A name cut so is in
    _cut_names; field set to it as shown returns each whole name it stands for,
    with its value. One with too many fields for one reply comes a part at a
    time, with next_offset.

    Args:
        event_id: Document _id from search results.
        index: Exact index name (not a pattern).
        field: Return only this field's value, from offset, a page at a time. A
            dotted path (winlog.event_data.ScriptBlockText) reaches inside an object,
            and [i] a list's item (x[0].y).
        offset: The first character of field's value to return or, without
            field, the first field, in the document's order (default 0).
    """
    if not index or not index.strip():
        return {"error": "Index parameter must not be empty"}
    client = _get_os()
    active, res = _call_case()
    _, err = _resolve_index(index, active, client)
    if err:
        return {"error": err}
    result = _os_call(client.get, index=index, id=event_id)
    src = result.get("_source", {})
    doc = {"_id": result["_id"], "_index": result["_index"]}

    def text(v) -> str:  # an object or list as its JSON text
        return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)

    def past(v, name: str, end: int, keys: tuple) -> list:  # v, or what the name reaches in it
        if end == len(name):
            return [(keys, v)]
        if name[end] == ".":
            return at(v, name, end + 1, keys)
        item = re.match(r"\[(\d+)\]", name[end:]) if isinstance(v, list) else None
        if item and int(item[1]) < len(v):  # [i]: a list's item, as _cut names write it
            return past(v[int(item[1])], name, end + item.end(), (*keys, int(item[1])))
        return []

    def at(node, name: str, i=0, keys=()) -> list:  # each (keys, value) it reaches, as _cut names
        got: list = []  # one walk down: each level's keys against the name from i, longest first
        heads = [k for k in node if name.startswith(k, i)] if isinstance(node, dict) else []
        for k in sorted(heads, key=len, reverse=True):
            got += past(node[k], name, i + len(k), (*keys, k))
        return got

    def cut_from(name: str) -> list:  # each (keys, value) whose name, cut (_cut_names), is name
        head, mark, num = name.rpartition("...")
        if not (head and mark) or num and not num.isdigit():
            return []
        got, todo = [], [((), "", src)]
        while todo:  # each level, in the document's order; a list's items by [i]
            keys, above, node = todo.pop(0)
            inner = isinstance(node, dict)
            items = node.items() if inner else enumerate(node) if isinstance(node, list) else ()
            for k, v in items:
                whole = f"{above}.{k}" if inner and above else str(k) if inner else f"{above}[{k}]"
                if inner and len(above) < len(head) < len(whole) and whole.startswith(head):
                    got.append(((*keys, k), v))  # cut inside k
                todo.append(((*keys, k), whole, v))
        return got

    def part(ks: list) -> dict:  # those fields: an object or list given as text is named
        made = [k for k in ks if src[k] is not raw[k]]
        return {**doc, **{k: src[k] for k in ks}, **({"_as_json_text": made} if made else {})}

    offset = max(0, int(offset))
    if field:
        echo = _cut_to({"field": field}, _MAX_FIELD_CHARS)  # a long name cut, as _cut says
        found = at(src, field)
        stands = [] if found else cut_from(field)
        found = found or stands
        if not found:
            holder = next((k for k in src if field.startswith((f"{k}.", f"{k}["))), "")
            held = _cut_to({"k": holder}, _MAX_FIELD_CHARS)["k"]  # a long name cut, as above
            near = f"; {held!r} holds what is under it" if holder else ""
            return {"error": f"Document {event_id} has no field {echo['field']!r}{near}"}
        each = [{"keys": list(k), "value": v} for k, v in found]
        value = text(each if found[1:] or stands else found[0][1])
        two = {"_note": f"field names {len(found)} values in this document, by keys whose names "
               "hold dots or brackets, or keys inside others: value is the JSON text of each, "
               "with the keys that reach it, in order"} if found[1:] else {}  # fmt: skip
        if stands:  # a name as a reply cut it: each whole name it stands for
            two = {"_note": "field is a name cut to fit a reply, its first characters and '...': "
                   f"value is the JSON text of each of the {len(found)} values whose names it is "
                   "cut from, with the whole keys that reach it, in order"}  # fmt: skip
        if "_note" in echo and two:  # field itself cut in the echo: both notes, together
            two = {"_note": f"{echo['_note']}. {two['_note']}"}
        pages: tuple = (lambda n: {**doc, **echo, "length": len(value), "offset": offset,
                                   "value": value[offset : offset + n], **two},
                        max(0, len(value) - offset), "characters")  # fmt: skip
    else:
        if mine := [k for k in src if k in _OWN_KEYS]:  # the reply's own keys win: named here
            src = {k: v for k, v in src.items() if k not in mine}
            doc["page_note"] = (f"fields {mine} share names with this reply's own keys, so they "
                                "are left out here: this tool returns each whole when its field "
                                "parameter names it")  # fmt: skip
        whole = {**doc, **src, "_note": "Full document — all fields included, no truncation"}
        keys, raw = list(src)[offset:], src
        if offset or _reply_bytes(whole) > REPLY_BYTES:  # long values as text: _cut names them
            src = {k: v if len(text(v)) <= _MAX_FIELD_CHARS else text(v)
                   for k, v in src.items()}  # fmt: skip
            whole = part(keys)
        pages = (lambda n: whole if n == len(keys) else part(keys[:n]), len(keys), "fields")
    return _logged_query(
        {},
        res,
        tool="idx_get_event",
        params={
            "event_id": event_id,
            "index": index,
            **({"field": field} if field else {}),
            **({"offset": offset} if field or offset else {}),
            **_hit_params([result]),
        },  # fmt: skip
        result_summary=f"doc {event_id}",
        offset=offset,
        pages=pages,
        docs=src,
    )


@server.tool()
def idx_timeline(
    query: str = "*",
    index: str = "",
    case_id: str = "",
    interval: str = "1h",
    time_field: str = "@timestamp",
    time_from: str = "",
    time_to: str = "",
) -> dict:
    """Show event count over time as a date histogram.

    Hosts: filter and group by host.id, the machine's name (what comes from a
    machine the examiner hasn't confirmed is marked host_unconfirmed);
    host.name is the raw name a record carried (one machine can carry several).
    Index names carry no host (case-<id>-<type>-…), so never pick an index for
    a host. idx_host_inventory lists the machines.

    Args:
        query: OpenSearch query_string filter.
        index: Index pattern. Overrides case_id if provided.
        case_id: Case ID — auto-constructs case-{id}-* pattern. Default: the
            active case; with no index, case_id or active case, it refuses.
        interval: Histogram bucket size (e.g., '1m', '1h', '1d').
        time_field: Timestamp field (default @timestamp).
        time_from: Start time (ISO 8601, e.g., '2023-01-25T14:00:00Z').
        time_to: End time (ISO 8601).
    """
    import re as _re_mod

    if not _re_mod.match(r"^\d+[smhd]$", interval):
        return {"error": f"Invalid interval '{interval}'. Use Ns/Nm/Nh/Nd (e.g., 1h, 30m)."}
    requested = index
    client = _get_os()
    active, res = _call_case(case_id)
    index, err = _search_index(index, case_id, client, active)
    if err:
        return {"error": err}

    clause = _query_clause(query)
    query_body: dict = clause
    if time_from or time_to:
        range_filter: dict = {time_field: {}}
        if time_from:
            range_filter[time_field]["gte"] = time_from
        if time_to:
            range_filter[time_field]["lte"] = time_to
        query_body = {"bool": {"must": [clause, {"range": range_filter}]}}

    hist: dict = {"field": time_field, "fixed_interval": interval, "min_doc_count": 1}
    timeline: dict = {"date_histogram": hist}
    edges: dict = {}
    top = _ceiling()
    if time_field == "@timestamp" and not (time_from and time_to):  # an open end: plausible times
        # A filter, not hard_bounds alone: OpenSearch rounds hard_bounds to the bucket key
        span = {**({} if time_from else {"gte": _floor()}), **({} if time_to else {"lte": top})}
        timeline = {"filter": {"range": {"@timestamp": span}}, "aggs": {"timeline": timeline}}
        if not time_from:  # no zero FILETIME (1601) leads it, an array's value included
            hist["hard_bounds"] = {"min": _floor(), "max": 2**63 - 1}  # 3.5 fails on min alone
            edges["early"] = {"filter": {"range": {"@timestamp": {"lt": _floor()}}}}
        if not time_to:
            edges["late"] = {"filter": {"range": {"@timestamp": {"gt": top}}}}
    result = _os_call(
        client.search,
        index=index,
        body={
            "query": query_body,
            "aggs": {
                "timeline": timeline,
                **edges,
                **_ingest_aggs(),
            },
            "size": 0,
            "track_total_hits": True,  # total_docs is reported; otherwise it stops at 10,000
        },
    )
    params = {"query": query, "index": requested, "scope": index, "interval": interval,
              "time_field": time_field, "time_from": time_from, "time_to": time_to}  # fmt: skip
    if err := _no_index_matched(result, index, "idx_timeline", params, res, case_id):
        return err

    hist_result = result["aggregations"]["timeline"]
    buckets = [
        {"time": b["key_as_string"], "count": b["doc_count"]}
        for b in hist_result.get("timeline", hist_result)["buckets"]
    ]

    resp = {
        "total_docs": result["hits"]["total"]["value"],
        "interval": interval,
        "buckets": buckets,
        **_shard_gap(result, case_id),
    }
    if time_field == "@timestamp":  # the histogram itself reads @timestamp, window or not
        why = _WINDOW if (time_from or time_to) else "aren't in this timeline"
        if note := _untimed_note(client, index, why):
            resp["time_note"] = note
    _add_hint(resp, _stale_dates_hint(client, index, query, time_field))
    if early := result["aggregations"].get("early", {}).get("doc_count"):
        bound = time_to and f'@timestamp:[* TO "{time_to}"]'
        _add_hint(resp, _early_note(early, "aren't in this timeline", query, bound))
    if late := result["aggregations"].get("late", {}).get("doc_count"):
        bound = time_from and f'@timestamp:["{time_from}" TO *]'
        _add_hint(resp, _late_note(late, top, "aren't in this timeline", query, bound))
    _query_note(resp, client, index, clause)
    _annotate_hosts(resp, case_id or active, client, index, query_body, res=res)
    return _logged_query(
        resp,
        res,
        tool="idx_timeline",
        queried=case_id,
        items="buckets",
        params={**params, **_ingest_params(result)},
        result_summary=f"{len(buckets)} buckets",
    )


@server.tool()
def idx_field_values(
    field: str,
    query: str = "*",
    index: str = "",
    case_id: str = "",
    limit: int = 50,
) -> dict:
    """List unique values for a field (terms aggregation).

    Args:
        field: Field to enumerate (e.g., 'winlog.provider_name').
        query: OpenSearch query_string filter.
        index: Index pattern. Overrides case_id if provided.
        case_id: Case ID — auto-constructs case-{id}-* pattern. Default: the
            active case; with no index, case_id or active case, it refuses.
        limit: Max values (default 50, max 500).
    """
    requested = index
    client = _get_os()
    active, res = _call_case(case_id)
    index, err = _search_index(index, case_id, client, active)
    if err:
        return {"error": err}
    limit = min(limit, 500)
    params = {"field": field, "query": query, "index": requested, "scope": index, "limit": limit}
    refusal, note = _field_refusal(client, index, field)
    if refusal:
        return _refused(refusal["error"], "idx_field_values", params, res, case_id)

    clause = _query_clause(query)
    result = _os_call(
        client.search,
        index=index,
        body={
            "query": clause,
            "aggs": {"values": {"terms": {"field": field, "size": limit}}, **_ingest_aggs()},
            "size": 0,
        },
    )
    if err := _no_index_matched(result, index, "idx_field_values", params, res, case_id):
        return err

    values = [
        {"value": b["key"], "count": b["doc_count"], "doc_count": b["doc_count"]}
        for b in result["aggregations"]["values"]["buckets"]
    ]

    resp = {"field": field, "values": values, "truncated": len(values) >= limit,
            **({"field_note": note} if note else {}), **_shard_gap(result, case_id)}  # fmt: skip
    _query_note(resp, client, index, clause)
    return _logged_query(
        resp,
        res,
        tool="idx_field_values",
        queried=case_id,
        items="values",
        params={**params, **_ingest_params(result)},
        result_summary=f"{len(values)} values",
    )


@server.tool()
def idx_status(offset: int = 0) -> dict:
    """Show OpenSearch index status: names, doc counts, sizes, from offset (name order)."""
    _, res = _call_case()  # the case its entry goes to, taken as the call starts
    client = _get_os()

    indices = _os_call(client.cat.indices, format="json", request_timeout=10, ask_status=False)
    case_indices = [
        {
            "index": idx["index"],
            "docs": _cat_doc_count(idx),  # None: unknown (a red index), never 0
            "size": idx.get("store.size", "0"),
            "status": idx.get("status", "unknown"),
        }
        for idx in indices
        if idx["index"].startswith("case-")
    ]

    case_indices.sort(key=lambda x: x["index"])

    health = _os_call(client.cluster.health, request_timeout=10, ask_status=False)
    cluster_status = health.get("status")
    nodes = health.get("number_of_nodes", 0)
    if cluster_status == "yellow" and nodes <= 1:
        cluster_status = "yellow (normal for single-node deployment)"

    resp = {
        "cluster_status": cluster_status,
        "indices": case_indices,
        "total_indices": len(case_indices),
    }
    _name_unknown_counts(resp, [i["index"] for i in case_indices if i["docs"] is None])
    at = max(0, int(offset))
    return _logged_query(
        resp,
        res,
        tool="idx_status",
        params={"offset": at} if at else {},
        result_summary=f"{len(case_indices)} indices",
        offset=at,
        pages=(lambda n: {**resp, "indices": case_indices[at:][:n]}, len(case_indices[at:])),
    )


@server.tool()
def idx_shard_status() -> dict:
    """Report OpenSearch shard usage and capacity headroom.

    Returns current shard count, configured max_shards_per_node,
    effective cluster-wide max (max_per_node x data_nodes), and
    headroom percentage. Use before large ingests to sanity-check
    capacity.
    """
    from opensearch_mcp.shard_capacity import _resolve_setting

    client = _get_os()
    try:
        stats = client.cluster.stats(
            filter_path=["indices.shards.total", "nodes.count.data"],
            request_timeout=10,
        )
        # flat_settings=True conflicts with dotted filter_path; drop it.
        settings = client.cluster.get_settings(
            include_defaults=True,
            filter_path=[
                "persistent.cluster.max_shards_per_node",
                "transient.cluster.max_shards_per_node",
                "defaults.cluster.max_shards_per_node",
            ],
            request_timeout=10,
        )
    except Exception as e:
        return {"status": "error", "error": str(e)}

    current = (stats.get("indices") or {}).get("shards", {}).get("total", 0) or 0
    data_nodes = (stats.get("nodes") or {}).get("count", {}).get("data", 1) or 1
    try:
        max_per_node = int(_resolve_setting(settings, "cluster.max_shards_per_node", default=1000))
    except (TypeError, ValueError):
        max_per_node = 1000
    max_total = max_per_node * int(data_nodes)
    headroom_pct = round(((max_total - current) / max_total) * 100, 1) if max_total else 0.0

    # Top 10 indices by shard count for capacity diagnosis.
    # Exclude system/hidden indices (.opendistro_security, .tasks, etc.)
    # so the top-10 reflects case data, not cluster housekeeping.
    try:
        indices_info = client.cat.indices(format="json", request_timeout=10) or []
    except Exception:
        indices_info = []
    visible = [i for i in indices_info if not (i.get("index") or "").startswith(".")]
    top_indices = sorted(
        visible,
        key=lambda i: int(i.get("pri", 0) or 0) + int(i.get("rep", 0) or 0),
        reverse=True,
    )[:10]
    top = [
        {
            "index": i.get("index"),
            "primary_shards": int(i.get("pri", 0) or 0),
            "replica_shards": int(i.get("rep", 0) or 0),
            "doc_count": _cat_doc_count(i),  # None: unknown (a red index), never 0
            "size": i.get("store.size"),
        }
        for i in top_indices
    ]

    aid = audit.log(
        tool="idx_shard_status",
        params={},
        result_summary=(f"{current}/{max_total} shards ({headroom_pct}% headroom)"),
    )
    resp = {
        "current_shards": int(current),
        "max_shards_per_node": max_per_node,
        "data_nodes": int(data_nodes),
        "max_total": max_total,
        "headroom_pct": headroom_pct,
        "status": ("ok" if headroom_pct >= 10 else "warning" if headroom_pct >= 2 else "critical"),
        "top_indices_by_shard_count": top,
    }
    _name_unknown_counts(resp, [i["index"] for i in top if i["doc_count"] is None])
    if aid:
        resp["audit_id"] = aid
    return resp


@server.tool()
def idx_install_pipelines() -> dict:
    """Install or verify the winlog_data_normalize ingest pipeline and
    evtx template.

    Idempotent. Runs collision detection against operator-installed
    templates; simulates the pipeline against all 5 expected input
    shapes (nested object/string/list, flat-dotted object/string) BEFORE PUT
    so a broken new pipeline cannot overwrite a working one. Writes an audit entry.

    Returns status="ok" on success, status="error" with actionable
    reason otherwise.
    """
    from opensearch_mcp.mappings import ensure_winlog_pipeline

    client = _get_os()
    result = ensure_winlog_pipeline(client, audit, _active_case_indices())

    # Surface the non-evtx template install outcome in the summary so
    # operators running this manually see both halves of the work.
    # Also promote per-template failures to an explicit `warnings` list
    # on the response + a logger.warning so ops noticing template-install
    # problems don't have to dig through the nested other_templates dict.
    other = result.get("other_templates") or {}
    failed_tpls = other.get("failed", [])
    if failed_tpls:
        warn_msgs = [
            f"Template install failed: {f.get('template')} — {f.get('error', '')[:200]}"
            for f in failed_tpls
        ]
        result.setdefault("warnings", []).extend(warn_msgs)
        for m in warn_msgs:
            logger.warning(m)
    tpl_counts = (
        f" templates:installed={len(other.get('installed', []))}"
        f",failed={len(failed_tpls)}"
        f",skipped={len(other.get('skipped', []))}"
        if other
        else ""
    )
    aid = audit.log(
        tool="idx_install_pipelines",
        params={},
        result_summary=(
            f"status={result.get('status')}"
            + (f" error={result.get('error')[:200]}" if result.get("error") else "")
            + tpl_counts
        ),
    )
    if aid:
        result["audit_id"] = aid
    return result


def _cat_doc_count(row: dict) -> int | None:
    """A `_cat/indices` row's document count, or None when it has none: a red
    index's docs.count is null."""
    try:
        return int(row.get("docs.count", 0))
    except (TypeError, ValueError):
        return None


def _name_unknown_counts(resp: dict, names: list[str]) -> None:
    """Flag `resp` partial and name the indices whose count is unknown."""
    if not names:
        return
    names = sorted(names)
    more = f" and {len(names) - 5} more" if len(names) > 5 else ""
    resp["partial"] = True
    resp.setdefault("warnings", []).append(
        f"Document counts: partial; failing indices: {', '.join(names[:5])}{more}; "
        "their counts are unknown"
    )


def _failed_artifact_warnings(
    cid: str,
    docs_by_index: dict[str, int | None],
    host_docs=None,
    res: CaseResolution | None = None,
    legacy_id: str = "",
    case_dir: Path | None = None,
) -> list[str]:
    """One warning per (host, artifact) whose most recent ingest failed and left
    an index: it may hold only part of the artifact. Read from the case audit
    log, which outlives the ingest status files: the audit folder of `res`, the
    call's case as it started, when given. An entry is the case's under its
    folder name (`cid`, older entries) or its CASE.yaml case_id (`legacy_id`).
    An id more than one folder claims, as its name or its CASE.yaml case_id,
    may be any of theirs: its latest failure on each index is shown on every
    one of them, and no entry under it clears one. A folder beside this one
    that can't be read is skipped, that one only; this case's own audit folder
    is not."""
    from sift_common.host_identity import spelling

    from opensearch_mcp.case_scope import _case_yaml
    from opensearch_mcp.ingest import ARTIFACT_NAMES
    from opensearch_mcp.paths import build_index_name, legacy_index_name
    from opensearch_mcp.tools import TOOLS

    # an EZ tool's own index suffix; the others, the evtx parser's own entries
    # (ingest_evtx) among them, are indexed by name
    suffix = {n: TOOLS[n].index_suffix if n in TOOLS else n for n in ARTIFACT_NAMES}
    audit_dir = audit._get_audit_dir(res)  # where the ingest workers' entries go
    dirs = [audit_dir] if audit_dir else []
    root = Path(os.environ.get("VHIR_CASES_DIR", str(Path.home() / "cases")))
    folders = Path(case_dir).parent if case_dir else root

    def named(name):  # a plain folder name, never a path
        return bool(name) and not any(s in name for s in ("..", "/", "\\"))

    skippable: set[Path] = set()  # other folders' audit dirs, skipped if unreadable

    def read_too(audit, other=False):  # an audit dir not already read
        try:
            if audit.is_dir() and not any(audit.samefile(d) for d in dirs):
                dirs.append(audit)
                if other:
                    skippable.add(audit)
        except OSError:
            if not other:
                raise

    def logs():  # (file, text) of each ingest log; another folder's unreadable one is skipped
        for d in dirs:
            try:
                for f in sorted(d.glob("opensearch-ingest-*.jsonl")):
                    yield f, f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                if d not in skippable:
                    raise

    # and the case's own audit dir when it isn't the active case's
    if named(cid):
        read_too(root / cid / "audit")
    c12 = _case_c12(cid)
    lid = legacy_id or cid
    # the folders claiming each of the case's ids, as name or CASE.yaml case_id
    claims: dict[str, list[Path]] = {cid: [], lid: []}
    try:
        beside = list(folders.iterdir())
    except OSError:
        beside = []
    for d in beside:
        try:
            if (d / "CASE.yaml").is_file():
                for i in {d.name, str(_case_yaml(d).get("case_id") or "")} & claims.keys():
                    claims[i].append(d)
        except OSError:
            continue  # a folder that can't be read: that one only
    ids = {i for i, ds in claims.items() if len(ds) < 2}
    shared = set(claims) - ids  # an entry under one may be any claiming folder's
    for i in sorted(shared):
        for d in claims[i]:
            read_too(d / "audit", other=True)
    # (index, host) -> (ts, result, tool, host, run)
    last: dict[tuple[str, str], tuple[str, str, str, str, str]] = {}
    # under a shared id: (index, host) -> (ts, result, tool, host, the id)
    failed: dict[tuple[str, str], tuple[str, str, str, str, str]] = {}
    for f, text in logs():
        own_dir = f.parent.parent.name == cid
        for line in text.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            params = e.get("params") if isinstance(e, dict) else None
            case = e.get("case_id") if isinstance(e, dict) else None
            case = case if isinstance(case, str) else None  # a list or dict id is no case's
            # an entry written with no active case has case_id "": it's this
            # case's only when the log is in this case's own directory
            theirs_too = case in shared
            mine = case in ids or (own_dir and case == "")
            if not isinstance(params, dict) or not (mine or theirs_too):
                continue
            # the entry's own name, ingest_<tool>: not every success records params.tool
            host, tool = params.get("hostname"), str(e.get("tool", "")).removeprefix("ingest_")
            if not (host and tool in suffix):
                continue
            rs = e.get("result_summary")
            rs = str(rs.get("value", "") if isinstance(rs, dict) else rs or "")
            ts = str(e.get("ts", ""))
            # the shared index, or a pre-0.6.4 per-host one; DEV01 and dev01 are one host
            index = build_index_name(c12, suffix[tool]) if c12 else ""
            if index not in docs_by_index:
                index = legacy_index_name(lid, suffix[tool], host)
            run = params.get("run_id") or ts  # an entry from before run ids is its own run
            if theirs_too:  # never clears a failure: the success may be another folder's
                if rs.startswith("FAILED") and ts >= failed.get((index, spelling(host)), ("",))[0]:
                    failed[(index, spelling(host))] = (ts, rs, tool, host, case)
                continue
            prev = last.get((index, spelling(host)), ("", "", "", "", ""))
            if prev[4] == run and prev[1].startswith("FAILED"):
                continue  # one failed profile or directory fails its run
            if ts >= prev[0]:
                last[(index, spelling(host))] = (ts, rs, tool, host, run)

    def docs_of(index, host):
        # a shared index holds every host's records: count this host's
        n, whole = (None, True)
        if host_docs and index.endswith("-0"):
            n, whole = host_docs(index, host)
        if not whole:  # some shards didn't answer: unknown, never their count
            return "document count unknown"
        if n is not None:
            return f"{n:,} docs from {host}"
        if docs_by_index[index] is not None:
            return f"{docs_by_index[index]:,} docs"
        return "document count unknown"  # a red index: its count is unknown

    warnings = []
    for (index, _h), (_ts, rs, tool, host, _run) in sorted(last.items()):
        if rs.startswith("FAILED") and index in docs_by_index:
            warnings.append(
                f"{index} ({docs_of(index, host)}) may be incomplete: the most"
                f" recent ingest of {tool} on {host} failed ({rs[:200]})"
            )
    for (index, _h), (_ts, rs, tool, host, case) in sorted(failed.items()):
        if index in docs_by_index:
            warnings.append(
                f"{index} ({docs_of(index, host)}) may be incomplete: an ingest of {tool}"
                f" on {host} recorded under case_id {case} failed ({rs[:200]}); more than"
                " one case folder has that id, as name or CASE.yaml case_id: it may be another's"
            )
    return warnings


def _outcome_is(outcome: str) -> dict:
    """Documents with an IOC entry of this outcome, whether the index maps
    the field as keyword or (from before it was declared) as text."""
    return {
        "bool": {
            "should": [
                {"term": {"threat_intel.iocs.outcome": outcome}},
                {"term": {"threat_intel.iocs.outcome.keyword": outcome}},
            ],
            "minimum_should_match": 1,
        }
    }


def _intel_counts(client, pattern: str, gaps: list | None = None) -> dict:
    """Documents checked, with any IOC matched, with any IOC unanswered, and
    carrying an older release's single stamp. Each count's reply goes to
    `gaps`, for its shards."""

    def count(query: dict) -> int:
        result = client.count(index=pattern, body={"query": query})
        if gaps is not None:
            gaps.append(result)
        return result["count"]

    return {
        "checked": count({"exists": {"field": "threat_intel.checked"}}),
        "matched": count(_outcome_is("MATCH")),
        "unavailable": count(_outcome_is("UNAVAILABLE")),
        "legacy": count({"exists": {"field": "threat_intel.verdict"}}),
    }


def _case_c12(case_id: str) -> str:
    """The index id of the case named `case_id`, or "" when it has no directory."""
    from opensearch_mcp.write_context import case_dir_for, case_identity

    case_dir = case_dir_for(case_id)
    if case_dir is None or not (case_dir / "CASE.yaml").is_file():
        return ""
    return case_identity(case_dir)[0]


def _existing_host_docs(client, case_id: str, artifact_type: str, hostname: str, out: dict):
    """Record how many documents of `artifact_type` already carry `hostname`:
    in the case's shared index, and, in a case from before 0.6.4, in its
    pre-0.6.4 per-host index, with the notice that this ingest adds a second
    copy (under the "notes" key)."""
    from opensearch_mcp.case_scope import CaseScopeError, scope_of
    from opensearch_mcp.paths import build_index_name, legacy_index_name
    from opensearch_mcp.write_context import SECOND_COPY_NOTE

    try:
        scope = scope_of(case_id)
    except CaseScopeError:
        return
    idx = build_index_name(scope.c12, artifact_type)
    try:
        n = client.count(index=idx, body={"query": {"term": {"host.name": hostname}}})["count"]
        if n:
            out[idx] = n
    except Exception:
        pass
    if scope.naming_version != 1:
        return
    idx = legacy_index_name(scope.legacy_id, artifact_type, hostname)
    try:
        n = client.count(index=idx)["count"]
    except Exception:
        return
    out[idx] = n
    if n:
        notes = out.setdefault("notes", [])
        note = f"{artifact_type}: {SECOND_COPY_NOTE}"
        if note not in notes:
            notes.append(note)


@server.tool()
def idx_case_summary(case_id: str = "", include_fields: bool = False, offset: int = 0) -> dict:
    """Get a complete overview of indexed evidence for a case.

    Returns hosts, artifact types with doc counts, and enrichment status.

    Args:
        case_id: Case ID (default: active case).
        include_fields: Include field mappings per artifact type (large output).
            Default False to keep response compact.
        offset: The first artifact type (name order) to return, or with
            include_fields whose fields to return.
    """
    from opensearch_mcp.case_scope import (
        CaseScopeError,
        case_read_scope,
        scope_of,
        unattributed_indices,
    )
    from opensearch_mcp.case_scope import (
        artifact_type as _artifact_type,
    )

    active, res = _call_case(case_id)
    try:
        scope = scope_of(case_id or active)
    except CaseScopeError as e:
        return {"error": str(e)}
    cid = scope.case_id
    client = _get_os()
    resp: dict = {}
    pattern = case_read_scope(cid, client)

    # Get all indices for this case
    try:
        indices = _os_call(client.cat.indices, index=pattern, format="json")
    except ValueError:
        # RequestError — likely no matching indices
        return {"case_id": cid, "error": "No indices found for this case"}
    except RuntimeError as e:
        return {"case_id": cid, "error": str(e)}
    except Exception as e:
        return {"case_id": cid, "error": f"OpenSearch error: {type(e).__name__}"}

    if not indices:
        err = {
            "case_id": cid,
            "error": f"No index matches {pattern!r}: nothing was summarized. "
            "Check the case id, or ingest evidence into this case first.",
        }
        return err

    # Hosts are machines: host.id, with the raw names their records carry,
    # read from the documents (index names carry no host).
    hosts: set = set()
    host_names: dict = {}
    index_hosts: dict = {}
    ingested: dict = {}  # which ingests the summarised records came from

    gaps: dict[str, dict] = {}  # part -> its failing indices, and whether any were unavailable

    def shard_gap(what: str, result: dict) -> None:  # a part only some shards answered
        parts, numbers = _gap_parts(result, cid)
        if not parts:
            return
        gap = gaps.setdefault(what, {"indices": set(), "unavailable": False, "timed_out": False})
        gap["indices"].update(numbers["failed_indices"])
        gap["unavailable"] |= bool(numbers["shards"].get("unavailable"))
        gap["timed_out"] |= numbers["timed_out"]
        say(what)

    def say(what: str) -> None:  # the part's one warning, from all its gaps so far
        gap = gaps[what]
        # names only, no numbers: each tool's own reply has the counts
        names = sorted(gap["indices"])
        clauses = ["partial"]
        if names:
            more = f" and {len(names) - 5} more" if len(names) > 5 else ""
            clauses.append(f"failing indices: {', '.join(names[:5])}{more}")
        if gap["unavailable"]:
            clauses.append("some shards were unavailable")
        if gap["timed_out"]:
            clauses.append("the search timed out")
        if what == "Time range":  # a partial min/max is narrower, not lower
            clauses.append("the earliest and latest may be narrower")
        else:
            clauses.append("the counts are lower bounds")
        text = f"{what}: {'; '.join(clauses)}"
        resp["partial"] = True
        warnings = resp.setdefault("warnings", [])
        mine = [i for i, w in enumerate(warnings) if w.startswith(f"{what}: ")]
        if mine:  # one warning per part
            warnings[mine[0]] = text
        else:
            warnings.append(text)

    try:
        host_agg = client.search(
            index=pattern,
            body={
                "size": 0,
                "aggs": {
                    **_ingest_aggs(),
                    "hosts": {
                        "terms": {"field": "host.id", "size": 5000},
                        "aggs": {"names": {"terms": {"field": "host.name", "size": 50}}},
                    },
                    "by_index": {
                        "terms": {"field": "_index", "size": 5000},
                        "aggs": {"hosts": {"terms": {"field": "host.id", "size": 500}}},
                    },
                },
            },
        )
        ingested = host_agg
        shard_gap("Host detection", host_agg)
        for bucket in host_agg["aggregations"]["hosts"]["buckets"]:
            hosts.add(bucket["key"])
            host_names[bucket["key"]] = sorted(b["key"] for b in bucket["names"]["buckets"])
        cut = host_agg["aggregations"]["hosts"].get("sum_other_doc_count", 0)
        if cut:
            resp.setdefault("warnings", []).append(
                f"Host list cut at 5000 host.id values: {cut} documents carry hosts not listed."
            )
        for bucket in host_agg["aggregations"]["by_index"]["buckets"]:
            index_hosts[bucket["key"]] = [b["key"] for b in bucket["hosts"]["buckets"]]
    except Exception as e:
        resp.setdefault("warnings", []).append(f"Host detection query failed: {e}")

    # Artifact type: the remainder after case-<c12>- with -0 removed; for a
    # pre-0.6.4 index, its type with the host tail dropped.
    artifacts: dict = {}
    total_docs = 0
    for idx in indices:
        name = idx["index"]
        docs = _cat_doc_count(idx)
        if docs is None:  # unknown, not 0: named, and the counts are lower bounds
            gap = gaps.setdefault("Document counts", {"indices": set(), "unavailable": False,
                                                      "timed_out": False})  # fmt: skip
            gap["indices"].add(name)
            say("Document counts")
            continue
        total_docs += docs
        atype = _artifact_type(name, scope)
        if atype not in artifacts:
            artifacts[atype] = {"docs": 0, "hosts": [], "indices": []}
        artifacts[atype]["docs"] += docs
        for h in index_hosts.get(name, []):
            if h not in artifacts[atype]["hosts"]:
                artifacts[atype]["hosts"].append(h)
        artifacts[atype]["indices"].append(name)

    # Aggregate sub-indices (e.g., delim-amcache-devicecontainers → delim-amcache)
    # to prevent 30 hosts × 6 sub-tables = 180 entries bloating the response.
    _AGGREGATE_PREFIXES = (
        "delim-amcache-",
        "delim-mftecmd-",
        "delim-srumecmd-",
        "delim-sqlecmd-",
    )
    merged: dict = {}
    for atype, info in artifacts.items():
        parent = atype
        for pfx in _AGGREGATE_PREFIXES:
            if atype.startswith(pfx):
                parent = pfx.rstrip("-")
                break
        if parent not in merged:
            merged[parent] = {"docs": 0, "hosts": [], "indices": []}
        merged[parent]["docs"] += info["docs"]
        for h in info.get("hosts", []):
            if h not in merged[parent]["hosts"]:
                merged[parent]["hosts"].append(h)
        merged[parent]["indices"].extend(info["indices"])
    artifacts = merged

    # Get field mappings per artifact type with types (sample one index per type)
    def _flatten_props(props: dict, prefix: str = "") -> list[dict]:
        fields = []
        for key, val in props.items():
            full = f"{prefix}{key}" if not prefix else f"{prefix}.{key}"
            if isinstance(val, dict) and "properties" in val:
                fields.extend(_flatten_props(val["properties"], full))
            elif isinstance(val, dict):
                fields.append({"field": full, "type": val.get("type", "object")})
            else:
                fields.append({"field": full, "type": "unknown"})
        return fields

    fields_per_type: dict = {}
    if include_fields:
        for atype, info in artifacts.items():
            if not info["indices"]:
                continue
            try:
                mapping = client.indices.get_mapping(index=info["indices"][0])
                idx_name = info["indices"][0]
                props = mapping.get(idx_name, {}).get("mappings", {}).get("properties", {})
                fields_per_type[atype] = sorted(_flatten_props(props), key=lambda f: f["field"])[
                    :150
                ]
            except Exception as e:
                resp.setdefault("warnings", []).append(
                    f"Field mapping query failed for {atype}: {e}"
                )

    # Enrichment status
    enrichment: dict = {}
    try:
        triage = client.count(
            index=pattern,
            body={"query": {"exists": {"field": "triage.checked"}}},
        )
        shard_gap("Triage stats", triage)
        triage_count = triage["count"]
        if triage_count:
            triage = client.count(
                index=pattern,
                body={"query": {"term": {"triage.verdict": "SUSPICIOUS"}}},
            )
            shard_gap("Triage stats", triage)
            suspicious = triage["count"]
            enrichment["triage"] = {
                "checked": triage_count,
                "suspicious": suspicious,
            }
    except Exception as e:
        resp.setdefault("warnings", []).append(f"Triage stats query failed: {e}")

    try:
        intel_replies: list = []
        intel = _intel_counts(client, pattern, intel_replies)
        for reply in intel_replies:
            shard_gap("Intel stats", reply)
        if any(intel.values()):
            enrichment["threat_intel"] = intel
        if intel["legacy"]:
            resp.setdefault("warnings", []).append(
                f"{intel['legacy']} documents carry an older release's single threat-intel "
                "stamp; idx_enrich_intel, run with force, clears them and stamps each IOC's "
                "answer"
            )
    except Exception as e:
        resp.setdefault("warnings", []).append(f"Intel stats query failed: {e}")

    # Time range (single query for both min and max)
    time_range: dict = {}
    top = _ceiling()
    try:
        ts_result = client.search(
            index=pattern,
            body={
                "size": 0,
                "aggs": {
                    "timed": {
                        "filter": {"range": {"@timestamp": {"gte": _floor(), "lte": top}}},
                        "aggs": {
                            "min_ts": {"min": {"field": "@timestamp"}},
                            "max_ts": {"max": {"field": "@timestamp"}},
                        },
                    },
                    "early": {"filter": {"range": {"@timestamp": {"lt": _floor()}}}},
                    "late": {"filter": {"range": {"@timestamp": {"gt": top}}}},
                },
            },
        )
        shard_gap("Time range", ts_result)
        aggs = ts_result["aggregations"]
        if early := aggs.get("early", {}).get("doc_count"):
            resp.setdefault("warnings", []).append(
                "Time range: " + _early_note(early, "aren't in time_range")
            )
        if late := aggs.get("late", {}).get("doc_count"):
            resp.setdefault("warnings", []).append(
                "Time range: " + _late_note(late, top, "aren't in time_range")
            )
        min_val = _agg_time(aggs["timed"]["min_ts"])
        max_val = _agg_time(aggs["timed"]["max_ts"]) if min_val else None
        if min_val:
            time_range["earliest"] = min_val
        if max_val:
            time_range["latest"] = max_val
    except Exception as e:
        resp.setdefault("warnings", []).append(f"Time range query failed: {e}")
    if note := _untimed_note(client, pattern, "aren't in time_range"):
        resp.setdefault("warnings", []).append(f"Time range: {note}")

    resp.update(
        {
            "case_id": cid,
            "hosts": sorted(hosts),
            "host_names": host_names,
            "artifacts": artifacts,
            "total_docs": total_docs,
            "time_range": time_range,
            "enrichment": enrichment,
        }
    )
    if fields_per_type:
        resp["fields_per_type"] = fields_per_type
    unclaimed = unattributed_indices(client, scope)
    if unclaimed:  # e.g. a case whose folder is gone: no case reads them
        resp["unattributed_indices"] = unclaimed
        resp.setdefault("warnings", []).append(
            f"{len(unclaimed)} case indices belong to no case directory on this machine, "
            "so no case reads them: " + ", ".join(unclaimed[:10])
        )
    docs_by_index = {i["index"]: _cat_doc_count(i) for i in indices}
    try:

        def host_docs(index, host):  # (its count or None, whether every shard answered)
            try:
                body = {"query": {"term": {"host.name": host}}}
                reply = client.count(index=index, body=body)
                shards = reply.get("_shards") or {}
                return reply["count"], shards.get("successful", 0) >= shards.get("total", 0)
            except Exception:
                return None, True

        partial = _failed_artifact_warnings(
            cid, docs_by_index, host_docs, res, scope.legacy_id, scope.case_dir
        )
    except OSError as e:
        partial = [f"Could not read the ingest audit log: {e}"]
    if partial:
        resp.setdefault("warnings", []).extend(partial)
    _add_investigation_hints(resp, artifacts, scope.c12)
    offset = max(0, int(offset))
    key = "fields_per_type" if include_fields else "artifacts"
    part = fields_per_type if include_fields else artifacts
    types = sorted(part)[offset:]

    def no_hosts(r: dict) -> dict:  # r with every host list left out, and where they are
        r = {k: v for k, v in r.items() if k not in ("hosts", "host_names")}
        a = {t: {k: v for k, v in i.items() if k != "hosts"} for t, i in r["artifacts"].items()}
        note = (f"{len(hosts)} hosts, left out to fit: idx_host_inventory lists the case's "
                "machines, and idx_aggregate groups one type's indices in this reply by the "
                f"host.id field, its limit parameter set over {len(hosts)}")  # fmt: skip
        return {**r, "artifacts": a, "hosts_note": note}

    # A type whose fields can't fit a reply alone, even cut, beside the rest (the hosts too,
    # unless they can't fit at all) is named in place of its fields, never a page with no way
    # on: when the rest fit at all
    room = {**resp, key: {}, "returned": 10**9, "next_offset": 10**9, "page_note": "n" * 1000,
            "audit_id": "a" * 64}  # fmt: skip
    if _reply_bytes(room) > REPLY_BYTES:  # the hosts alone overflow: as bare() sends it
        room = no_hosts(room)
    alone: dict = {}
    if include_fields and _reply_bytes(room) <= REPLY_BYTES:
        for t in types:
            if _reply_bytes(_cut_to({**room, key: {t: part[t]}}, _MAX_FIELD_CHARS)) > REPLY_BYTES:
                idx = artifacts[t]["indices"][0]  # the index its fields were read from
                alone[t] = (f"{t}'s {len(part[t])} fields can't fit the {REPLY_BYTES:,}-byte "
                            "reply limit even alone, and this tool can't return them: they are "
                            f"the mapping of index {idx}, for a direct query of OpenSearch "
                            f"(GET {idx}/_mapping)")  # fmt: skip

    def types_page(n: int) -> dict:  # whole types only, in name order
        if n == len(types) and not offset and not alone:
            return resp
        gone = "too large to return: page_note says where its fields are"
        page = {**resp, key: {t: gone if t in alone else part[t] for t in types[:n]}}
        if said := [alone[t] for t in types[:n] if t in alone]:
            page["page_note"] = "; ".join(said)
        return page

    def bare(n: int) -> dict:  # no type fits with the hosts, as sent: every host list is left out
        return no_hosts(types_page(n))

    # The leads, on the first page only, take the room its first type leaves (that type is
    # judged above without them): they shorten, and the next types go to the next page. With
    # no room even for the shortest, the first page says they are left out and where they are
    left_out = _LEADS_LEFT_OUT.format(_LEADS_ELSEWHERE[bool(include_fields)])
    pad = {"returned": 10**9, "next_offset": 10**9, "page_note": "n" * 1000, "audit_id": "a" * 64,
           "leads_note": left_out}  # fmt: skip
    least = types_page(min(1, len(types)))
    if types and _reply_bytes(_cut_to({**least, **pad}, _MAX_FIELD_CHARS)) > REPLY_BYTES:
        least = bare(1)  # the first type fits only with every host list left out

    def beside(leads: dict) -> int:  # the first page's least, as sent, with these leads
        return _reply_bytes(_cut_to({**least, "leads": leads, **pad}, _MAX_FIELD_CHARS))

    if not offset:
        leads = _case_leads(client, cid, scope, [i["index"] for i in indices], beside=beside)
        if leads:
            resp["leads"] = leads
        elif leads is None:  # some, but none fit
            resp["leads_note"] = left_out

    how = "artifact types' fields" if include_fields else "artifact types"
    less = "include_fields false returns the artifact types without their fields"
    return _logged_query(
        resp,
        res,
        tool="idx_case_summary",
        params={
            "case_id": cid,
            "offset": offset,
            "include_fields": include_fields,
            **_ingest_params(ingested),
        },
        result_summary=f"{len(hosts)} hosts, {len(artifacts)} artifact types, {total_docs} docs",
        offset=offset,
        pages=(types_page, len(types), how, bare),
        narrow=less if include_fields else "",
    )


_INGEST_UNRECORDED = ("password",)  # secret: never in an audit entry


def _ingest_entry_params(args: dict, **extras) -> dict:
    """idx_ingest's audit params, the one builder for its four entries: every
    argument as the call used it (`args`), except the secret ones, then the
    entry's own extras."""
    return {**{k: v for k, v in args.items() if k not in _INGEST_UNRECORDED}, **extras}


def _listed(names, limit: int = 120, quote: bool = False) -> str:
    """The names joined with ", " (each as repr gives it with `quote`), the first
    always named: cut to `limit` characters, ending "..." inside its quotes, when it
    is longer. Past `limit` the rest are counted ("and N more"), never cut without
    a word."""
    names = [repr(n) if quote else n for n in names]
    if names and len(names[0]) > limit:
        q = names[0][-1] if quote else ""
        names[0] = names[0][: limit - 3 - len(q)] + "..." + q
    for i in range(1, len(names)):
        if len(", ".join(names[: i + 1])) > limit:
            return ", ".join([*names[:i], f"and {len(names) - i} more"])
    return ", ".join(names)


def _scope_check(include, exclude, full: bool) -> tuple[str, str]:
    """(a refusal, a note) for include and exclude, each "" when there is none.
    Names are read as the ingest CLI reads them (split on commas, stripped,
    lowercased). Refused: a name the ingest doesn't know, or an EZ tool it never
    runs. Noted, against the default call (neither argument) as planned_run plans
    it: an include name that runs anyway or doesn't run, what the include leaves
    out, and an exclude name that, taken out of this call, changes nothing."""
    from opensearch_mcp.ingest import ARTIFACT_NAMES, planned_run
    from opensearch_mcp.tools import TOOLS

    def read(given):  # an empty list passes no --include/--exclude
        return {n.strip().lower() for n in ",".join(given).split(",")} if given else None

    def runs(inc, exc, full=full) -> set:
        tools, plaso, custom, logs = planned_run(inc, exc, full)
        return {t.cli_name for t in tools} | plaso | custom | ({"evtx"} if logs else set())

    inc, exc = read(include), read(exclude)
    never = set(TOOLS) - runs(None, None, True)  # evtxecmd
    for arg, names in (("include", inc), ("exclude", exc)):
        names = names or set()
        unknown = _listed(sorted(names - ARTIFACT_NAMES), quote=True)
        parts = [f"{arg} names {unknown}, which the ingest doesn't know"] if unknown else []
        parts += [f"{arg}: {n} isn't run on this box" for n in sorted(names & never)]
        if parts:
            accepted = ", ".join(sorted(ARTIFACT_NAMES - never))
            return "; ".join(parts) + f". Accepted names: {accepted}.", ""
    default, ran = runs(None, None), runs(inc, exc)
    notes = []
    for n in sorted(inc or ()):
        if n not in ran:
            notes.append(f"{n} doesn't run: the exclude drops it")
        elif n in default:
            tier = TOOLS[n].tier if n in TOOLS else 0
            how = "with full" if tier == 3 else f"tier {tier}" if tier else "by default"
            notes.append(f"{n} runs anyway ({how})")
    left_out = sorted(runs(None, exc) - ran) if inc else []
    if left_out:
        notes.append(
            f"this include limits the other artifacts to those named; not run: {_listed(left_out)}"
        )
    for n in sorted(exc or ()):
        if runs(inc, (exc - {n}) or None) != ran:
            continue
        if n not in default:
            why = "it doesn't run without full"
        elif inc and n not in runs(inc, None):
            why = "the include leaves it out"
        else:
            by = [m for m in sorted(exc - {n}) if n not in runs(inc, {m})]
            why = f"excluding {by[0]} already drops it" if by else "it doesn't run in this call"
        notes.append(f"excluding {n} changes nothing: {why}")
    # Sentences: the not-run clause holds a "; " of its own
    clauses = [c[:1].upper() + c[1:] for c in notes]
    return "", (". ".join(clauses) + ".") if clauses else ""


def _noted(summary: str, note: str) -> str | dict:
    """An entry's result summary, with the call's scope note when it has one: a
    dict, which the audit writer keeps whole (a string it cuts at 500)."""
    return {"summary": summary, "scope_note": note} if note else summary


@server.tool()
def idx_ingest(
    path: str,
    hostname: str = "",
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    source_timezone: str = "",
    all_logs: bool = False,
    reduced_ids: bool = False,
    full: bool = False,
    dry_run: bool = True,
    vss: bool = False,
    password: str = "",
    no_hayabusa: bool = False,
) -> dict:
    """Discover and ingest forensic artifacts into OpenSearch.

    Case ID is read from ~/.vhir/active_case. Not accepted as a
    parameter — set via 'vhir case activate'.

    Supports directories (triage packages, mounted images) AND container
    files (VHDX, E01, VMDK, 7z, raw). Containers are auto-detected and
    mounted by the CLI backend.

    Triage enrichment runs automatically at the end of the ingest, through
    the gateway's windows-triage-mcp.
    Use idx_enrich_triage to re-run on already-indexed data.

    Args:
        path: Evidence path — directory or container file (VHDX, E01, 7z, raw).
        hostname: Source hostname. Auto-detected from directory structure
            if multi-host triage package. Required for flat directories.
        include: These artifact types (e.g., ["mft", "usn"]), plus the tier-1
            defaults and any event logs found.
        exclude: Skip these artifact types (e.g., ["jumplists"]). A name the ingest
            doesn't know or never runs is refused. scope_note says, against a call
            with neither: an include name that runs anyway, what the include leaves
            out, and an exclude that changes nothing.
        source_timezone: Evidence system's local timezone (e.g., "Eastern Standard Time").
        all_logs: Parse all evtx files (default: forensic logs only).
        reduced_ids: Filter to ~78 high-value Event IDs.
        full: Include all tiers including MFT, USN, timeline.
        vss: Also ingest the image's volume shadow copies. A record's
            vhir.vss_id is "live" if the record exists on the live volume;
            otherwise the earliest shadow copy that holds it (vss1 first).
        dry_run: Preview without indexing (default True). Set False to execute
            immediately if path and parameters are confirmed.
    """
    args = dict(locals())  # the first statement: only the arguments, copied
    import subprocess as _check_sp
    import sys
    from pathlib import Path

    from opensearch_mcp.containers import (
        SUDO_REMEDY,
        detect_container,
        missing_programs,
        nbd_without_partitions,
    )
    from opensearch_mcp.ingest import discover

    active = _active_case()  # one read: the input's folder and the run's case
    path, path_err = _case_path(path, active)
    args["path"] = path  # as the call uses it: the path read, not the one given
    path_err = path_err or _validate_path(path)
    if path_err:
        return {"error": path_err}
    evidence_path = Path(path).resolve()
    if not evidence_path.exists():
        return {"error": f"Path not found: {path}"}

    case_id = active[0]
    if not case_id:
        return {"error": "No active case. Run 'vhir case activate' first."}

    why, note = _scope_check(include, exclude, full)
    if why:  # recorded, as the shard refusal is
        aid = audit.log(
            tool="idx_ingest",
            params=_ingest_entry_params(args),
            result_summary=f"refused: {why}",
            **_audit_case(active),
        )
        return {"error": why, "audit_id": aid} if aid else {"error": why}

    # Container files (VHDX, E01, 7z, raw) — preview without mounting
    container_type = detect_container(evidence_path)
    if container_type in ("ewf", "raw", "nbd", "archive", "dmg"):
        if dry_run:
            # A .dmg is never mounted: Plaso reads it, with no sudo.
            sudo_ok = (
                container_type == "dmg"
                or _check_sp.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
            )
            missing = missing_programs(evidence_path, sudo_ok)
            needs = (
                f"Programs reading this image needs are not installed: {', '.join(missing)}. "
                "Install them before the ingest. "
                if missing
                else ""
            )
            nbd = nbd_without_partitions() if container_type == "nbd" else ""
            if nbd:
                needs += f"{nbd}. "
            resp = {
                "status": "preview",
                "container": {
                    "type": container_type,
                    "file": evidence_path.name,
                    "size_mb": round(evidence_path.stat().st_size / 1048576),
                },
                "case_id": case_id,
                "message": (
                    f"Container image detected ({container_type}). {needs}"
                    "Set dry_run=false to mount and ingest."
                ),
            }
            if missing:
                resp["missing_programs"] = missing
            if nbd:
                resp["nbd"] = nbd
            if not sudo_ok:
                resp["warning"] = SUDO_REMEDY
            if hostname:
                resp["hostname"] = hostname
            resp["scan"] = _container_scan(evidence_path, container_type, case_id)
            _with_host_list_hint(resp, case_id)
            if note:
                resp["scope_note"] = note
            aid = audit.log(
                tool="idx_ingest",
                params=_ingest_entry_params(args, container=container_type),
                result_summary=_noted(f"container preview: {container_type}", note),
                **_audit_case(active),
            )
            if aid:
                resp["audit_id"] = aid
            return resp
        # dry_run=False falls through to subprocess launch below

    elif not evidence_path.is_dir():
        resp = {"error": f"Not a directory or supported container: {path}"}
        hint = _evtx_layout_hint(evidence_path)
        if hint:
            resp["suggestion"] = hint
        return resp

    # Discover (directories only — containers handled by CLI subprocess)
    if evidence_path.is_dir():
        hosts = discover(evidence_path, hostname=hostname or None)
    else:
        hosts = []  # container file — skip discover, go to subprocess

    if not hosts and evidence_path.is_dir():
        csv_hint = _detect_preparsed_csvs(evidence_path)
        if csv_hint:
            return {
                "error": ("No raw Windows artifacts found (no registry hives, evtx files, etc.)."),
                "suggestion": csv_hint,
            }
        resp = {"error": f"No Windows, Linux or macOS artifacts found in {path}"}
        hint = _evtx_layout_hint(evidence_path)
        if hint:
            resp["suggestion"] = hint
        return resp

    # dry_run: return discovery summary
    if dry_run:
        client = _get_os()
        summary = []
        for host in hosts:
            artifact_names = sorted({a[0] for a in host.artifacts})
            evtx_count = 0
            if host.evtx_dir:
                evtx_count = sum(1 for f in host.evtx_dir.iterdir() if f.suffix.lower() == ".evtx")
            # Check existing indices — map artifact names to index suffixes
            existing = {}
            from opensearch_mcp.ingest import _artifact_to_tool
            from opensearch_mcp.tools import TOOLS as _TOOLS

            checked_suffixes = set()
            for aname in artifact_names:
                tool_name = _artifact_to_tool(aname)
                if not tool_name or tool_name not in _TOOLS:
                    continue
                suffix = _TOOLS[tool_name].index_suffix
                if suffix in checked_suffixes:
                    continue
                checked_suffixes.add(suffix)
                _existing_host_docs(client, case_id, suffix, host.hostname, existing)
            if evtx_count:
                _existing_host_docs(client, case_id, "evtx", host.hostname, existing)

            host_info = {
                "hostname": host.hostname,
                "artifacts": artifact_names,
            }
            if evtx_count:
                host_info["evtx_files"] = evtx_count
            notes = existing.pop("notes", None)
            if notes:
                host_info["second_copy"] = notes
            if existing:
                host_info["existing"] = existing
            summary.append(host_info)

        aid = audit.log(
            tool="idx_ingest",
            params=_ingest_entry_params(args),
            result_summary=_noted(f"discovery: {len(hosts)} hosts", note),
            **_audit_case(active),
        )
        resp = {"status": "preview", "hosts": summary, "case_id": case_id}
        resp["scan"] = _folder_scan(hosts, case_id)
        _with_host_list_hint(resp, case_id)
        if note:
            resp["scope_note"] = note
        if aid:
            resp["audit_id"] = aid
        return resp

    # dry_run=False: launch ingest as a subprocess that survives gateway restart.
    # Defensive reset — breaker state is module-level in the MCP
    # server process; clear any inherited state from prior tool
    # invocations in the same server lifetime.
    from opensearch_mcp.bulk import reset_circuit_breaker as _reset_cb

    _reset_cb()

    # Pre-flight: abort if cluster shard capacity is exhausted. Halts
    # loudly instead of discovering the condition mid-ingest through
    # silent bulk rejections.
    from opensearch_mcp.shard_capacity import (
        _estimate_new_shards,
        check_shard_headroom,
    )

    client = _tool_client()
    ok, reason = check_shard_headroom(
        client,
        expected_new_shards=_estimate_new_shards("evtx"),
        min_headroom_pct=10.0,
    )
    if not ok:
        aid = audit.log(
            tool="idx_ingest",
            params=_ingest_entry_params(args),
            result_summary=_noted(f"aborted: {reason[:120]}", note),
            **_audit_case(active),
        )
        # Write terminal status so idx_ingest_status surfaces the
        # refusal (otherwise it returns "no active ingests" after a
        # refuse). Error-prefix convention: HALT_SHARD_CAPACITY.
        from datetime import datetime as _dt
        from datetime import timezone as _tz

        from opensearch_mcp.ingest_status import (
            HALT_SHARD_CAPACITY,
            write_status,
        )

        write_status(
            case_id=case_id,
            pid=os.getpid(),
            run_id="",  # no run yet — refusal happens before subprocess spawn
            status="failed",
            hosts=[],
            totals={},
            started=_dt.now(_tz.utc).isoformat(),
            error=f"{HALT_SHARD_CAPACITY}: {reason}",
        )
        resp = {"status": "failed", "error": "shard_capacity", "message": reason}
        if note:
            resp["scope_note"] = note
        if aid:
            resp["audit_id"] = aid
        return resp

    import os as _os
    import uuid as _uuid

    if refused := _admission_refusal():
        return refused

    run_id = str(_uuid.uuid4())
    env = _os.environ.copy()
    env["VHIR_INGEST_RUN_ID"] = run_id

    cmd = [
        sys.executable,
        "-I",
        "-m",
        "opensearch_mcp.ingest_cli",
        "scan",
        path,
        "--case",
        case_id,
        "--yes",
    ]
    if hostname:
        cmd.extend(["--hostname", hostname])
    if include:
        cmd.extend(["--include", ",".join(include)])
    if exclude:
        cmd.extend(["--exclude", ",".join(exclude)])
    if source_timezone:
        cmd.extend(["--source-timezone", source_timezone])
    if all_logs:
        cmd.append("--all-logs")
    if reduced_ids:
        cmd.append("--reduced-ids")
    if full:
        cmd.append("--full")
    if vss:
        cmd.append("--vss")
    if password:
        env["VHIR_ARCHIVE_PASSWORD"] = password
    if no_hayabusa:
        cmd.append("--no-hayabusa")

    # Log to file so errors are visible (same as _launch_background)
    from opensearch_mcp.paths import vhir_dir as _vhir_dir

    _log_dir = _vhir_dir() / "ingest-logs"
    _log_dir.mkdir(parents=True, exist_ok=True)
    _log_file = _log_dir / f"{run_id}.log"
    _log_fh = open(_log_file, "w")

    proc = _spawn_ingest(cmd, env, _log_fh, run_id)
    _log_fh.close()  # Safe: Popen dup2'd the fd, subprocess has its own copy

    host_names = [h.hostname for h in hosts] if hosts else ([hostname] if hostname else [])
    # A record under the worker's pid, so a worker that dies before writing
    # its own shows as failed rather than not at all.
    from datetime import datetime as _dt_scan
    from datetime import timezone as _tz_scan

    from opensearch_mcp.ingest_status import write_status as _ws_scan

    _ws_scan(
        case_id=case_id,
        pid=proc.pid,
        run_id=run_id,
        status="starting",
        hosts=[{"hostname": h, "artifacts": []} for h in host_names],
        totals={"indexed": 0},
        started=_dt_scan.now(_tz_scan.utc).isoformat(),
        log_file=str(_log_file),
    )
    resp = {
        "status": "started",
        "pid": proc.pid,
        "run_id": run_id,
        "hosts": host_names,
        "case_id": case_id,
        "log_file": str(_log_file),
        "message": (
            "Ingest started. IMPORTANT: Call idx_ingest_status() every 30 seconds "
            "to monitor progress and report it to the examiner as a checklist. "
            "Continue polling until status is 'complete' or 'failed'."
        ),
    }
    resp = _answer_after_gate(resp, case_id, proc.pid, run_id)
    if note:
        resp["scope_note"] = note
    aid = audit.log(
        tool="idx_ingest",
        params=_ingest_entry_params(args, hosts=host_names, pid=proc.pid, run_id=run_id),
        result_summary=_noted(
            _launch_summary(resp, f"started ingest (pid {proc.pid}) for {len(hosts)} hosts"),
            note,
        ),
        input_files=[path],
        **_audit_case(active),
    )
    if aid:
        resp["audit_id"] = aid
    return resp


def _log_tail(path: str, limit: int = 2048) -> list[str]:
    """The last lines of a worker's log, at most `limit` bytes of it."""
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.path.getsize(path) - limit))
            return f.read().decode(errors="replace").splitlines()[-10:]
    except OSError:
        return []


# Evtx files an ingest dropped before parsing, or found cut short, by the status key it records.
_DROPPED_EVTX = {
    "not_in_log_set": "not in the forensic-logs set were not ingested; ingest with "
    "all_logs=True to include them",
    "under_one_chunk": "under one chunk (69,632 bytes) were skipped as empty",
    "truncated": "are cut short: records past the cut, and any in a partial last chunk, "
    "were not indexed",
}


@server.tool()
def idx_ingest_status(case_id: str = "", offset: int = 0, run_id: str = "") -> dict:
    """Check status of running or recent ingest operations.

    Defaults to active case. Pass case_id="*" to see all cases.

    "awaiting host confirmation": the run has read its evidence's host names
    and writes nothing until the examiner confirms them (or chooses Start
    now) in the portal's Hosts tab; you can't confirm them. It then ingests
    by itself. idx_host_inventory shows what it waits for.
    The same status with the message "Its hosts are confirmed. It starts when
    one of the 3 running ingests ends." means only that: no one needs to
    confirm anything, and the run starts by itself when a place frees.

    Args:
        case_id: Filter to this case (default: active case). "*" for all.
        offset: The first checklist row of each ingest to return.
        run_id: Only this run (its run_id), when too many runs leave no room
            for their checklists.
    """
    from opensearch_mcp.ingest_status import AWAITING, read_active_ingests

    ingests = read_active_ingests()

    # Filter by case (default: active case)
    filter_case = case_id or _get_active_case() or ""
    if filter_case and filter_case != "*":
        ingests = [i for i in ingests if i.get("case_id") == filter_case]
    if run_id:
        ingests = [i for i in ingests if i.get("run_id") == run_id]

    if not ingests:
        return {"ingests": [], "message": "No active or recent ingests."}

    summaries = []
    for ing in ingests:
        status = ing.get("status", "unknown")
        elapsed = _elapsed_seconds(ing)
        minutes = int(elapsed // 60)

        totals = ing.get("totals", {})
        bf = ing.get("bulk_failed", 0) or totals.get("bulk_failed", 0)
        s = {
            "case_id": ing.get("case_id"),
            "status": status,
            "pid": ing.get("pid"),
            "run_id": ing.get("run_id", ""),  # one process can run several (an archive's images)
            "elapsed": f"{minutes}m",
            "total_indexed": totals.get("indexed", 0),
            "bulk_failed": bf,
            "hosts_complete": totals.get("hosts_complete", 0),
            "hosts_total": totals.get("hosts_total", 0),
            "artifacts_complete": totals.get("artifacts_complete", 0),
            "artifacts_total": totals.get("artifacts_total", 0),
            "log_file": ing.get("log_file", ""),
        }
        if totals.get("already_present"):
            s["already_present"] = totals["already_present"]
        # Warn the LLM/user when rejections occurred — makes silent
        # drops visible in the response payload, not only in stderr.
        if bf > 0:
            warnings = s.setdefault("warnings", [])
            reason = ing.get("bulk_failed_reason", "")
            warn_msg = f"{bf:,} events rejected by OpenSearch during bulk write"
            if reason:
                warn_msg += f" (first reason: {reason[:160]})"
            warn_msg += (
                ". Likely cluster capacity or mapping issue. Run idx_shard_status() to diagnose."
            )
            warnings.append(warn_msg)

        # Build per-host checklist for the LLM to present
        checklist = []
        for h in ing.get("hosts", []):
            hostname = h.get("hostname", "?")
            for a in h.get("artifacts", []):
                skipped = a.get("skipped_files") or []
                if skipped:  # hostname='auto' could tie these to none of the hosts
                    shown = ", ".join(skipped[:10]) + (", …" if len(skipped) > 10 else "")
                    s.setdefault("warnings", []).append(
                        f"{len(skipped)} file(s) not ingested: their names give none of the "
                        f"detected hosts ({shown}). Ingest them with an explicit hostname."
                    )
                if a.get("note") and "locator" in a:  # it names its locator and raw name
                    s.setdefault("warnings", []).append(a["note"])
                elif a.get("note"):  # the detections' line names no host
                    s.setdefault("warnings", []).append(
                        f"{hostname}: {a['note']}" if hostname else a["note"]
                    )
                if a.get("not_read"):
                    unread = a["not_read"]
                    shown = "; ".join(unread[:10]) + ("; …" if len(unread) > 10 else "")
                    s.setdefault("warnings", []).append(
                        f"{hostname}: {a['name']}: {len(unread)} file(s) or folder(s) were not "
                        f"ingested, or only in part ({shown})"
                    )
                if a.get("no_rows"):  # read, with nothing to index: not a failure
                    nothing = a["no_rows"]
                    shown = "; ".join(nothing[:10]) + ("; …" if len(nothing) > 10 else "")
                    s.setdefault("warnings", []).append(
                        f"{hostname}: {a['name']}: {len(nothing)} file(s) had no rows to index "
                        f"({shown})"
                    )
                for key, text in _DROPPED_EVTX.items():
                    if a.get(key):
                        names = a[key]
                        shown = ", ".join(names[:10]) + (", …" if len(names) > 10 else "")
                        s.setdefault("warnings", []).append(
                            f"{hostname}: {len(names)} evtx file(s) {text} ({shown})"
                        )
                if a.get("warnings_only"):  # not an artifact: its warnings above say it all
                    continue
                a_status = a.get("status", "pending")
                indexed = a.get("indexed", 0)
                if a_status == "complete":
                    icon = "done"
                    detail = f"{indexed:,} new" + _describe_counts(a)
                    if "rows_skipped" in a:  # a delimited, JSON or access-log run
                        detail += "; " + left_out(a["rows_skipped"], a.get("files_not_read", 0))
                    if a.get("implausible_time"):
                        n = a["implausible_time"]
                        detail += f"; {n:,} with an implausible time, @timestamp not set"
                    # A running Windows image always has processes. 0 indexed has
                    # more than one cause, and the status can't tell them apart.
                    if a.get("name") == "windows.pslist" and indexed == 0:
                        s.setdefault("warnings", []).append(
                            f"{hostname}: windows.pslist indexed no processes (a running "
                            "Windows image always has some). Either the process list "
                            "couldn't be walked (possible memory smear or unsupported "
                            "layout), in which case windows.psscan can recover processes "
                            '(tier 2, or plugins=["windows.psscan"]); or the results '
                            "weren't indexed, in which case check the ingest log."
                        )
                elif a_status == "running":
                    files_done = a.get("files_done", 0)
                    files_total = a.get("files_total", 0)
                    if files_total:
                        detail = f"{files_done}/{files_total} files, {indexed:,} so far"
                    else:
                        detail = f"{indexed:,} so far" if indexed else "starting"
                    icon = "running"
                elif a_status == "failed":
                    icon = "failed"
                    detail = a.get("error", "unknown error")
                else:
                    icon = "pending"
                    detail = "waiting"
                checklist.append(
                    {
                        "host": hostname,
                        "artifact": a["name"],
                        "status": icon,
                        "detail": detail,
                    }
                )
        s["checklist"] = checklist
        if any("stored" in a for h in ing.get("hosts", []) for a in h.get("artifacts", [])):
            s["counts_note"] = _COUNTS_NOTE

        if status == AWAITING and ing.get("message"):
            s["message"] = ing["message"]  # a slot wait's, as written
            if "unresolved" in totals:  # a host wait: the line the CLI prints
                s["unresolved"] = totals["unresolved"]
                s["message"] = (
                    f"Waiting for host confirmation ({totals['unresolved']} host name(s)): "
                    f"{ing['message']}."
                )
        elif status == "running":
            s["message"] = (
                "Ingest in progress. Present the checklist above to the examiner. "
                "Call idx_ingest_status() again in 30 seconds for updated progress."
            )
        elif status == "killed":
            s["message"] = (
                "Ingest process died unexpectedly. Re-run to continue — dedup prevents duplicates."
            )
        elif status == "failed":
            # Error-prefix convention: refuse sites write status=failed
            # with error="<halt_token>: <reason>". Surface the prefix
            # in the message so the client sees which halt path fired.
            _err = ing.get("error", "") or ""
            _prefix = ""
            if ":" in _err:
                _prefix = _err.split(":", 1)[0].strip()
            s["halt_reason"] = _prefix or "unspecified"
            if _prefix == "shard_capacity_exhausted":
                s["message"] = (
                    f"Ingest refused before start ({_prefix}). No documents "
                    f"were indexed. Address the underlying condition "
                    f"(raise cluster.max_shards_per_node, archive old cases, "
                    f"or run idx_shard_status() to inspect) then re-run."
                )
            elif _prefix == "circuit_breaker_tripped":
                s["message"] = (
                    f"Ingest halted mid-run ({_prefix}). "
                    f"{totals.get('indexed', 0):,} docs indexed before halt. "
                    f"Re-run on the same evidence after resolving capacity; "
                    f"dedup prevents duplicates."
                )
            elif _prefix == "hayabusa_no_rules":
                s["message"] = f"Ingest failed ({_prefix}): {_err[:200]}"
            elif _prefix == "all_plugins_failed":
                # whole: the fix it names (the SIFT update) comes after the cause
                s["message"] = f"Ingest failed ({_prefix}): {_err[len(_prefix) + 2 :]}"
            elif _prefix == "process_died_unexpectedly":  # longer: its cause ends in the fix
                s["message"] = f"Ingest failed: {_err[:600]}"
            else:
                s["message"] = f"Ingest failed: {_err[:200]}"
            if _prefix == "process_died_unexpectedly" and s["log_file"]:
                # The worker died without saying why: its log does.
                s["log_tail"] = _log_tail(s["log_file"])
        elif status == "complete":
            invalidate_index_cache()  # new indices may exist
            errors = [
                f"{item['host'] + '/' if item['host'] else ''}{item['artifact']}: {item['detail']}"
                for item in checklist
                if item["status"] == "failed"
            ]
            if errors:
                s["message"] = f"Ingest complete with {len(errors)} error(s)."
                s["errors"] = errors
            else:
                kept = totals.get("already_present", 0)
                s["message"] = (
                    f"Ingest complete. {totals.get('indexed', 0):,} new docs "
                    f"across {totals.get('hosts_total', 0)} host(s) in {minutes}m."
                    + (
                        f" {kept:,} entries were already in the case and kept their first ingest."
                        if kept
                        else ""
                    )
                )
            # Layer 1: post-ingest next_steps
            artifacts_done = {item["artifact"] for item in checklist if item["status"] == "done"}
            next_steps = []
            if "evtx" in artifacts_done or any("evtx" in a for a in artifacts_done):
                next_steps.append(
                    "Run idx_case_summary for investigation overview, "
                    "then idx_aggregate on host.name and event.code"
                )
            if "hayabusa" in artifacts_done or any("hayabusa" in a for a in artifacts_done):
                hb_case = ing.get("case_id") or ""
                hb = _hayabusa_query(_HAYABUSA_TOP_QUERY, _hayabusa_index(hb_case), hb_case)
                next_steps.append(f"Query Hayabusa alerts: {hb}")
            # The example follows a fixed order, never the set's: evtx, then
            # prefetch, then amcache, then the default
            example_type = "event_logs_security"
            for needles, kind in (
                (("evtx",), "event_logs_security"),
                (("prefetch", "pecmd"), "prefetch"),
                (("amcache",), "amcache"),
            ):
                if any(n in art for art in artifacts_done for n in needles):
                    example_type = kind
                    break
            next_steps.append(
                f"sift-mcp's suggest_tools lists the tools for {example_type} artifacts, "
                "for deep analysis beyond OpenSearch queries."
            )
            s["next_steps"] = next_steps

        summaries.append(s)

    offset = max(0, int(offset))
    most = max(0, max(len(s["checklist"]) for s in summaries) - offset)

    def rows(n: int) -> dict:  # each ingest's checklist (and errors) from offset, n rows
        if n == most and not offset:
            return {"ingests": summaries}
        return {"ingests": [page(s, n) for s in summaries]}

    def page(s: dict, n: int) -> dict:  # errors follow the failed rows: a page has its own
        out = {**s, "checklist": s["checklist"][offset : offset + n],
               "checklist_total": len(s["checklist"])}  # fmt: skip
        if "errors" in s:
            failed = [r["status"] == "failed" for r in s["checklist"]]
            f0 = sum(failed[:offset])
            out["errors"] = s["errors"][f0 : f0 + sum(failed[offset : offset + n])]
        return out

    total, runs = sum(len(s["checklist"]) for s in summaries), len(summaries)

    def counted(n: int) -> str:  # the runs, and the rows of all of them
        shown = sum(len(s["checklist"][offset : offset + n]) for s in summaries)
        rows_shown = f"{shown:,}" if shown else "none"
        return f"{runs} of {runs} runs and {rows_shown} of {total:,} checklist rows"

    whole = runs > 1 and max(_reply_bytes({"ingests": [s]}) for s in summaries) <= REPLY_BYTES
    one = "this tool returns one run whole from its run_id parameter set to a run_id in this reply"
    tool = "idx_ingest_status" if whole else ""  # run_id gives more room only among runs

    def cut(r: dict, n: int, deep=None) -> dict:  # each run's run_id whole: run_id= takes it
        return _cut_to(r, n, tool=tool, deep=deep, ids={"ingests": frozenset({"run_id"})})

    return _fit_pages(rows, most, offset, counted, narrow=one if whole else "", listed="ingests",
                      cut=cut)[0]  # fmt: skip


@server.tool()
def idx_ingest_json(
    path: str,
    hostname: str,
    index_suffix: str = "",
    time_field: str = "",
    dry_run: bool = True,
) -> dict:
    """Ingest JSON/JSONL file into OpenSearch.

    Args:
        path: Path to JSON/JSONL file or directory.
        hostname: Source hostname.
        index_suffix: Index suffix (default: json-{filename}).
        time_field: Timestamp field name (default: auto-detect).
        dry_run: Preview (default True). Set False to execute immediately.
    """
    active = _active_case()  # one read: the input's folder and the run's case
    path, path_err = _case_path(path, active)
    path_err = path_err or _validate_path(path)
    if path_err:
        return {"error": path_err}
    if dry_run:
        from opensearch_mcp.parse_json import _detect_json_format

        p = Path(path)
        if p.is_file():
            fmt = _detect_json_format(p)
            return {"status": "preview", "file": p.name, "format": fmt}
        skipped: list = []
        files = sorted(f.name for f in _kept(p, lambda f: f.suffix.lower() in (".json", ".jsonl"),
                                             skipped))  # fmt: skip
        return {"status": "preview", "files": files, "count": len(files), **_named(skipped)}

    return _launch_background("json", path, hostname, index_suffix, time_field, active=active)


@server.tool()
def idx_ingest_delimited(
    path: str,
    hostname: str = "",
    index_suffix: str = "",
    time_field: str = "",
    delimiter: str = "",
    recursive: bool = False,
    dry_run: bool = True,
) -> dict:
    """Ingest delimited files (CSV, TSV, Zeek, bodyfile) into OpenSearch.

    Args:
        path: Path to delimited file or directory.
        hostname: Source hostname. Required unless recursive=True.
            Use hostname="auto" to auto-detect hostnames from filenames
            in a flat directory (e.g., Hayabusa per-host CSVs).
        index_suffix: Index suffix (default: format-{filename}).
        time_field: Timestamp field (default: auto-detect).
        delimiter: Delimiter character (default: auto-detect).
        recursive: Treat immediate subdirectories as hosts (dirname =
            hostname). One level only — does NOT walk nested
            subdirectories. Top-level files directly inside `path`
            are ignored when recursive=True; use a non-recursive
            per-host call or `hostname="auto"` for flat layouts.
        dry_run: Preview (default True). Set False to execute immediately.
    """
    active = _active_case()  # one read: the input's folder and the run's case
    path, path_err = _case_path(path, active)
    path_err = path_err or _validate_path(path)
    if path_err:
        return {"error": path_err}

    # Auto-detect mode: flat directory with multi-host files
    if hostname == "auto":
        p = Path(path)
        if not p.is_dir():
            return {"error": "hostname='auto' requires a directory path"}
        skipped: list = []
        detected = _detect_hostnames_from_filenames(p, skipped)
        if not detected:
            return {"error": "Could not auto-detect hostnames from filenames.", **_named(skipped)}
        if dry_run:
            return {
                "status": "preview",
                "auto_detect": True,
                "detected_hostnames": sorted(detected),
                "total_hosts": len(detected),
                **_named(skipped),
            }
        # Single background process iterates all detected hosts sequentially
        return _launch_background(
            "delimited",
            path,
            "",
            index_suffix,
            time_field,
            delimiter=delimiter,
            auto_hosts=",".join(sorted(detected)),
            active=active,
        )

    # Recursive mode: subdirs are hosts
    if recursive:
        p = Path(path)
        if not p.is_dir():
            return {"error": "recursive requires a directory path"}
        skipped: list = []
        subdirs = sorted(d for d in _kept(p, lambda d: d.is_dir(), skipped)
                         if not d.name.startswith("."))  # fmt: skip
        if not subdirs:
            return {"error": f"No subdirectories found in {path}", **_named(skipped)}
        exts = {".csv", ".tsv", ".log", ".txt", ".dat"}
        if dry_run:
            hosts_preview = []
            for d in subdirs:
                files = [f.name for f in _kept(d, lambda f: f.suffix.lower() in exts, skipped,
                                               f"{d.name}/")]  # fmt: skip
                if files:
                    hosts_preview.append(
                        {
                            "hostname": d.name,
                            "files": len(files),
                        }
                    )
            return {
                "status": "preview",
                "recursive": True,
                "hosts": hosts_preview,
                "total_hosts": len(hosts_preview),
                **_named(skipped),
            }
        # Single background process iterates all hosts sequentially
        return _launch_background(
            "delimited",
            path,
            "",
            index_suffix,
            time_field,
            delimiter=delimiter,
            recursive=True,
            active=active,
        )

    # Non-recursive: hostname required
    if not hostname:
        suggestion = _detect_hostnames_from_filenames(Path(path))
        if suggestion:
            return {
                "error": "hostname is required for non-recursive ingest.",
                "detected_hostnames": sorted(suggestion),
                "suggestion": (
                    "Detected possible hostnames from filenames: "
                    + ", ".join(sorted(suggestion))
                    + ". Pass hostname=... to confirm, or use "
                    "recursive=true for per-host subdirectories."
                ),
            }
        return {
            "error": (
                "hostname is required. Pass hostname='...' or use "
                "recursive=true for per-host subdirectories."
            )
        }

    if dry_run:
        from opensearch_mcp.parse_delimited import _detect_delimited_format

        p = Path(path)
        if p.is_file():
            fmt = _detect_delimited_format(p)
            return {"status": "preview", "file": p.name, "format": fmt.get("format")}
        exts = {".csv", ".tsv", ".log", ".txt", ".dat"}
        skipped: list = []
        files = sorted(f.name for f in _kept(p, lambda f: f.suffix.lower() in exts, skipped))
        return {"status": "preview", "files": files, "count": len(files), **_named(skipped)}

    return _launch_background(
        "delimited",
        path,
        hostname,
        index_suffix,
        time_field,
        delimiter=delimiter,
        active=active,
    )


@server.tool()
def idx_ingest_accesslog(
    path: str,
    hostname: str,
    index_suffix: str = "accesslog",
    dry_run: bool = True,
) -> dict:
    """Ingest Apache/Nginx access logs into OpenSearch.

    Args:
        path: Path to access log file or directory.
        hostname: Source hostname.
        index_suffix: Index suffix (default: accesslog).
        dry_run: Preview (default True). Set False to execute immediately.
    """
    active = _active_case()  # one read: the input's folder and the run's case
    path, path_err = _case_path(path, active)
    path_err = path_err or _validate_path(path)
    if path_err:
        return {"error": path_err}
    if dry_run:
        p = Path(path)
        if p.is_file():
            return {"status": "preview", "file": p.name}
        skipped: list = []
        files = sorted(
            f.name
            for f in _kept(
                p,
                lambda f: f.suffix.lower() in (".log", ".txt") or "access" in f.name.lower(),
                skipped,
            )
        )
        return {"status": "preview", "files": files, "count": len(files), **_named(skipped)}

    return _launch_background("accesslog", path, hostname, index_suffix, active=active)


@server.tool()
def idx_enrich_intel(
    case_id: str = "",
    dry_run: bool = True,
    force: bool = False,
    include_filesystem: bool = False,
) -> dict:
    """Enrich indexed evidence with threat intelligence.

    Extracts unique IOCs (IPs, hashes, domains) from indexed data, looks
    each up with lookup_ioc (threat intel) via the gateway, and stamps
    every document carrying it with an entry in threat_intel.iocs: the
    outcome (MATCH, NO_MATCH, or UNAVAILABLE when it couldn't be asked)
    and each platform's own records, verbatim. No verdict is computed.

    No LLM tokens consumed — all lookups are programmatic.

    Args:
        case_id: Case to enrich (default: active case).
        dry_run: Extract and count IOCs without lookup (default True).
        force: Re-enrich even if already enriched (default False).
        include_filesystem: Also look up bulk filesystem hashes — bodyfile,
            about 140,000 per host (default False). The default sources are
            process and execution evidence.

    Execute mode (dry_run=False) runs asynchronously. The tool returns
    immediately with `{status: "started", pid, run_id, log_file}`; the
    worker enriches in the background. For realistic corpora (1k–10k
    IOCs × rate-limited OpenCTI), enrichment takes 15–60 minutes,
    which is well past the gateway's 300-second synchronous tool
    timeout — hence the async shape.

    Progress is surfaced through the existing `idx_ingest_status`
    tool. Enrichment runs appear alongside ingest runs with
    `artifact_name="intel"` — use that to disambiguate.
    """
    from opensearch_mcp.threat_intel import extract_unique_iocs

    cid = case_id or _get_active_case()
    if not cid:
        return {"error": "No active case. Run 'vhir case activate' first."}

    if dry_run:
        from opensearch_mcp.case_scope import CaseScopeError, case_read_scope

        client = _get_os()
        try:
            scope = case_read_scope(cid, client)
        except CaseScopeError as e:
            return {"error": str(e)}
        iocs = extract_unique_iocs(
            client, scope, force=force, include_filesystem=include_filesystem
        )
        return {
            "status": "preview",
            "case_id": cid,
            "ips": len(iocs["ip"]),
            "hashes": len(iocs["hash"]),
            "domains": len(iocs["domain"]),
            "total_iocs": sum(len(v) for v in iocs.values()),
        }

    return _launch_enrich_background(cid, force=force, include_filesystem=include_filesystem)


# Seconds idx_enrich_triage's paged value reads may run: below the gateway's
# 300 s tool-call limit, leaving room for the service checks and the reply.
_ENRICH_DEADLINE = 240
# Seconds by which its stamp writes must have started, each given what is left (at
# least 1 s), still under the 300 s.
_STAMP_DEADLINE = 290


@server.tool()
def idx_enrich_triage(
    case_id: str = "",
) -> dict:
    """Run triage baseline enrichment on already-indexed data.

    Checks indexed files and services against the default-install Windows
    baseline (known_good.db) via the gateway, and stamps triage.verdict
    (EXPECTED, EXPECTED_LOLBIN, SUSPICIOUS, UNKNOWN). EXPECTED means a default
    file or service in its default place, never "benign":
    - a service needs its name and its executable (the ImagePath, the 7045
      event's, or svcscan's registry binary) to match; only the docs carrying
      that pair get the verdict;
    - Amcache entries are checked with their SHA1; windows-triage reads a SHA1
      that matches no reference build as UNKNOWN (often a patch level);
    - process-creation events (4688, Sysmon 1) carry their image's verdict;
      other events get no stamp;
    - tasks, Run, Active Setup and NetSh entries only flag (SUSPICIOUS, or
      UNKNOWN with the LOLBin flag): the entry itself isn't in the baseline.
    A re-run removes stamps this version no longer writes and re-stamps the rest.

    Use this after ingesting evidence to add baseline context, or to
    re-enrich after the triage database is updated.

    Requires gateway with windows-triage-mcp backend running.

    Returns status "complete" when every step that ran wrote all it had to,
    else "incomplete". details has each step's status and reason:
    - failed_artifacts: steps with status "failed" (a read or write failed, the
      time limit passed, or none of their documents could be written), and
      "_mapped" when the cluster refused the checked-value field's mapping on
      an index (details._mapped lists each index with its error);
    - incomplete_artifacts: steps with status "incomplete" (they wrote some
      documents and left others, e.g. documents that changed while they were
      written, counted in the step's version_conflicts, which a failed step
      can carry too).
    Each list appears only when it has a step. Re-run to write the rest.
    Steps "skipped" (their index isn't there) or "empty" (nothing to check)
    are reported in details and aren't failures; so are the file and service
    steps a run without a configured gateway doesn't run (details._gateway
    says so). A service step the time limit stopped counts the services it
    never asked about in not_asked; a tasks step's not_checked counts the
    entries that name no executable.

    Args:
        case_id: Case to enrich (default: active case).
    """
    from opensearch_mcp.triage_remote import enrich_remote, unfinished

    cid = case_id or _get_active_case()
    if not cid:
        return {"error": "No active case. Run 'vhir case activate' first."}

    from opensearch_mcp.host_ops import HostOpRefused, case_writes
    from opensearch_mcp.write_context import case_dir_for

    start = time.monotonic()  # before the health probe: its time counts against the limits
    client = _get_os(by=start + _ENRICH_DEADLINE)
    # what the limit cut of the connection's template install: failed steps of the reply
    cut = {k: {"status": "failed", "reason": r} for k, r in _take_install_cut().items()}
    case_dir = case_dir_for(cid)
    limits = {"deadline": start + _ENRICH_DEADLINE, "write_deadline": start + _STAMP_DEADLINE}
    try:
        if case_dir is None:
            results = enrich_remote(client, cid, audit=audit, **limits)
        else:
            with case_writes(case_dir):
                results = enrich_remote(client, cid, audit=audit, **limits)
    except HostOpRefused as e:
        return {"error": f"Not enriched: {e}", **cut}
    results.update(cut)

    if "error" in results:
        return results

    total_enriched = sum(r.get("enriched", 0) for r in results.values() if isinstance(r, dict))
    # failed steps (a refused field mapping too), and those that wrote some of their
    # documents and left others on a version conflict; each one's reason is in details
    failed, partial = unfinished(results)
    resp = {
        "status": "incomplete" if failed or partial else "complete",
        "documents_enriched": total_enriched,
        "details": results,
    }
    if failed:
        resp["failed_artifacts"] = list(failed)
    if partial:
        resp["incomplete_artifacts"] = list(partial)
    from opensearch_mcp import ops

    # what the run did: a later fact about its reference step
    aid = ops.later(audit, results.get("_reference_op", ""), "idx_enrich_triage",
                    f"{total_enriched} docs enriched", {"case_id": cid})  # fmt: skip
    if aid:
        resp["audit_id"] = aid
    return resp


_MAX_CONCURRENT_INGESTS = _MAX_RUNNING


def _admission_refusal() -> dict | None:
    """The refusal of a new ingest while the most runs are already running or
    starting (listed, with their cases). A run waiting for host confirmation
    takes no place: it writes nothing, and once its hosts are confirmed it
    starts only when a place is free. Places are counted by process, as the
    slots are: an archive's images run in the archive's process and share
    its place."""
    from opensearch_mcp.ingest_status import AWAITING, active_runs

    runs = [r for r in active_runs() if r.get("status") != AWAITING]
    holding = {r.get("pid") for r in runs}
    if len(holding) < _MAX_CONCURRENT_INGESTS:
        return None
    msg = (
        f"Too many concurrent ingests ({len(holding)} running, max {_MAX_CONCURRENT_INGESTS})."
        " Wait for current ingests to complete."
    )
    return {
        "error": msg + " Use idx_ingest_status() to check progress.",
        "running": [
            {
                "case_id": r.get("case_id"),
                "pid": r.get("pid"),
                "run_id": r.get("run_id"),
                "status": r.get("status"),
            }
            for r in runs
        ],  # fmt: skip
    }


def _spawn_ingest(cmd, env, stdout, run_id):
    """Spawn ingest subprocess, isolated in its own cgroup when possible.

    Uses systemd-run --user --scope for cgroup isolation so OOM kills
    the ingest, not the gateway. Runs the worker as a bare process instead
    when no user systemd manager starts a scope (missing D-Bus, non-systemd
    host, etc.), or when the worker's own scope fails before running it.
    Neither choice waits a fixed time: each rests on what systemd answers,
    within one bound (_SCOPE_LIMIT) past which the worker runs bare, once.
    """
    import os
    import select
    import subprocess as _sp
    import sys
    import time

    # The index templates install on the first verified connection, which no
    # ingest call otherwise makes: without this, an ingest started first
    # after a restart creates its indices under the previous templates. A
    # cluster that's down is the ingest's own to report.
    try:
        _get_os()
    except Exception as e:  # noqa: BLE001
        logger.warning("Template install before ingest skipped: %s", e)

    # Ensure D-Bus address is available for systemd-run --user
    if "DBUS_SESSION_BUS_ADDRESS" not in env:
        uid = os.getuid()
        bus = f"unix:path=/run/user/{uid}/bus"
        env["DBUS_SESSION_BUS_ADDRESS"] = bus
    if "XDG_RUNTIME_DIR" not in env:
        env["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"

    scope = [
        "systemd-run",
        "--user",
        "--scope",
        "--property=MemoryMax=8G",
        "--property=MemoryHigh=6G",
    ]
    unit = f"vhir-ingest-{run_id[:12]}"

    # Workers never read the server's stdin: it's the MCP pipe, and a child
    # that reads it (7z prompting for a password) consumes requests.
    def bare():
        return _sp.Popen(
            cmd,
            stdout=stdout,
            stderr=_sp.STDOUT,
            stdin=_sp.DEVNULL,
            env=env,
            start_new_session=True,
        )

    # Chosen before the launch: a user manager is reachable when it starts a
    # scope for `true`. No user bus, no systemd-run: the worker runs bare.
    # The check and the launch share one bound, _SCOPE_LIMIT.
    deadline = time.monotonic() + _SCOPE_LIMIT
    check = f"{unit}-check"
    try:
        probe = _sp.run(
            scope + [f"--unit={check}", "--quiet", "true"],
            env=env,
            stdin=_sp.DEVNULL,
            capture_output=True,
            timeout=_SCOPE_LIMIT,
        )
        scoped = probe.returncode == 0
    except _sp.TimeoutExpired:  # run() has killed it
        _forget_units(env, f"{check}.scope")
        logger.warning("Ingest %s runs outside a scope: no scope check answer", unit)
        scoped = False
    except OSError:
        scoped = False
    if not scoped:
        return bare()
    scope += _scope_args_kept(env, deadline)

    # With --scope, systemd-run becomes the command it runs, so the worker's
    # exit status reads as systemd-run's. A starter between them says when it
    # is running (a byte on `ready`), then becomes the worker only once the
    # server says go (a byte on `go`). The server says go only while it hasn't
    # given up on the scope; once it has, it closes `go` first, so a starter
    # that runs late reads no go and runs nothing. One worker, scoped or bare.
    ready_r, ready_w = os.pipe()
    go_r, go_w = os.pipe()
    starter = [sys.executable, "-I", "-S", "-c", _STARTER, str(ready_w), str(go_r)]
    try:
        proc = _sp.Popen(
            scope + [f"--unit={unit}"] + starter + cmd,
            stdout=stdout,
            stderr=_sp.STDOUT,
            stdin=_sp.DEVNULL,
            env=env,
            start_new_session=True,
            pass_fds=(ready_w, go_r),
        )
    except OSError:
        for fd in (ready_r, ready_w, go_r, go_w):
            os.close(fd)
        return bare()
    os.close(ready_w)
    os.close(go_r)
    try:
        left = max(0.0, deadline - time.monotonic())
        waiting = select.poll()  # poll(), not select(): any descriptor number
        waiting.register(ready_r, select.POLLIN)
        answered = waiting.poll(left * 1000)
        said = os.read(ready_r, 1) if answered else None
    finally:
        os.close(ready_r)
    if said == b"1":
        try:
            os.write(go_w, b"1")
            told = True
        except OSError:  # the starter is gone, having run nothing
            told = False
        os.close(go_w)
        if told:
            return proc
        why = "its starter ended before it was told to run"
    else:
        os.close(go_w)  # first: a starter that answers late runs nothing
        if said is None:
            proc.kill()
            why = f"systemd-run didn't start it within {_SCOPE_LIMIT} s"
        else:
            why = "systemd-run ended without starting it"
    proc.wait()
    _forget_units(env, f"{unit}.scope")
    logger.warning("Ingest %s runs outside a scope: %s", unit, why)
    return bare()


def _scope_args_kept(env, deadline):
    """The systemd-run option that hands a scope's command its arguments as
    given. From systemd 258 a scope's command has $NAME replaced from the
    environment and $$ made $, as a service's has: a worker argument holding a
    "$" (an evidence path such as $MFT or C$) would reach the worker changed.
    The option is there from systemd 254; earlier ones refuse it and replace
    nothing. A version that can't be read, within what is left of the launch's
    bound, gets no option."""
    import subprocess as _sp
    import time

    try:
        said = _sp.run(
            ["systemd-run", "--version"],
            env=env,
            stdin=_sp.DEVNULL,
            capture_output=True,
            text=True,
            timeout=max(0.0, deadline - time.monotonic()),
        )
        version = int(said.stdout.split()[1])
    except (OSError, _sp.TimeoutExpired, ValueError, IndexError):
        return []
    return ["--expand-environment=no"] if version >= 254 else []


# How long the scope check and the scoped launch together may take before the
# worker runs bare instead: generous, as a loaded host can be slow to answer.
_SCOPE_LIMIT = 30

# The worker's starter in its scope: say it runs, wait for go, then become the
# worker. Both pipe ends are closed first, so the worker never holds them; no go
# (the server gave up) and it exits having run nothing.
_STARTER = (
    "import os,sys;r,g=int(sys.argv[1]),int(sys.argv[2]);os.write(r,b'1');os.close(r);"
    "go=os.read(g,1);os.close(g);go==b'1' or sys.exit(125);"
    "os.execvp(sys.argv[3],sys.argv[3:])"
)


def _forget_units(env, *units):
    """Stop the given scope units (full names, "<name>.scope") and clear their
    failed state, in the background: a user manager that doesn't answer can't
    hold the launch. Named limit: these calls have no time limit, so while a
    user manager doesn't answer, each give-up leaves one daemon thread waiting
    on it."""
    import subprocess as _sp
    import threading

    def forget():
        for name in units:
            for verb in ("stop", "reset-failed"):
                try:
                    done = _sp.run(
                        ["systemctl", "--user", verb, name],
                        env=env,
                        stdin=_sp.DEVNULL,
                        capture_output=True,
                    )
                except OSError:
                    return
                if done.returncode:  # e.g. 5: the unit was already gone
                    logger.debug(
                        "systemctl --user %s %s: rc %d %s",
                        verb,
                        name,
                        done.returncode,
                        done.stderr.decode(errors="replace").strip()[:200],
                    )

    threading.Thread(target=forget, daemon=True).start()


def _launch_background(
    subcommand,
    path,
    hostname,
    index_suffix="",
    time_field="",
    delimiter="",
    recursive=False,
    auto_hosts="",
    active=None,
):
    """Launch a generic ingest as background subprocess with concurrency control.
    `active`: the calling tool's one `_active_case()` read."""
    import os as _os
    import sys as _sys
    import uuid as _uuid
    from datetime import datetime, timezone

    # Defensive breaker reset — covers idx_ingest_json/delimited/accesslog.
    from opensearch_mcp.bulk import reset_circuit_breaker as _reset_cb
    from opensearch_mcp.ingest_status import write_status

    _reset_cb()
    if active is None:
        active = _active_case()
    active_case = active[0]

    # Pre-flight shard capacity check — single insertion point covers
    # json / delimited / accesslog subcommands routed through here.
    # (idx_ingest and idx_ingest_memory have their own pre-flight
    # before their specific subprocess launches.)
    from opensearch_mcp.shard_capacity import (
        _estimate_new_shards,
        check_shard_headroom,
    )

    ok, reason = check_shard_headroom(
        _tool_client(),
        expected_new_shards=_estimate_new_shards(subcommand),
        min_headroom_pct=10.0,
    )
    if not ok:
        from datetime import datetime as _dt
        from datetime import timezone as _tz

        from opensearch_mcp.ingest_status import (
            HALT_SHARD_CAPACITY,
            write_status,
        )

        if active_case:
            write_status(
                case_id=active_case,
                pid=os.getpid(),
                run_id="",
                status="failed",
                hosts=[],
                totals={},
                started=_dt.now(_tz.utc).isoformat(),
                error=f"{HALT_SHARD_CAPACITY}: {reason}",
            )
        return {"status": "failed", "error": "shard_capacity", "message": reason}

    if not active_case:
        return {"error": "No active case. Run 'vhir case activate' first."}

    # Concurrency gate — prevent OpenSearch OOM from unbounded parallelism
    if refused := _admission_refusal():
        return refused

    run_id = str(_uuid.uuid4())
    env = _os.environ.copy()
    env["VHIR_INGEST_RUN_ID"] = run_id

    cmd = [
        _sys.executable,
        "-I",
        "-m",
        "opensearch_mcp.ingest_cli",
        subcommand,
        path,
        "--case",
        active_case,
    ]
    if hostname:
        cmd.extend(["--hostname", hostname])
    if index_suffix:
        cmd.extend(["--index-suffix", index_suffix])
    if time_field:
        cmd.extend(["--time-field", time_field])
    if delimiter:
        cmd.extend(["--delimiter", delimiter])
    if recursive:
        cmd.append("--recursive")
    if auto_hosts:
        cmd.extend(["--auto-hosts", auto_hosts])

    # Log to file instead of DEVNULL so errors are visible
    from opensearch_mcp.paths import vhir_dir

    log_dir = vhir_dir() / "ingest-logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"{run_id}.log"
    log_fh = open(log_file, "w")

    # Write placeholder status BEFORE spawn to close TOCTOU window
    started_ts = datetime.now(timezone.utc).isoformat()
    write_status(
        case_id=active_case,
        pid=0,
        run_id=run_id,
        status="starting",
        hosts=[{"hostname": hostname, "artifacts": [{"name": subcommand, "status": "starting"}]}],
        totals={"indexed": 0, "artifacts_total": 1, "artifacts_complete": 0},
        started=started_ts,
        log_file=str(log_file),
    )

    proc = _spawn_ingest(cmd, env, log_fh, run_id)
    log_fh.close()  # Safe: Popen dup2'd the fd, subprocess has its own copy
    # Remove orphaned PID-0 placeholder
    from opensearch_mcp.ingest_status import _status_path_safe

    _status_path_safe(active_case, 0, run_id).unlink(missing_ok=True)
    write_status(
        case_id=active_case,
        pid=proc.pid,
        run_id=run_id,
        status="running",
        hosts=[{"hostname": hostname, "artifacts": [{"name": subcommand, "status": "running"}]}],
        totals={"indexed": 0, "artifacts_total": 1, "artifacts_complete": 0},
        started=started_ts,
        log_file=str(log_file),
    )

    resp = {
        "status": "started",
        "pid": proc.pid,
        "run_id": run_id,
        "log_file": str(log_file),
        "message": (
            f"Ingest started. Call idx_ingest_status() to monitor progress. Log file: {log_file}"
        ),
    }
    resp = _answer_after_gate(resp, active_case, proc.pid, run_id)
    aid = audit.log(
        tool=f"idx_ingest_{subcommand}",
        params={"path": path, "hostname": hostname},
        result_summary=_launch_summary(resp, f"Background ingest started (pid={proc.pid})"),
        input_files=[path],
        **_audit_case(active),
    )
    if aid:
        resp["audit_id"] = aid
    return resp


def _launch_enrich_background(
    case_id: str, force: bool = False, include_filesystem: bool = False
) -> dict:
    """Launch idx_enrich_intel as a background subprocess.

    Mirrors `_launch_background` but shaped for enrichment: no path
    positional, no hostname, no shard-capacity preflight (enrichment
    doesn't create new indices — it stamps existing docs). Returns
    immediately with `{status: "started", pid, run_id, log_file}` so
    the gateway's 300s synchronous tool timeout cannot kill a real
    enrichment run (e.g. a 5,426-IOC corpus × rate-limited
    OpenCTI = 15–60 min, 3×–12× the timeout).

    Status records use `artifact_name="intel"` so the sweep + monotonic
    transition protection in `ingest_status` apply equally; operators
    watch progress via `idx_ingest_status` (intel and ingest runs
    interleave there — disambiguate on `artifact_name`).
    """
    import os as _os
    import sys as _sys
    import uuid as _uuid
    from datetime import datetime, timezone

    from opensearch_mcp.ingest_status import read_active_ingests, write_status

    active_case = _get_active_case()
    if not active_case:
        return {"error": "No active case. Run 'vhir case activate' first."}
    # An explicit case_id arg (not the active case) is respected: pass
    # it through to the worker and use it for status-file keying.
    status_case = case_id or active_case

    # Concurrency gate — same cap as ingest. Enrichment is one-per-case
    # and typically long; running multiple simultaneously would starve
    # the rate limiter. Places are counted by process, as at admission.
    active = read_active_ingests()
    running = [i for i in active if i.get("status") in ("running", "starting")]
    holding = {r.get("pid") for r in running}
    if len(holding) >= _MAX_CONCURRENT_INGESTS:
        return {
            "error": (
                f"Too many concurrent ingest/enrich runs ({len(holding)} "
                f"running, max {_MAX_CONCURRENT_INGESTS}). Wait for "
                "current runs to complete. Use idx_ingest_status() to check."
            ),
            "running": [{"case_id": r.get("case_id"), "pid": r.get("pid")} for r in running],
        }

    run_id = str(_uuid.uuid4())
    env = _os.environ.copy()
    env["VHIR_INGEST_RUN_ID"] = run_id

    cmd = [
        _sys.executable,
        "-I",
        "-m",
        "opensearch_mcp.ingest_cli",
        "enrich-intel",
        "--case",
        status_case,
    ]
    if force:
        cmd.append("--force")
    if include_filesystem:
        cmd.append("--include-filesystem")

    from opensearch_mcp.paths import vhir_dir

    log_dir = vhir_dir() / "ingest-logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"{run_id}.log"
    log_fh = open(log_file, "w")

    # Pre-spawn placeholder status so the TOCTOU window is closed.
    started_ts = datetime.now(timezone.utc).isoformat()
    write_status(
        case_id=status_case,
        pid=0,
        run_id=run_id,
        status="starting",
        hosts=[{"hostname": "(enrich)", "artifacts": [{"name": "intel", "status": "starting"}]}],
        totals={"indexed": 0, "artifacts_total": 1, "artifacts_complete": 0},
        started=started_ts,
        log_file=str(log_file),
    )

    proc = _spawn_ingest(cmd, env, log_fh, run_id)
    log_fh.close()
    # Remove orphaned PID-0 placeholder.
    from opensearch_mcp.ingest_status import _status_path_safe

    _status_path_safe(status_case, 0, run_id).unlink(missing_ok=True)
    write_status(
        case_id=status_case,
        pid=proc.pid,
        run_id=run_id,
        status="running",
        hosts=[{"hostname": "(enrich)", "artifacts": [{"name": "intel", "status": "running"}]}],
        totals={"indexed": 0, "artifacts_total": 1, "artifacts_complete": 0},
        started=started_ts,
        log_file=str(log_file),
    )

    resp = {
        "status": "started",
        "pid": proc.pid,
        "run_id": run_id,
        "case_id": status_case,
        "log_file": str(log_file),
        "message": (
            "Intel enrichment started. Call idx_ingest_status() to monitor "
            f"progress (artifact_name='intel'). Log file: {log_file}"
        ),
    }
    aid = audit.log(
        tool="idx_enrich_intel",
        params={"case_id": status_case, "force": force},
        result_summary=f"Background enrichment started (pid={proc.pid})",
    )
    if aid:
        resp["audit_id"] = aid
    return resp


@server.tool()
def idx_ingest_memory(
    path: str,
    hostname: str = "",
    tier: int = 1,
    plugins: list[str] | None = None,
    dry_run: bool = True,
) -> dict:
    """Parse a memory image with Volatility 3 and index results.

    Args:
        path: Path to memory image (.raw, .vmem, .dmp, etc.)
        hostname: Source hostname for the memory image, if known. A name
            given here is the AI's: it never confirms a machine. With none,
            the examiner names the image's machine in the Hosts tab.
        tier: Analysis depth (1=fast/essential, 2=moderate, 3=deep).
        plugins: Override tier — run only these specific plugins.
        dry_run: Preview plugins (default True). Set False to execute.
    """
    active = _active_case()  # one read: the input's folder and the run's case
    path, path_err = _case_path(path, active)
    path_err = path_err or _validate_path(path)
    if path_err:
        return {"error": path_err}
    from opensearch_mcp.memory_tiers import TIERS

    # The worker is always passed --tier, so a tier it refuses fails even
    # with plugins named.
    if tier not in TIERS:
        return {"error": f"tier must be one of {sorted(TIERS)}, got {tier!r}"}
    plugin_list = plugins or TIERS[tier]

    if dry_run:
        resp = {
            "status": "preview",
            "tier": tier,
            "plugins": plugin_list,
            "plugin_count": len(plugin_list),
            "scan": _memory_scan(Path(path), hostname, active[0] or ""),
        }
        _with_host_list_hint(resp, active[0] or "")
        aid = audit.log(
            tool="idx_ingest_memory",
            params={"path": path, "dry_run": True, "tier": tier},
            result_summary=f"preview: {len(plugin_list)} plugins",
            **_audit_case(active),
        )
        if aid:
            resp["audit_id"] = aid
        return resp

    # dry_run=False: defensive reset, pre-flight, then launch subprocess.
    from opensearch_mcp.bulk import reset_circuit_breaker as _reset_cb

    _reset_cb()

    from opensearch_mcp.shard_capacity import (
        _estimate_new_shards,
        check_shard_headroom,
    )

    ok, reason = check_shard_headroom(
        _tool_client(),
        expected_new_shards=_estimate_new_shards("memory"),
        min_headroom_pct=10.0,
    )
    if not ok:
        aid = audit.log(
            tool="idx_ingest_memory",
            params={"path": path, "dry_run": False, "tier": tier},
            result_summary=f"aborted: {reason[:120]}",
            **_audit_case(active),
        )
        from datetime import datetime as _dt
        from datetime import timezone as _tz

        from opensearch_mcp.ingest_status import (
            HALT_SHARD_CAPACITY,
            write_status,
        )

        _active = active[0] or ""
        if _active:
            write_status(
                case_id=_active,
                pid=os.getpid(),
                run_id="",
                status="failed",
                hosts=[],
                totals={},
                started=_dt.now(_tz.utc).isoformat(),
                error=f"{HALT_SHARD_CAPACITY}: {reason}",
            )
        resp = {"status": "failed", "error": "shard_capacity", "message": reason}
        if aid:
            resp["audit_id"] = aid
        return resp

    import os as _os
    import sys as _sys
    import uuid as _uuid

    active_case = active[0]
    if not active_case:
        return {"error": "No active case. Run 'vhir case activate' first."}

    # Concurrency gate (same as _launch_background)
    if refused := _admission_refusal():
        return refused

    run_id = str(_uuid.uuid4())
    env = _os.environ.copy()
    env["VHIR_INGEST_RUN_ID"] = run_id

    cmd = [
        _sys.executable,
        "-I",
        "-m",
        "opensearch_mcp.ingest_cli",
        "memory",
        path,
        *(["--hostname", hostname] if hostname else []),
        "--case",
        active_case,
        "--tier",
        str(tier),
        "--yes",
    ]
    if plugins:
        cmd.extend(["--plugins", ",".join(plugins)])

    from opensearch_mcp.paths import vhir_dir as _vd

    _ld = _vd() / "ingest-logs"
    _ld.mkdir(parents=True, exist_ok=True)
    _lf = _ld / f"{run_id}.log"
    _lfh = open(_lf, "w")

    # Write placeholder status BEFORE spawn (same TOCTOU fix as _launch_background)
    from datetime import datetime as _dt
    from datetime import timezone as _tz

    from opensearch_mcp.ingest_status import write_status as _ws_mem

    _started_ts = _dt.now(_tz.utc).isoformat()
    _ws_mem(
        case_id=active_case,
        pid=0,
        run_id=run_id,
        status="starting",
        hosts=[
            {
                "hostname": hostname or Path(path).name,
                "artifacts": [{"name": "memory", "status": "starting"}],
            }
        ],
        totals={"indexed": 0, "artifacts_total": len(plugin_list), "artifacts_complete": 0},
        started=_started_ts,
        log_file=str(_lf),
    )

    proc = _spawn_ingest(cmd, env, _lfh, run_id)
    _lfh.close()  # Safe: Popen dup2'd the fd, subprocess has its own copy
    # Remove orphaned PID-0 placeholder
    from opensearch_mcp.ingest_status import _status_path_safe

    _status_path_safe(active_case, 0, run_id).unlink(missing_ok=True)
    # The same record under the worker's pid, which the reader checks.
    _ws_mem(
        case_id=active_case,
        pid=proc.pid,
        run_id=run_id,
        status="starting",
        hosts=[
            {
                "hostname": hostname or Path(path).name,
                "artifacts": [{"name": "memory", "status": "starting"}],
            }
        ],
        totals={"indexed": 0, "artifacts_total": len(plugin_list), "artifacts_complete": 0},
        started=_started_ts,
        log_file=str(_lf),
    )

    resp = {
        "status": "started",
        "pid": proc.pid,
        "run_id": run_id,
        "tier": tier,
        "plugins": plugin_list,
        "log_file": str(_lf),
        "message": (
            f"Memory analysis started ({len(plugin_list)} plugins). "
            "This may take several minutes. Use idx_ingest_status() to monitor."
        ),
    }
    resp = _answer_after_gate(resp, active_case, proc.pid, run_id)
    aid = audit.log(
        tool="idx_ingest_memory",
        params={"path": path, "tier": tier, "pid": proc.pid, "run_id": run_id},
        result_summary=_launch_summary(resp, f"started tier {tier} ({len(plugin_list)} plugins)"),
        input_files=[path],
        **_audit_case(active),
    )
    if aid:
        resp["audit_id"] = aid
    return resp


def _get_active_case() -> str | None:
    """Read active case ID."""
    return _active_case()[0]


def _active_case() -> tuple[str | None, Path | None]:
    """The active case's id and folder, from one read of its pointer; the
    folder as case-mcp resolves it: an absolute path is the folder itself, a
    bare id is VHIR_CASES_DIR/<id>. (None, None) when no case is active."""
    from opensearch_mcp.paths import vhir_dir

    pointer = vhir_dir() / "active_case"
    raw = pointer.read_text().strip() if pointer.exists() else ""
    if not raw:
        return None, None
    name = Path(raw).name
    if os.path.isabs(raw):
        return name, Path(raw)
    return name, Path(os.environ.get("VHIR_CASES_DIR", str(Path.home() / "cases"))) / name


def _audit_case(active) -> dict:
    """audit.log's case for a call's one `_active_case()` read: its entry goes
    into that case, with its id, even if the examiner switches meanwhile."""
    case_id, case_dir = active
    return {"case_id": case_id, "case_dir": str(case_dir)} if case_id else {}


# Hayabusa's CSV abbreviates Level: crit, high, med, low, info, and emer on a
# configured critical system. With -b (--disable-abbreviations) they're in full.
_HAYABUSA_TOP_QUERY = "Level:(emer OR crit OR critical OR high)"

# Zero Hayabusa alerts because the engine isn't there, not because nothing matched.
_HAYABUSA_ABSENT = (
    "Hayabusa not installed: evtx ingests ran no detections, so 0 alerts is not "
    "a finding. Install it with `vhir setup hayabusa` (the current Hayabusa "
    "release; the current SIFT release doesn't include it), then re-run the evtx "
    "ingest."
)


@server.tool()
def idx_list_detections(
    severity: str = "",
    detector_type: str = "",
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """Security Analytics findings; where those are unavailable (OpenSearch 3.5),
    the Hayabusa alert count and an idx_search call for high and critical ones.

    Args:
        severity: Filter by severity (critical, high, medium, low).
                  Empty = all severities.
        detector_type: Filter by detector type (windows, linux, dns, etc.).
                  Empty = all detectors.
        limit: Max results (default 50).
        offset: Starting position for pagination (default 0).
    """
    limit = min(limit, 500)
    client = _get_os()
    active, res = _call_case()
    hb_index = _hayabusa_index(active, client=client) if active else ""

    # Fetch more than requested when filtering by severity (API doesn't support it)
    fetch_size = limit * 3 if severity else limit
    params: dict = {
        "size": fetch_size,
        "startIndex": offset,
        "sortOrder": "desc",
    }
    if detector_type:
        params["detectorType"] = detector_type

    try:
        response = _os_call(
            client.transport.perform_request,
            "GET",
            "/_plugins/_security_analytics/findings/_search",
            params=params,
        )
    except (RuntimeError, ValueError, Exception) as e:
        if "security_analytics" in str(e).lower() or "400" in str(e) or "404" in str(e):
            resp = {"error": "Security Analytics plugin not available", "findings": []}
            # Still suggest Hayabusa when SA is unavailable
            try:
                hb_count = client.count(index=hb_index)["count"] if hb_index else 0
                if hb_count:
                    resp["suggestion"] = (
                        f"Sigma detectors unavailable. {hb_count:,} Hayabusa alerts available. "
                        f"Query: {_hayabusa_query(_HAYABUSA_TOP_QUERY, hb_index, active, client)}"
                    )
                else:
                    resp["suggestion"] = "Sigma detectors unavailable on OpenSearch 3.5. " + (
                        _HAYABUSA_ABSENT
                        if shutil.which("hayabusa") is None
                        else "Hayabusa runs during evtx ingest if installed."
                    )
            except Exception:
                resp["suggestion"] = (
                    "Sigma detectors unavailable. Check Hayabusa: "
                    f"{_hayabusa_query('Level:*', hb_index, active, client)}"
                )
            return _logged_query(  # the normal answer on OpenSearch 3.5: recorded too
                resp,
                res,
                tool="idx_list_detections",
                params={"severity": severity, "detector_type": detector_type,
                        "limit": limit, "offset": offset},
                result_summary="Security Analytics plugin not available",
            )  # fmt: skip
        raise

    sev_filter = severity.lower() if severity else ""
    findings = []
    related: list[dict] = []  # each finding's documents, for its audit entry
    for finding in response.get("findings", []):
        rules = []
        for q in finding.get("queries", []):
            rules.append(
                {
                    "name": q.get("name"),
                    "tags": q.get("tags", []),
                }
            )

        # Python-side severity filter — API doesn't support severity param
        if sev_filter and rules:
            if not any(sev_filter in t.lower() for r in rules for t in r.get("tags", [])):
                continue

        findings.append(
            {
                "id": finding.get("id"),
                "timestamp": finding.get("timestamp"),
                "index": finding.get("index"),
                "rules": rules,
                "matched_docs": len(finding.get("related_doc_ids", [])),
            }
        )
        doc_ids = list(finding.get("related_doc_ids") or [])
        related.append({"id": finding.get("id"), "index": finding.get("index"),
                        "related_doc_ids": doc_ids})  # fmt: skip

        if len(findings) >= limit:
            break

    # Suggest Hayabusa when Sigma returns empty
    hayabusa_hint = ""
    if not findings:
        try:
            hb_count = client.count(index=hb_index)["count"] if hb_index else 0
            if hb_count:
                hayabusa_hint = (
                    f"No Sigma detections. {hb_count:,} Hayabusa alerts available. "
                    f"Query: {_hayabusa_query(_HAYABUSA_TOP_QUERY, hb_index, active, client)}"
                )
            else:
                hayabusa_hint = "No Sigma detections (disabled on OpenSearch 3.5). " + (
                    _HAYABUSA_ABSENT
                    if shutil.which("hayabusa") is None
                    else "Hayabusa runs during evtx ingest if installed."
                )
        except Exception:
            hayabusa_hint = "No Sigma detections."

    resp = {
        "findings": findings,
        "total": response.get("total_findings", 0),
        "returned": len(findings),
        "offset": offset,
    }
    if hayabusa_hint:
        resp["suggestion"] = hayabusa_hint
    return _logged_query(
        resp,
        res,
        tool="idx_list_detections",
        items="findings",
        offset=None if severity else offset,  # filtered here: no next offset in the API's terms
        params={
            "severity": severity,
            "detector_type": detector_type,
            "limit": limit,
            "offset": offset,
        },
        records=lambda kept: {"result_findings": related[:kept],  # the findings returned
                              **_related_doc_params(client, related[:kept])},
        result_summary=f"{len(findings)} findings",
    )  # fmt: skip


@server.tool()
def idx_host_inventory(
    case_id: str = "", offset: int = 0, limit: int = 50, machine: str = ""
) -> dict:
    """The case's machines as the examiner and the evidence have named them,
    for reading only: each machine (host.id) with its state, the raw names
    its records carry (host.name) with their evidence and flags, the units
    (evidence sources) they came from and its document count; the names no
    machine holds yet; your suggestions (case_host_fix); and the ingest runs
    awaiting host confirmation (they write nothing until the examiner
    confirms their hosts in the portal's Hosts tab). Changes nothing: the
    examiner confirms, names and merges machines.

    These lists are paged by offset and limit and carry their total: the
    machines, the names without a machine, the suggestions, and each waiting
    run's units, its count per unit and its held names (each run also counts
    its held names by reason). A machine's row lists its names from the
    first, as many as fit a quarter of the reply limit, and names_total;
    when names are left out, its names_note gives the call that lists them:
    `machine` set to the machine's id pages its names by offset and limit. A
    name shows its first 5 evidence items and their total.

    Args:
        case_id: The case (default: the active case).
        offset: The first item of each list to return, in its order (default
            0); with machine, the first of its names.
        limit: Items of each list per page (default 50, max 200); with
            machine, names per page.
        machine: A machine's id, as its row gives it: that machine alone, its
            names paged by offset and limit (default: every machine).
    """
    from sift_common import host_gate
    from sift_common import host_identity as hi

    active, res = _call_case(case_id)
    case_dir = _scan_case_dir(case_id or active, res)
    if case_dir is None:
        return {"error": "No case: give case_id, or activate a case first."}
    try:
        state = hi.load(case_dir)
        op = hi.unfinished_op(case_dir)
    except hi.HostLogError as e:
        return {"error": f"host logs unreadable: {e}"}
    offset, limit = max(0, int(offset)), max(1, min(int(limit), 200))
    if machine and machine not in state.machines:
        return {"error": f'No machine "{machine}" in the case: give a machine\'s id as '
                         "idx_host_inventory lists it."}  # fmt: skip
    machines = sorted(state.machines.values(), key=lambda m: (hi.spelling(m.canonical), m.id))
    page = [state.machines[machine]] if machine else machines[offset : offset + limit]

    def name(p) -> dict:
        info = state.names.get(p) or {}
        evidence = list(info.get("evidence") or [])
        return {"unit": p[0], "raw": p[1], "evidence": evidence[:_INVENTORY_EVIDENCE],
                "evidence_total": len(evidence),
                "origins": list(info.get("origins") or []),
                "flags": list(state.pair_flags.get(p) or [])}  # fmt: skip

    from opensearch_mcp.write_context import case_identity

    ingested: dict = {}
    try:
        c12 = case_identity(case_dir)[0]
    except Exception as e:
        docs, docs_note = None, f"document counts unavailable: the case's identity: {e}"
    else:
        docs, docs_note = _docs_per_key(c12, [k for m in page for k in m.keys], ingested)
    cid = _case_id_of(case_dir)
    host = {"host_note": f"host operation {op.get('id', '?')} is {op.get('state')}"} if op else {}
    counted = {"docs_note": docs_note} if docs_note else {}

    def row(m, said: dict) -> dict:  # a machine's row, `said` its names' fields
        return {"host.id": m.canonical, "id": m.id, "state": m.state, "flags": list(m.flags),
                "former_names": list(m.former), **said,
                "units": sorted({p[0] for p in m.pairs}),
                "docs": None if docs is None else sum(docs.get(k, 0) for k in m.keys)}  # fmt: skip

    if machine:  # that machine alone, its names paged
        (m,) = page
        named = [name(p) for p in m.pairs[offset : offset + limit]]

        def names(n: int) -> dict:  # its page of names n long
            units = sorted({x["unit"] for x in named[:n]})
            return {"case_id": cid, "machine": row(m, {}), "names_total": len(m.pairs),
                    "offset": offset, "limit": limit, "names": named[:n],
                    "units": {u: state.units.get(u) or {} for u in units},
                    **host, **counted}  # fmt: skip

        return _logged_query(
            {},
            res,
            tool="idx_host_inventory",
            params={"case_id": cid, "machine": m.id, "offset": offset, "limit": limit,
                    **_ingest_params(ingested)},
            result_summary=f"machine {m.id}: {len(m.pairs)} names, {len(named)} listed",
            offset=offset,
            pages=(names, len(named), lambda n: f"{min(n, len(named)) or 'none'} of "
                   f"{len(m.pairs)} names of machine {m.id}"
                   f"{f' from offset {offset}' if offset else ''}"),
        )  # fmt: skip

    again = f', case_id="{case_id}"' if case_id else ""

    def listed(m) -> dict:  # its names that fit a quarter of the reply limit; the call for more
        every = [name(p) for p in m.pairs]
        k = _names_fit(every)
        call = f'idx_host_inventory(machine="{m.id}"{again}, offset={k})'
        more = {"names_note": f"{len(every) - k} more names not shown: {call}"}
        return row(m, {"names": every[:k], "names_total": len(every),
                       **(more if k < len(every) else {})})  # fmt: skip

    rows = [listed(m) for m in page]
    unbound = [p for p in state.names if p not in state.bindings]
    waits = []
    for run, run_units in sorted(state.waits.items()):
        if run in state.cancelled:
            continue
        held = host_gate.unresolved(state, run_units)
        if held:
            waits.append((run, list(run_units), held))
    states: dict[str, int] = {}
    for m in machines:
        states[m.state] = states.get(m.state, 0) + 1

    def inventory(n: int) -> dict:  # each list's page n items long
        shown = page[:n]
        units = sorted({p[0] for m in shown for p in m.pairs})
        return {
            "case_id": cid,
            "machines_total": len(machines),
            "machines_by_state": states,
            "offset": offset,
            "limit": limit,
            "machines": rows[:n],
            "units": {u: state.units.get(u) or {} for u in units},
            "names_without_machine_total": len(unbound),
            "names_without_machine": [name(p) for p in unbound[offset : offset + n]],
            "suggestions_total": len(state.suggestions),
            "suggestions": list(state.suggestions)[offset : offset + n],
            "awaiting_host_confirmation": [_held_page(*w, offset, n) for w in waits],
            **host,
            **counted,
        }

    return _logged_query(
        {},
        res,
        tool="idx_host_inventory",
        entry_ids={"awaiting_host_confirmation": frozenset({"run_id"})},  # the run to confirm
        params={"case_id": cid, "offset": offset, "limit": limit,
                **_ingest_params(ingested)},
        result_summary=f"{len(machines)} machines, {len(page)} listed",
        offset=offset,
        pages=(inventory, limit, lambda n: f"{min(n, len(page)) or 'none'} of {len(machines)} "
               f"machines{f' from offset {offset}' if offset else ''}, and up to {n} entries of "
               "each other list"),
    )  # fmt: skip


_INVENTORY_EVIDENCE = 5  # evidence items shown per name; the total is given


def _names_fit(names: list[dict]) -> int:
    """How many of a machine row's names, from the first, fit a quarter of the
    reply limit, read at the call: at least one, so a long name is cut as any
    long value is; the rest are paged by idx_host_inventory's machine."""
    room = REPLY_BYTES // 4
    if _reply_bytes({"names": names}) <= room:
        return len(names)
    low, high = 1, len(names) - 1  # the most that fit is in [low, high], or low
    while low < high:
        mid = (low + high + 1) // 2
        low, high = (mid, high) if _reply_bytes({"names": names[:mid]}) <= room else (low, mid - 1)
    return low


def _held_page(run: str, units: list, held: list[dict], offset: int, limit: int) -> dict:
    """One run awaiting host confirmation, a page long: its totals, its held
    names counted by reason, a row per unit (count, first reason), and
    `limit` of its units, unit rows and held names from `offset`."""
    by_reason: dict[str, int] = {}
    by_unit: dict[str, dict] = {}
    for h in held:
        by_reason[h["reason"]] = by_reason.get(h["reason"], 0) + 1
        row = by_unit.setdefault(h["unit"], {"unit": h["unit"], "count": 0,
                                             "first_reason": h["reason"]})  # fmt: skip
        row["count"] += 1
    rows = list(by_unit.values())
    return {
        "run_id": run,
        "units_total": len(units),
        "units": units[offset : offset + limit],
        "unresolved_total": len(held),
        "unresolved_by_reason": by_reason,
        "unresolved_units_total": len(rows),
        "unresolved_by_unit": rows[offset : offset + limit],
        "unresolved": held[offset : offset + limit],
    }


def _docs_per_key(c12, keys: list[str], ingested: dict | None = None) -> tuple[dict | None, str]:
    """(documents per machine key in the case's indices, a note): None and why
    when the cluster can't be asked; the counts and a note when they're
    incomplete (timed out, or shards that didn't answer). `ingested` gets the
    response, for the ingests the counted records came from."""
    if not keys:
        return {}, ""
    try:
        resp = _get_os().search(
            index=f"case-{c12}-*",
            body={"size": 0, "query": {"terms": {"vhir.host_key": keys}},
                  "aggs": {"k": {"terms": {"field": "vhir.host_key", "size": len(keys)}},
                           **_ingest_aggs()}},
            allow_no_indices=True, ignore_unavailable=True,
        )  # fmt: skip
    except Exception:
        return None, "document counts unavailable: the cluster didn't answer"
    if ingested is not None:
        ingested.update(resp)
    if _searched_nothing(resp):
        return {}, "no open index of the case: no documents counted"
    counts = {b["key"]: b["doc_count"] for b in resp["aggregations"]["k"]["buckets"]}
    failed = int((resp.get("_shards") or {}).get("failed") or 0)
    if resp.get("timed_out") or failed:
        why = "the count timed out" if resp.get("timed_out") else f"{failed} shard(s) failed"
        return counts, f"document counts incomplete: {why}; they may be low"
    return counts, ""


def _case_id_of(case_dir) -> str:
    """The case's id as its CASE.yaml gives it, else its folder's name."""
    import yaml

    try:
        meta = yaml.safe_load((case_dir / "CASE.yaml").read_text(encoding="utf-8")) or {}
    except Exception:
        meta = {}
    cid = meta.get("case_id") if isinstance(meta, dict) else None
    return str(cid) if cid else case_dir.name


@server.tool()
def case_host_fix(raw: str, new_canonical: str) -> dict:
    """Suggest that a host name belongs to another machine. Records the
    suggestion for the examiner and changes no document: host.id values
    change only when the examiner renames, merges or splits machines in the
    portal's Hosts tab.

    Args:
        raw: The host name as found in the evidence (host.name).
        new_canonical: The machine (host.id) you think it belongs to.
    """
    from opensearch_mcp.host_dictionary import InvalidHostnameValue

    try:
        return _case_host_fix_impl(raw, new_canonical)
    except InvalidHostnameValue as e:
        return {
            "status": "rejected",
            "error": f"InvalidHostnameValue: {e}",
            "raw": raw,
            "new_canonical": new_canonical,
            "dict_saved": False,
            "isError": True,
        }
    except Exception as e:
        # Last-resort envelope — any unexpected exception still returns
        # a structured response with isError: True rather than bubbling
        # to FastMCP as a generic ToolError.
        return {
            "status": "error",
            "error": f"{type(e).__name__}: {e}",
            "raw": raw,
            "new_canonical": new_canonical,
            "isError": True,
        }


def _case_host_fix_impl(raw: str, new_canonical: str) -> dict:
    """Record the suggestion; change nothing else."""
    from sift_common import host_identity

    from opensearch_mcp.case_scope import CaseScopeError, scope_of
    from opensearch_mcp.host_dictionary import _validate_hostname_for_storage

    _validate_hostname_for_storage(raw, "case_host_fix raw")
    _validate_hostname_for_storage(new_canonical, "case_host_fix new_canonical")
    try:
        scope = scope_of(_get_active_case() or "")
    except CaseScopeError as e:
        return {"error": str(e)}
    host_identity.append_observations(
        scope.case_dir,
        [
            {
                "kind": "suggestion",
                "origin": "ai",
                "tool": "case_host_fix",
                "raw": raw,
                "canonical": new_canonical,
            }
        ],
    )
    aid = audit.log(
        tool="case_host_fix",
        params={"raw": raw, "new_canonical": new_canonical},
        result_summary="suggestion recorded; no document or host decision changed",
    )
    resp = {
        "status": "suggested",
        "raw": raw,
        "new_canonical": new_canonical,
        "docs_updated": 0,
        "message": (
            f"Recorded for the examiner: host name {raw!r} may belong to {new_canonical!r}. "
            "Nothing was changed. Only the examiner confirms, renames, merges or splits "
            "machines, in the portal's Hosts tab: ask them to review it there."
        ),
    }
    if aid:
        resp["audit_id"] = aid
    return resp


# Last, after every tool registers: an argument a tool doesn't declare is
# refused by name instead of silently dropped
close_tool_arguments(server)
show_tool_replies(server)  # a name holding a byte that isn't UTF-8 is shown


def main():
    """Run the MCP server."""
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
