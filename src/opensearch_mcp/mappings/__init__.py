"""Index template + ingest pipeline install helpers.

Currently focused on the winlog Data normalization pipeline.
Exposed from here rather than from server.py so the installer is
importable without pulling the MCP server module (useful for CLI
paths and tests).
"""

from __future__ import annotations

import copy
import fnmatch
import json
import logging
import sys
import threading
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_MAPPINGS_DIR = Path(__file__).resolve().parent
_PIPELINE_FILE = _MAPPINGS_DIR / "winlog_data_normalize_v1.json"
_EVTX_TEMPLATE_FILE = _MAPPINGS_DIR / "evtx_ecs_template.json"

# Component templates composed into composable templates via `composed_of`.
# Must be PUT before any composable template that references them —
# OpenSearch rejects composable PUT if referenced components don't yet
# exist. See install_component_templates() below.
_COMPONENT_TEMPLATES_REGISTRY: list[tuple[str, str]] = [
    ("vhir-json-type-stability", "json_type_stability.json"),
]

_PIPELINE_ID = "winlog_data_normalize_v1"
# Canonical evtx template name. scripts/setup-opensearch.sh uses the
# same name. Earlier versions installed under "vhir-evtx"; that legacy
# name is DELETEd in ensure_winlog_pipeline so upgraded clusters don't
# retain two templates matching case-*-evtx-* at identical priority
# (undefined-winner bug).
_TEMPLATE_NAME = "vhir-evtx-ecs"
_LEGACY_TEMPLATE_NAME = "vhir-evtx"
_TEMPLATE_PATTERN = "case-*-evtx-*"
_TEMPLATE_PRIORITY = 100

# Non-evtx templates. evtx is handled by ensure_winlog_pipeline because
# it requires the winlog pipeline to be PUT first + collision-checked +
# validate-before-PUT against the pipeline script. The templates below
# are plain mapping installs with no such dependency.
#
# Names match scripts/setup-opensearch.sh — keep in sync. setup-opensearch.sh
# runs once at deployment time; without install_all_templates() running on
# every MCP startup/ingest, edits to these JSON files on disk never reach
# upgraded deployments (confirmed by Test agent 2026-04-21: delimited/json/
# vol3 template edits were dead code without this installer).
_TEMPLATES_REGISTRY: list[tuple[str, str]] = [
    ("vhir-csv", "csv_template.json"),
    ("vhir-prefetch", "prefetch_template.json"),
    ("vhir-plaso", "plaso_template.json"),
    ("vhir-srum", "srum_template.json"),
    ("vhir-transcripts", "transcripts_template.json"),
    ("vhir-w3c", "w3c_template.json"),
    ("vhir-defender", "defender_template.json"),
    ("vhir-tasks", "tasks_template.json"),
    ("vhir-wer", "wer_template.json"),
    ("vhir-ssh", "ssh_template.json"),
    ("vhir-vol3", "vol3_template.json"),
    ("vhir-json", "json_template.json"),
    ("vhir-delimited", "delimited_template.json"),
    ("vhir-accesslog", "accesslog_template.json"),
    ("vhir-hayabusa", "hayabusa_template.json"),
]
# What each template governs, as its file says (a test keeps them equal), so
# the template an index gets is decided without reading every file: one whose
# file is missing or doesn't parse refuses its own indices and no others.
_TEMPLATE_PATTERNS: dict[str, tuple[int, tuple[str, ...]]] = {
    "vhir-csv": (
        10,
        (
            "case-*-amcache-*",
            "case-*-shimcache-*",
            "case-*-mft-*",
            "case-*-usn-*",
            "case-*-registry-*",
            "case-*-shellbags-*",
            "case-*-jumplists-*",
            "case-*-lnk-*",
            "case-*-recyclebin-*",
            "case-*-timeline-*",
            "case-*-srum-*",
        ),
    ),
    "vhir-prefetch": (20, ("case-*-prefetch-*",)),
    "vhir-plaso": (29, ("case-*-plaso-*",)),
    "vhir-srum": (21, ("case-*-srum-*",)),
    "vhir-transcripts": (22, ("case-*-transcripts-*",)),
    "vhir-w3c": (
        23,
        (
            "case-*-iis-*",
            "case-*-httperr-*",
            "case-*-firewall-*",
        ),
    ),
    "vhir-defender": (24, ("case-*-defender-*",)),
    "vhir-tasks": (25, ("case-*-tasks-*",)),
    "vhir-wer": (26, ("case-*-wer-*",)),
    "vhir-ssh": (27, ("case-*-ssh-*",)),
    "vhir-vol3": (15, ("case-*-vol-*",)),
    "vhir-json": (12, ("case-*-json-*",)),
    "vhir-delimited": (
        11,
        (
            "case-*-delim-*",
            "case-*-zeek-*",
            "case-*-bodyfile-*",
        ),
    ),
    "vhir-accesslog": (28, ("case-*-accesslog-*",)),
    "vhir-hayabusa": (18, ("case-*-hayabusa-*",)),
}


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text())


# Every case index records which machine and evidence unit each document
# belongs to. Added to every template, so no index can map them otherwise.
HOST_KEY_FIELDS: dict[str, dict] = {
    "vhir.host_key": {"type": "keyword"},
    "vhir.unit": {"type": "keyword"},
    "vhir.prev_ids": {"type": "keyword"},
    "vhir.rid": {"type": "keyword", "index": False},
    # the registered evidence a record's run was given, and the record's hash
    "vhir.original.path": {"type": "keyword"},
    "vhir.original.sha256": {"type": "keyword"},
    "vhir.content_hash": {"type": "keyword"},
}


def with_host_key_fields(body: dict) -> dict:
    """`body` (an index template) with the machine and unit fields mapped."""
    props = body.setdefault("template", {}).setdefault("mappings", {}).setdefault("properties", {})
    props.update(HOST_KEY_FIELDS)
    return body


def _declared_fields(props: dict, prefix: str = ""):
    """Every field `props` declares, by dotted path, with its multi-fields;
    `index: false` ones too, as an unfielded `*` query finds their values."""
    for name, m in props.items():
        if isinstance(m.get("properties"), dict):
            yield from _declared_fields(m["properties"], f"{prefix}{name}.")
            continue
        yield prefix + name
        yield from (f"{prefix}{name}.{sub}" for sub in m.get("fields") or {})


def with_default_field(body: dict) -> dict:
    """`body` (the evtx template) with the fields an unfielded query term
    searches: every field it declares. Its rules copy each event-data value
    into one of them, winlog.event_data_all (a date also into
    winlog.event_data_dates_all, read as a date), so the list doesn't grow with
    an index's event-data names (OpenSearch's default, every field, fails past
    1024 of them)."""
    tpl = body["template"]
    fields = _declared_fields(tpl["mappings"]["properties"])
    tpl["settings"]["index.query.default_field"] = list(fields)
    return body


def template_type_tokens() -> frozenset[str]:
    """The artifact type of every shipped template pattern (`case-*-<type>-*`),
    from the pattern table (a test keeps it equal to the files), so a template
    file that is missing, unreadable or doesn't parse can't change an index name."""
    tokens = set()
    for pattern in [_TEMPLATE_PATTERN] + [p for _, ps in _TEMPLATE_PATTERNS.values() for p in ps]:
        parts = pattern.split("-")
        if len(parts) == 4 and parts[0] == "case" and parts[1] == "*" and parts[3] == "*":
            tokens.add(parts[2])
    return frozenset(tokens)


def csv_date_fields() -> frozenset[str]:
    """The fields the csv template maps as dates."""
    props = _load_json(_MAPPINGS_DIR / "csv_template.json")["template"]["mappings"]["properties"]
    return frozenset(f for f, p in props.items() if p.get("type") == "date")


def _governing_file(index: str) -> Path | None:
    """The shipped file of the template that governs `index`; None if none."""
    name = governing_template(index)
    if name == _TEMPLATE_NAME:
        return _EVTX_TEMPLATE_FILE
    file = dict(_TEMPLATES_REGISTRY).get(name or "")
    return _MAPPINGS_DIR / file if file else None


def _stale(got: dict, index: str, why: list | None = None) -> list[str] | None:
    """The date fields that `index`'s governing template declares with a
    format and that its properties `got` map as dates without that format.
    An index mapped as its own template gives has none, whatever another
    template declares for a field of the same name. None when that template's
    file can't be read or doesn't parse, and why in `why` when given: it
    refuses its own indices and no others."""
    file = _governing_file(index)
    if file is None:
        return []
    want = {}
    try:
        props = _load_json(file)["template"]["mappings"]["properties"]
        for f in _declared_fields(props):
            p = _prop(props, f)
            if p.get("type") == "date" and p.get("format"):
                want[f] = p["format"]
    except Exception as e:
        if why is not None:
            text = str(e) or type(e).__name__
            why.append(f"its template file {file.name} can't be read: {text}")
        return None
    at = {f: _prop(got, f) for f in want}
    return sorted(
        f for f, fmt in want.items() if at[f].get("type") == "date" and at[f].get("format") != fmt
    )


def _prop(got: dict, field: str) -> dict:
    """The dotted `field`'s mapping in properties `got`: through its parents'
    properties, as get_mapping returns it, or under one flat key; {} if none."""
    m = got.get(field) or _field_at({"properties": got}, field)
    return m if isinstance(m, dict) else {}


# What a date mapped without ignore_malformed, and with another format than
# the template's, does to a record whose value only the template's format reads
REJECTED = "format differs: records with a value in the new format are rejected by this index"


def _rejecting(got: dict, fields) -> bool:
    """Whether any of `fields` is mapped without ignore_malformed (see REJECTED)."""
    return any(_prop(got, f).get("ignore_malformed") is not True for f in fields)


def stale_date_fields(
    client, index: str, why: list | None = None, rejecting: list | None = None
) -> list[str] | None:
    """The date fields `index`'s governing template declares with a format (for
    an EZ-tool index, the csv template's: the EZ tools' date columns) that
    `index` maps as dates without it: an index made before the template
    declared that format, whose dates go unparsed until it is rebuilt from the
    template. None when the mapping or that template's file can't be read, and
    why in `why` when given. `rejecting` gets True when one is _rejecting."""
    try:
        got = client.indices.get_mapping(index=index)[index]["mappings"].get("properties", {})
    except Exception as e:
        if why is not None:
            why.append(str(e) or type(e).__name__)
        return None
    stale = _stale(got, index, why)
    if stale is None:
        return None
    if rejecting is not None and _rejecting(got, stale):
        rejecting.append(True)
    return stale


def stale_date_indices(
    client, scope: str, fields, rejecting: set | None = None
) -> dict[str, list[str]]:
    """The indices of `scope` (a name or pattern) that map any of `fields` as
    stale_date_fields says, each with those fields; {} when none, or when the
    mappings can't be read (a query's hint never fails the query). An index
    whose template's file can't be read is left out, and no other. `rejecting`
    gets each index whose fields are _rejecting."""
    try:
        mappings = client.indices.get_mapping(index=scope)
        got = {i: m["mappings"].get("properties", {}) for i, m in mappings.items()}
    except Exception:
        return {}
    stale = {
        i: [f for f in _stale(props, i) or () if f in fields] for i, props in sorted(got.items())
    }
    stale = {i: fs for i, fs in stale.items() if fs}
    if rejecting is not None:
        rejecting.update(i for i, fs in stale.items() if _rejecting(got[i], fs))
    return stale


def install_component_templates(client, limit=dict, mark_cut=False) -> dict[str, Any]:
    """Idempotent install of shared component templates.

    Component templates (vhir-json-type-stability today) are composed
    into composable index templates via `composed_of`. They must exist
    on the cluster BEFORE any composable template PUT that references
    them — OpenSearch rejects the composable otherwise. This function
    runs first from install_all_templates(). `limit()` and `mark_cut` as
    put_stamp_fields'.

    Returns same shape as install_all_templates.
    """
    results: dict[str, Any] = {"installed": [], "failed": [], "skipped": []}
    limited = _Limited(limit)
    for comp_name, filename in _COMPONENT_TEMPLATES_REGISTRY:
        path = _MAPPINGS_DIR / filename
        if not path.exists():
            results["skipped"].append(comp_name)
            continue
        try:
            body = _load_json(path)
            client.cluster.put_component_template(name=comp_name, body=body, **limited())
            results["installed"].append(comp_name)
        except Exception as e:
            logger.warning("install_component_templates: %s failed: %s", comp_name, e)
            results["failed"].append(limited.failed(comp_name, e, mark_cut, key="template"))
    return results


# The stamp's own fields: what an index made before they were mapped lacks
STAMP_FIELDS = ("vhir.original.path", "vhir.original.sha256", "vhir.content_hash")


class _OneLimit:
    """One install's limit, shared by every step of it in order (the server's, for a
    tool call with a time limit): once the limit cut a request, or left too little to
    start one, no later request starts; each raises the time limit's "not started"."""

    def __init__(self, limit):
        self.limit, self.cut = limit, False

    def __call__(self) -> dict:
        if self.cut:
            from opensearch_mcp import triage_remote as tr

            raise tr._TimeLimit(tr._NOT_STARTED)
        return self.limit()


class _Limited:
    """A step's `limit()`, keeping the deadline of the request it last limited
    (None when it gave none, or raised), so a failure can be told apart as the
    time limit's."""

    def __init__(self, limit):
        self.limit, self.by = limit, None

    def __call__(self) -> dict:
        self.by = None
        got = self.limit()
        self.by = getattr(got.get("request_timeout"), "by", None)
        return got

    def failed(self, index: str, e: Exception, mark_cut: bool, key: str = "index") -> dict:
        """The step's failed entry: its index (or `key`'s name) and error. With
        `mark_cut`, a timeout, or a connection the time limit kept from opening (the
        client marks it time_limit_cut), is also marked to be tried again, and one the
        time limit cut carries that cut's text, and stops the install's later steps."""
        entry = {key: index, "error": str(e)}
        if mark_cut:
            from opensearchpy.exceptions import ConnectionTimeout

            from opensearch_mcp import triage_remote as tr
            from opensearch_mcp.client import cut_by_time_limit

            marked = cut_by_time_limit(e)  # the client's: the limit ended it
            if marked or isinstance(e, (TimeoutError, ConnectionTimeout)):
                entry["again"] = True
                cut = tr._cut(self.by, e)
                if cut:
                    entry["cut"] = cut
                    if isinstance(self.limit, _OneLimit):
                        self.limit.cut = True
        return entry


def _mapped_as(index_fields, field: str, wanted: dict) -> bool:
    """Whether an index's get_field_mapping entry maps `field` with `wanted`'s type:
    present as text (or any other type) is not mapped as wanted."""
    found = (((index_fields or {}).get("mappings") or {}).get(field) or {}).get("mapping") or {}
    leaf = found.get(field.rsplit(".", 1)[-1]) or {}
    return isinstance(leaf, dict) and leaf.get("type") == wanted.get("type")


def put_stamp_fields(
    client, audit=None, indices: str = "", props=None, limit=dict, mark_cut=False, lacking=False
) -> dict[str, Any]:
    """Map the stamp's fields `keyword` on the open indices of one case,
    `indices` (`case-<c12>-*`, the run's; none when ""), one put_mapping each
    (one index's conflict doesn't stop the others), recorded as one step when
    `audit` is given. `props` maps other fields instead. `limit()` gives each
    request's own limit; one it raises for isn't sent, and fails with its reason.
    `mark_cut` marks a timed-out index to be tried again, and names the time
    limit's cut (_Limited.failed); the server's install sets it when given a limit.
    `lacking`: first read which indices map every field already with its type
    (`present`), and map only the others (one that has it as another type, such as
    text, is sent the mapping too, and the cluster refuses it, naming the conflict);
    `listed`, the indices found (both kept only with `lacking`,
    so the install's reply is as before). With `lacking`, `unconfirmed`
    says why no index could be confirmed when the listing failed, named none, or the
    read failed: then none is mapped."""
    results: dict[str, Any] = {"patched": [], "failed": []}
    if lacking:
        results.update(listed=[], present=[])
    if not indices:
        return results
    props = props or {f: HOST_KEY_FIELDS[f] for f in STAMP_FIELDS}
    limited = _Limited(limit)
    try:
        rows = client.cat.indices(index=indices, h="index", format="json",
                                  expand_wildcards="open", **limited())  # fmt: skip
    except Exception as e:
        results["failed"].append(limited.failed(indices, e, mark_cut))
        rows = None
    names = [r.get("index") for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    listed, present = sorted(n for n in names if n), []
    if lacking and not listed:
        results["unconfirmed"] = (
            "the run couldn't list the case's indices"
            if rows is None
            else "the case's index listing named no index"
        )
    if lacking and listed:
        try:
            got = client.indices.get_field_mapping(index=indices, fields=",".join(props),
                                                   **limited())  # fmt: skip
        except Exception as e:
            logger.warning("put_stamp_fields: reading %s's fields failed: %s", indices, e)
            results["failed"].append(limited.failed(indices, e, mark_cut))
            results["unconfirmed"] = (
                f"the run couldn't read which of the case's indices have the field mapped ({e})"
            )
            got = None
        if isinstance(got, dict):
            present = [
                n for n in listed
                if all(_mapped_as(got.get(n), f, props[f]) for f in props)
            ]  # fmt: skip
        results.update(listed=listed, present=present)
    unread = "unconfirmed" in results  # none is mapped: which ones lack it isn't known
    for index in [n for n in listed if n not in present and not unread]:
        try:
            client.indices.put_mapping(index=index, body={"properties": props}, **limited())
            results["patched"].append(index)
        except Exception as e:
            logger.warning("put_stamp_fields: %s failed: %s", index, e)
            results["failed"].append(limited.failed(index, e, mark_cut))
    if audit is not None and (results["patched"] or results["failed"]):
        from opensearch_mcp import ops

        ops.write(
            audit,
            "put_stamp_fields",
            params={"fields": list(STAMP_FIELDS), "indices": results["patched"]},
            summary=f"{len(results['patched'])} case index(es) given the stamp's fields"
            + (f", {len(results['failed'])} failed" if results["failed"] else ""),
            extra={"failed": results["failed"]} if results["failed"] else None,
        )
    return results


_INSTALLED_LOCK = threading.Lock()
_INSTALLED: dict | None = None  # this process's ensure_winlog_pipeline result


def ensure_installed_once(client, audit=None, stamp_indices: str = "") -> dict:
    """ensure_winlog_pipeline, once per process (whatever the cluster already
    holds: an older release's templates are replaced), from the process's
    first write, `stamp_indices` its case's. What wasn't installed is printed
    once."""
    global _INSTALLED
    with _INSTALLED_LOCK:
        if _INSTALLED is None:
            try:
                _INSTALLED = ensure_winlog_pipeline(client, audit, stamp_indices)
            except Exception as e:
                _INSTALLED = {"status": "error", "error": str(e)}
            other = _INSTALLED.get("other_templates") or {}
            failed = (other.get("components") or {}).get("failed", []) + other.get("failed", [])
            bad = [f"{f.get('template')}: {f.get('error')}" for f in failed]
            files = dict(_TEMPLATES_REGISTRY + _COMPONENT_TEMPLATES_REGISTRY)
            skipped = (other.get("components") or {}).get("skipped", []) + other.get("skipped", [])
            bad += [f"{t}: its file {files.get(t)} is missing" for t in skipped]
            if _INSTALLED.get("status") not in ("ok", "partial"):
                bad.append(f"{_TEMPLATE_NAME}: {_INSTALLED.get('error')}")
            if bad:
                print("WARNING: index templates not installed: " + "; ".join(bad),
                      file=sys.stderr)  # fmt: skip
        return _INSTALLED


def template_for(index: str) -> str | None:
    """The shipped non-evtx template OpenSearch would apply to `index`: of
    those whose patterns match, the one of highest priority. None for evtx
    (ensure_winlog_pipeline's) and for an index none matches."""
    best: tuple[int, str] | None = None
    for name, (priority, patterns) in _TEMPLATE_PATTERNS.items():
        if any(fnmatch.fnmatchcase(index, p) for p in patterns):
            if best is None or priority > best[0]:
                best = (priority, name)
    return best[1] if best else None


def governing_template(index: str) -> str | None:
    """The shipped template OpenSearch would apply to `index`: the evtx
    template (priority 100, above every other) for an evtx index, else
    template_for's."""
    if fnmatch.fnmatchcase(index, _TEMPLATE_PATTERN):
        return _TEMPLATE_NAME
    return template_for(index)


def not_installed(result: dict, template: str) -> str:
    """Why `template` isn't on the cluster after the install `result`, or ""
    when it is. The evtx template is installed when the install's status is
    ok or partial, and counts as such where an operator's template governs
    its pattern (the install stopped for it: its indices are written)."""
    if template == _TEMPLATE_NAME:
        if result.get("status") in ("ok", "partial") or result.get("operator_template"):
            return ""
        return str(result.get("error") or "not installed")
    other = result.get("other_templates") or {}
    if template in other.get("skipped", []):
        return f"its file {dict(_TEMPLATES_REGISTRY).get(template)} is missing"
    for f in other.get("failed", []):
        if f.get("template") in (template, "*"):
            return str(f.get("error") or "failed")
    if template not in other.get("installed", []):
        return str(result.get("error") or "not installed")
    return ""


def install_all_templates(
    client, audit=None, stamp_indices: str = "", limit=None
) -> dict[str, Any]:
    """Idempotent install of all non-evtx case-* index templates.

    Installs component templates FIRST (they're referenced by composable
    templates via composed_of), then each composable template in
    _TEMPLATES_REGISTRY. Per-template failures are collected and
    returned; a single failure does NOT abort the remaining installs —
    a typo in one template file should not strand the others.

    Called from ensure_winlog_pipeline, so from the same sites: the server's
    first connection, idx_install_pipelines, and every ingest process's first
    write (ensure_installed_once, from write_context.prepare_index).
    Without this, edits to csv/prefetch/srum/transcripts/w3c/defender/
    tasks/wer/ssh/vol3/json/delimited/accesslog/hayabusa templates on
    disk never reach the cluster after initial setup-opensearch.sh run.

    `limit`, when given (the server's install for a tool call with a time
    limit), is every step's, shared (_OneLimit): the component and index
    template puts, the dynamic-rule repairs, the stamp fields and the case
    indices' catch-up keep each request to it and mark their timeouts
    (`mark_cut`); once it cut one, each later step isn't started and says so.
    With none, every step is as before.

    Returns:
        {
          "installed": [template_name, ...],
          "failed":    [{"template": name, "error": str}, ...],
          "skipped":   [template_name, ...],    # file missing on disk
          "components": {component-install sub-result dict},
          "patched_indices": {patch_flattened_indices sub-result dict},
          "stamp_fields": {put_stamp_fields sub-result dict},
          "case_indices": {patch_case_indices sub-result dict},
        }
    """
    if limit is not None and not isinstance(limit, _OneLimit):
        limit = _OneLimit(limit)
    # with a limit, every step's requests are given what is left of it and mark their timeouts
    limited = {"limit": limit, "mark_cut": True} if limit is not None else {}
    comp_results = install_component_templates(client, **limited)
    template_limit = _Limited(limit or dict)
    results: dict[str, Any] = {
        "installed": [],
        "failed": [],
        "skipped": [],
        "components": comp_results,
    }
    loaded: list[Any] = []
    put: dict[str, dict] = {}  # the templates this install put, by name
    for tpl_name, filename in _TEMPLATES_REGISTRY:
        # one template's whole load and install: whatever goes wrong is that
        # template's failure, and the others are still installed
        loading = True
        try:
            path = _MAPPINGS_DIR / filename
            if not path.exists():
                results["skipped"].append(tpl_name)
                continue
            body = with_host_key_fields(_load_json(path))
            loading = False
            _check_registry(body, filename, *_TEMPLATE_PATTERNS[tpl_name])
            loaded.append(body)
            client.indices.put_index_template(name=tpl_name, body=body, **template_limit())
            results["installed"].append(tpl_name)
            put[tpl_name] = body
        except Exception as e:
            why = f"{filename} couldn't be loaded: {e}" if loading else str(e)
            logger.warning("install_all_templates: %s failed: %s", tpl_name, why)
            if loading:
                results["failed"].append({"template": tpl_name, "error": why})
            else:
                mark = limit is not None
                results["failed"].append(template_limit.failed(tpl_name, e, mark, "template"))
    try:
        patterns = _composing_index_patterns(loaded)
        results["patched_indices"] = patch_flattened_indices(client, patterns, **limited)
    except Exception as e:  # never cost the install its per-template results
        logger.warning("install_all_templates: patching existing indices failed: %s", e)
        results["patched_indices"] = {"patched": [], "failed": [{"index": "*", "error": str(e)}]}
    # the case's indices made before the stamp fields were mapped
    results["stamp_fields"] = put_stamp_fields(client, audit, stamp_indices, **limited)
    # the case's indices made before their template declared a field
    try:
        results["case_indices"] = patch_case_indices(client, audit, put, **limited)
    except Exception as e:  # never cost the install its per-template results
        logger.warning("install_all_templates: catching case indices up failed: %s", e)
        results["case_indices"] = {"patched": {}, "failed": [{"index": "*", "error": str(e)}]}
    return results


def _check_registry(body: dict, filename: str, priority: int, patterns) -> None:
    """Raise when a template file's priority or patterns aren't the ones vhir
    decides an index's template by: it would govern other indices, or none."""
    pats = body.get("index_patterns")
    same = isinstance(pats, list) and sorted(map(str, pats)) == sorted(patterns)
    for field, ok in (("priority", body.get("priority") == priority),
                      ("index_patterns", same)):  # fmt: skip
        if not ok:
            raise ValueError(f"{filename}: its {field} doesn't match what vhir expects")


def _composing_index_patterns(bodies: list[Any]) -> list[str]:
    """Index patterns of the loaded templates that compose a registered
    component. Takes the bodies the install loop already read, so a file that
    does not parse is reported once, as that template's failure."""
    components = {name for name, _ in _COMPONENT_TEMPLATES_REGISTRY}
    return [
        pattern
        for body in bodies
        if isinstance(body, dict) and components & set(body.get("composed_of", []))
        for pattern in body.get("index_patterns", [])
    ]


def patch_flattened_indices(
    client, index_patterns: list[str], limit=dict, mark_cut=False
) -> dict[str, Any]:
    """Replace `dynamic_templates` on existing open indices still carrying a
    `flattened` rule, with the component's current list.

    `flattened` is not an OpenSearch type, so those rules rejected every
    record holding an object or a dotted key. Dynamic templates live in the
    index's own mapping, so installing a fixed component template leaves
    existing indices unchanged; one `put_mapping` per index replaces the list
    on the open index without closing it. Index-level settings are static
    and stay as they were. `limit()` and `mark_cut` as put_stamp_fields'.
    """
    results: dict[str, Any] = {"patched": [], "failed": []}
    if not index_patterns:
        return results
    try:
        component = _load_json(_MAPPINGS_DIR / "json_type_stability.json")
        replacement = component["template"]["mappings"]["dynamic_templates"]
    except Exception as e:
        logger.warning("patch_flattened_indices: component unreadable: %s", e)
        results["failed"].append({"index": ",".join(index_patterns), "error": str(e)})
        return results
    limited = _Limited(limit)
    try:
        current = client.indices.get_mapping(
            index=",".join(index_patterns),
            expand_wildcards="open",
            allow_no_indices=True,
            ignore_unavailable=True,
            filter_path="*.mappings.dynamic_templates",
            **limited(),
        )
    except Exception as e:
        logger.warning("patch_flattened_indices: reading mappings failed: %s", e)
        results["failed"].append(limited.failed(",".join(index_patterns), e, mark_cut))
        return results
    if not isinstance(current, dict):
        return results
    for index, body in current.items():
        rules = body.get("mappings", {}).get("dynamic_templates", [])
        if not any(
            rule.get("mapping", {}).get("type") == "flattened"
            for entry in rules
            for rule in entry.values()
        ):
            continue
        try:
            client.indices.put_mapping(
                index=index, body={"dynamic_templates": replacement}, **limited()
            )
            results["patched"].append(index)
        except Exception as e:
            logger.warning("patch_flattened_indices: %s failed: %s", index, e)
            results["failed"].append(limited.failed(index, e, mark_cut))
    return results


_EVENT_DATA = "winlog.event_data"
_EVTX_RULE = "winlog_event_data_strings"
_DATES_RULE = "winlog_event_data_dates"
_UD_RULE = "winlog_user_data_strings"
# the SACL companions' own rules and the raw tokens' rule (D1: no copy_to),
# first so a companion or a raw token never falls to the event-data catch-all
_SACL_RULES = (
    "winlog_event_data_new_sacl_descriptions",
    "winlog_event_data_old_sacl_descriptions",
    "winlog_event_data_token_raw",
)


def _evtx_limits() -> tuple[dict[str, int], int]:
    """The evtx template's event-data keyword limits: each explicit
    property's ({dotted path: limit}) and the dynamic rule's."""
    m = _load_json(_EVTX_TEMPLATE_FILE)["template"]["mappings"]
    explicit = {
        path: body["ignore_above"]
        for path, body in m.get("properties", {}).items()
        if path.startswith(_EVENT_DATA + ".")
        and body.get("type") == "keyword"
        and "ignore_above" in body
    }
    entry = next(e for e in m["dynamic_templates"] if _EVTX_RULE in e)
    return explicit, entry[_EVTX_RULE]["mapping"]["ignore_above"]


_SID = "identifier"  # winlog.user.identifier, the header SID


def _event_data(mapping: dict, child: str = "event_data") -> dict:
    """The `winlog.event_data` (or `winlog.<child>`) properties of an index's
    mapping."""
    for key in ("winlog", child):
        mapping = mapping.get("properties", {}).get(key, {})
        if not isinstance(mapping, dict):
            return {}
    props = mapping.get("properties", {})
    return props if isinstance(props, dict) else {}


def _low_event_data(
    props: dict, prefix: str, explicit: dict[str, int], rule: int
) -> tuple[dict[str, int], dict]:
    """The keyword fields under `prefix` whose `ignore_above` is below the
    template's limit for their path (its explicit property, else the rule):
    ({dotted path: current limit}, the put_mapping properties raising them).
    A field without a limit, or of another type, is left as it is."""
    low: dict[str, int] = {}
    body: dict[str, Any] = {}
    for name, m in props.items():
        if not isinstance(m, dict):
            continue
        path = f"{prefix}.{name}"
        limit = m.get("ignore_above")
        want = explicit.get(path, rule)
        if m.get("type") == "keyword" and isinstance(limit, int) and limit < want:
            low[path] = limit
            body[name] = {**m, "ignore_above": want}
        if isinstance(m.get("properties"), dict):
            sub_low, sub_body = _low_event_data(m["properties"], path, explicit, rule)
            low.update(sub_low)
            if sub_body:
                body[name] = {"properties": sub_body}
    return low, body


def _mapped(mapping: dict, field: str) -> bool:
    """Whether an index's mapping maps the dotted `field`, of any type, or
    maps one of its parents as a leaf, which no put can give a sub-field."""
    node: Any = mapping
    for part in field.split("."):
        if node.get("type") not in (None, "object", "nested"):
            return True
        props = node.get("properties") if isinstance(node, dict) else None
        node = props.get(part) if isinstance(props, dict) else None
        if not isinstance(node, dict):
            return False
    return True


def _field_at(mapping: dict, field: str) -> dict | None:
    """An index's mapping of the dotted `field`; None where a parent is a leaf."""
    node: Any = mapping
    for part in field.split("."):
        props = node.get("properties") if isinstance(node, dict) else None
        node = props.get(part) if isinstance(props, dict) else None
        if not isinstance(node, dict):
            return None
    return node


def _toward(field: str, have: dict, want: dict) -> tuple[dict, list[str]]:
    """`have` with the changes OpenSearch accepts on a mapped field made
    toward `want`: ignore_malformed on a date, and a keyword's or a .keyword's
    ignore_above raised (never lowered); a keyword without one gets the
    template's, since a value too long to index otherwise refuses its whole
    record. Returns it and each "<field> <param> old→new"."""
    upd = copy.deepcopy(have)
    changes: list[str] = []
    if have.get("type") == want.get("type") == "date":
        if want.get("ignore_malformed") is True and have.get("ignore_malformed") is not True:
            upd["ignore_malformed"] = True
            changes.append(f"{field} ignore_malformed false→true")
    if have.get("type") == want.get("type") == "keyword":
        low, high = have.get("ignore_above"), want.get("ignore_above")
        if isinstance(high, int) and (low is None or isinstance(low, int) and low < high):
            upd["ignore_above"] = high
            was = "none" if low is None else low
            changes.append(f"{field} ignore_above {was}→{high}")
    sub_have = (have.get("fields") or {}).get("keyword")
    sub_want = (want.get("fields") or {}).get("keyword")
    if (
        have.get("type") == want.get("type")
        and isinstance(sub_have, dict)
        and isinstance(sub_want, dict)
        and sub_have.get("type") == sub_want.get("type") == "keyword"
    ):
        low, high = sub_have.get("ignore_above"), sub_want.get("ignore_above")
        if isinstance(low, int) and isinstance(high, int) and low < high:
            upd["fields"]["keyword"]["ignore_above"] = high
            changes.append(f"{field}.keyword ignore_above {low}→{high}")
    return upd, changes


def _ip_toward(field: str, have: dict, want: dict) -> tuple[dict, list[str]]:
    """`have` with ignore_malformed set where the evtx template's ip field
    sets it: a value that is no address otherwise refuses its whole record,
    and OpenSearch accepts the change on a mapped ip field. Returns it and
    "<field> ignore_malformed false→true", or `have` and nothing."""
    if (
        have.get("type") == want.get("type") == "ip"
        and want.get("ignore_malformed") is True
        and have.get("ignore_malformed") is not True
    ):
        return {**copy.deepcopy(have), "ignore_malformed": True}, [
            f"{field} ignore_malformed false→true"
        ]
    return have, []


def _format_note(upd: dict | None, want: dict) -> str:
    """What a value in the template's date format does on a date mapped with
    another format; "" when the field isn't such a date."""
    if not (
        isinstance(upd, dict)
        and upd.get("type") == want.get("type") == "date"
        and upd.get("format") != want.get("format")
    ):
        return ""
    if upd.get("ignore_malformed") is not True:
        return "; " + REJECTED
    return (
        "; format differs: values in the new format are kept in the record but not indexed on"
        " this field"
    )


def patch_case_indices(
    client, audit=None, templates: dict | None = None, limit=dict, mark_cut=False
) -> dict[str, Any]:
    """Bring every open case index a non-evtx template in `templates` ({name:
    body}, this install's) governs toward its declared fields: a template applies
    only when an index is made. One put maps the fields it lacks; a second makes
    the _toward changes, each logged "updated" once the put succeeds. Every other
    difference is logged "mismatch" after that put, with the _format_note of the
    mapping the index then has, and left: OpenSearch refuses a type change, and
    the whole body with it. An index with only mismatches is never "unchanged".
    Each put and each index is apart, so one refusal costs nothing else.
    Records already stored keep their mapping. `limit()` gives the read's and
    each put's own limit, and `mark_cut` marks their timeouts, as
    put_stamp_fields' do."""
    results: dict[str, Any] = {
        "patched": {},
        "updated": {},
        "mismatched": {},
        "unchanged": [],
        "failed": [],
    }
    templates = templates or {}
    patterns = sorted({p for n in templates for p in _TEMPLATE_PATTERNS.get(n, (0, []))[1]})
    if not patterns:
        return results
    limited = _Limited(limit)
    try:
        current = client.indices.get_mapping(
            index=",".join(patterns),
            expand_wildcards="open",
            allow_no_indices=True,
            ignore_unavailable=True,
            **limited(),
        )
    except Exception as e:
        logger.warning("patch_case_indices: reading mappings failed: %s", e)
        results["failed"].append(limited.failed(",".join(patterns), e, mark_cut))
        return results
    if not isinstance(current, dict):
        return results
    for index, body in sorted(current.items()):
        name = governing_template(index)
        if name not in templates or name == _TEMPLATE_NAME:
            continue
        mapping = body.get("mappings", {}) if isinstance(body, dict) else {}
        fields = templates[name]["template"]["mappings"]["properties"]
        lacking = [f for f in fields if not _mapped(mapping, f)]
        updates: dict[str, dict] = {}
        changes: list[str] = []
        mismatches: list[tuple[str, Any, dict, Any]] = []
        for field, want in fields.items():
            if field in lacking:
                continue
            have = _field_at(mapping, field)
            if have == want:
                continue
            upd, made = (have, []) if have is None else _toward(field, have, want)
            if made:
                updates[field] = upd
                changes += made
            if upd != want:
                results["mismatched"].setdefault(index, {})[field] = {
                    "index": have,
                    "template": want,
                }
                mismatches.append((field, have, want, upd))
        if not lacking and not updates and not mismatches:
            results["unchanged"].append(index)
            continue
        if lacking:
            try:
                client.indices.put_mapping(
                    index=index,
                    body={"properties": _template_props(lacking, fields)},
                    **limited(),
                )
                results["patched"][index] = lacking
            except Exception as e:  # one index's refusal doesn't stop the others
                logger.warning("patch_case_indices: %s's template fields failed: %s", index, e)
                failed = limited.failed(index, e, mark_cut)
                results["failed"].append({**failed, "fields": lacking})
        applied = True
        if updates:
            try:
                client.indices.put_mapping(
                    index=index,
                    body={"properties": _template_props(list(updates), updates)},
                    **limited(),
                )
                results["updated"][index] = changes
                for change in changes:
                    logger.info("updated %s %s", index, change)
            except Exception as e:
                applied = False
                logger.warning("patch_case_indices: %s's updates failed: %s", index, e)
                failed = limited.failed(index, e, mark_cut)
                results["failed"].append({**failed, "fields": list(updates)})
        for field, have, want, upd in mismatches:
            now = upd if applied else have  # the mapping the index has after the put
            logger.warning(
                "mismatch %s %s: the index maps %s, the template declares %s; left as it is%s",
                index,
                field,
                json.dumps(now, sort_keys=True) if now else "a parent of it as a leaf",
                json.dumps(want, sort_keys=True),
                _format_note(now, want),
            )
    if audit is not None and (
        results["patched"] or results["updated"] or results["mismatched"] or results["failed"]
    ):
        from opensearch_mcp import ops

        ops.write(
            audit,
            "patch_case_indices",
            params={
                "patched": results["patched"],
                "updated": results["updated"],
                "mismatched": sorted(
                    f"{i} {f}" for i, m in results["mismatched"].items() for f in m
                ),
            },
            summary=f"{len(results['patched'])} case index(es) given their template's "
            f"fields, {len(results['updated'])} updated toward it"
            + (f", {len(results['mismatched'])} mismatched" if results["mismatched"] else "")
            + (f", {len(results['failed'])} failed" if results["failed"] else ""),
            extra={"failed": results["failed"]} if results["failed"] else None,
        )
    return results


def _template_props(fields: list[str], template: dict) -> dict:
    """put_mapping properties mapping each dotted field as the template does."""
    out: dict = {}
    for field in fields:
        node = out
        *parents, leaf = field.split(".")
        for parent in parents:
            node = node.setdefault(parent, {}).setdefault("properties", {})
        node.setdefault(leaf, {}).update(template[field])
    return out


def _low_rule(rules: list, rule: int) -> int | None:
    """The index's own event-data rule's limit, when below the template's."""
    for entry in rules:
        if not isinstance(entry, dict):
            continue
        limit = (entry.get(_EVTX_RULE) or {}).get("mapping", {}).get("ignore_above")
        if isinstance(limit, int) and limit < rule:
            return limit
    return None


def _raised_rule(entry: dict, rule: int) -> dict:
    """An index's own event-data rule with only its limit raised: never the
    template's entry, whose copy_to an index made before it has no field for."""
    body = entry[_EVTX_RULE]
    return {_EVTX_RULE: {**body, "mapping": {**body["mapping"], "ignore_above": rule}}}


def _strict_dates(props: dict, prefix: str) -> dict[str, dict]:
    """The event-data fields under `prefix` an index mapped as dates, from a
    value that read as one, each with ignore_malformed set: a later value that
    is no date otherwise refuses its whole record. {dotted path: mapping}."""
    out: dict[str, dict] = {}
    for name, m in props.items():
        if not isinstance(m, dict):
            continue
        path = f"{prefix}.{name}"
        if m.get("type") == "date" and m.get("ignore_malformed") is not True:
            out[path] = {**m, "ignore_malformed": True}
        if isinstance(m.get("properties"), dict):
            out.update(_strict_dates(m["properties"], path))
    return out


def _keyword_dates(entry: dict, rule: int) -> dict:
    """An index's own dates rule, mapping a new field keyword as the template's
    does; its copy_to stays the index's."""
    body = entry[_DATES_RULE]
    mapping = {**body["mapping"], "type": "keyword", "ignore_above": rule}
    return {_DATES_RULE: {**body, "mapping": mapping}}


def _maps_dates(entry) -> bool:
    """Whether a dynamic rule is the dates rule, still mapping a field date."""
    body = entry.get(_DATES_RULE) if isinstance(entry, dict) else None
    return isinstance(body, dict) and (body.get("mapping") or {}).get("type") == "date"


def patch_evtx_indices(client, audit=None, limit=dict, mark_cut=False) -> dict[str, Any]:
    """Raise every open evtx index's limits, rules and fields to the template's.

    A template applies only when an index is made, and a dynamic rule maps
    only fields not mapped yet: so each index's full mapping is read, and one
    `put_mapping` raises its own event-data rule's limit and each keyword field
    below the template's limit for its path. A second put of its own maps
    the header SID (`winlog.user.identifier`) `keyword` where it isn't
    mapped, so an old index never maps it by guess, and its refusal (one
    field over an index's field limit) never costs the raise. A third maps
    every other field the template declares, as the template maps it, where
    the index doesn't map it yet, after the SID's, so its refusal never costs
    the SID. A fourth raises the ignore_above of every other keyword field the
    index maps below the template's, or adds it where the index has none (a
    value too long to index otherwise refuses its whole record), and sets
    ignore_malformed on every ip field the index maps without it where the
    template sets it (a value that is no address otherwise refuses its whole
    record), and on every event-data field the index mapped as a date, each
    logged "updated" once the put succeeds. The first put also makes the
    index's own dates rule map a new field keyword, and adds the template's
    user-data rule to an index whose rules lack it, last, and the SACL
    companions' and raw tokens' rules it lacks, first: a field an index already
    maps keeps its mapping. A refused SID put is named with its field, a refused field or
    cap put with its fields, and the audit's summary names only what the puts
    that succeeded gave. A limit is never lowered, and an index already at
    the template's limits with every rule and field is sent nothing.
    Records already stored keep the limit they were indexed with and the
    fields they were indexed with. `limit()` gives the read's and each put's own
    limit, and `mark_cut` marks their timeouts, as put_stamp_fields' do."""
    results: dict[str, Any] = {"patched": {}, "unchanged": [], "failed": []}
    given: set[str] = set()  # what the puts that succeeded gave, for the audit's summary
    explicit, rule = _evtx_limits()
    template = _load_json(_EVTX_TEMPLATE_FILE)["template"]["mappings"]
    fields = template["properties"]
    ud = next(e for e in template["dynamic_templates"] if _UD_RULE in e)
    sacl = [e for e in template["dynamic_templates"] if next(iter(e)) in _SACL_RULES]
    limited = _Limited(limit)
    try:
        current = client.indices.get_mapping(
            index=_TEMPLATE_PATTERN,
            expand_wildcards="open",
            allow_no_indices=True,
            ignore_unavailable=True,
            **limited(),
        )
    except Exception as e:
        logger.warning("patch_evtx_indices: reading mappings failed: %s", e)
        results["failed"].append(limited.failed(_TEMPLATE_PATTERN, e, mark_cut))
        return results
    if not isinstance(current, dict):
        return results
    for index, body in sorted(current.items()):
        mapping = body.get("mappings", {}) if isinstance(body, dict) else {}
        low, props = _low_event_data(_event_data(mapping), _EVENT_DATA, explicit, rule)
        rules = mapping.get("dynamic_templates") or []
        raised = rules
        rule_low = _low_rule(rules, rule) is not None
        if rule_low:  # the index's own rule, only its limit raised
            raised = [_raised_rule(e, rule) if _EVTX_RULE in e else e for e in rules]
        dates_rule = any(_maps_dates(e) for e in rules)
        if dates_rule:
            raised = [_keyword_dates(e, rule) if _maps_dates(e) else e for e in raised]
        ud_missing = not any(isinstance(e, dict) and _UD_RULE in e for e in rules)
        if ud_missing:
            raised = [*raised, ud]
        named = {k for e in rules if isinstance(e, dict) for k in e}
        sacl_missing = [e for e in sacl if next(iter(e)) not in named]
        raised = [*sacl_missing, *raised]
        sid_missing = _SID not in _event_data(mapping, "user")
        missing = [f for f in fields if f != "winlog.user.identifier" and not _mapped(mapping, f)]
        # keyword fields outside event data below their cap, and ip fields
        # without the template's ignore_malformed
        capped: dict[str, dict] = {}
        changes: list[str] = []
        for field, want in fields.items():
            have = None if field.startswith(_EVENT_DATA + ".") else _field_at(mapping, field)
            if have is None or want.get("type") not in ("keyword", "ip"):
                continue
            toward = _toward if want.get("type") == "keyword" else _ip_toward
            upd, made = toward(field, have, want)
            if made:
                capped[field] = upd
                changes += made
        for field, upd in _strict_dates(_event_data(mapping), _EVENT_DATA).items():
            capped[field] = upd
            changes.append(f"{field} ignore_malformed false→true")
        if not props and raised == rules and not sid_missing and not missing and not capped:
            results["unchanged"].append(index)
            continue
        patched: list[str] = []
        if props or raised != rules:
            put: dict[str, Any] = {}
            if raised != rules:
                put["dynamic_templates"] = raised
            if props:
                event_data = {"event_data": {"properties": props}}
                put["properties"] = {"winlog": {"properties": event_data}}
            try:
                client.indices.put_mapping(index=index, body=put, **limited())
                patched += sorted(low) + ([_EVTX_RULE] if rule_low else [])
                patched += [_DATES_RULE] if dates_rule else []
                patched += [next(iter(e)) for e in sacl_missing]
                patched += [_UD_RULE] if ud_missing else []
                given |= {"event-data limits"} if props or rule_low else set()
                given |= {"rules"} if sacl_missing or ud_missing or dates_rule else set()
            except Exception as e:  # one index's refusal doesn't stop the others
                logger.warning("patch_evtx_indices: %s failed: %s", index, e)
                results["failed"].append(limited.failed(index, e, mark_cut))
        if sid_missing:
            sid = {"winlog": {"properties": {"user": {"properties": {_SID: {"type": "keyword"}}}}}}
            try:
                client.indices.put_mapping(index=index, body={"properties": sid}, **limited())
                patched.append("winlog.user.identifier")
                given.add("fields")
            except Exception as e:
                logger.warning("patch_evtx_indices: %s's SID failed: %s", index, e)
                failed = limited.failed(index, e, mark_cut)
                results["failed"].append({**failed, "field": "winlog.user.identifier"})
        if missing:
            try:
                client.indices.put_mapping(
                    index=index, body={"properties": _template_props(missing, fields)}, **limited()
                )
                patched += missing
                given.add("fields")
            except Exception as e:
                logger.warning("patch_evtx_indices: %s's template fields failed: %s", index, e)
                results["failed"].append({**limited.failed(index, e, mark_cut), "fields": missing})
        if capped:
            try:
                client.indices.put_mapping(
                    index=index,
                    body={"properties": _template_props(list(capped), capped)},
                    **limited(),
                )
                patched += list(capped)
                given |= {
                    "keyword limits" if capped[f].get("type") == "keyword" else "ignore_malformed"
                    for f in capped
                }
                for change in changes:
                    logger.info("updated %s %s", index, change)
            except Exception as e:
                logger.warning("patch_evtx_indices: %s's caps failed: %s", index, e)
                failed = limited.failed(index, e, mark_cut)
                results["failed"].append({**failed, "fields": list(capped)})
        if patched:
            results["patched"][index] = patched
    if audit is not None and (results["patched"] or results["failed"]):
        from opensearch_mcp import ops

        kinds = ("event-data limits", "keyword limits", "ignore_malformed", "rules", "fields")
        what = ", ".join(k for k in kinds if k in given) or "mapping"
        ops.write(
            audit,
            "patch_evtx_indices",
            params={"indices": results["patched"]},
            summary=f"{len(results['patched'])} evtx index(es) given the template's {what}"
            + (f", {len(results['failed'])} failed" if results["failed"] else ""),
            extra={"failed": results["failed"]} if results["failed"] else None,
        )
    return results


class _Unreadable(Exception):
    """A mapping whose event-data limits can't be read from its shape."""


def _dict(value, what: str) -> dict:
    if not isinstance(value, dict):
        raise _Unreadable(f"{what} isn't an object")
    return value


def _read_low(props: dict, prefix: str, explicit: dict[str, int], rule: int, low: dict) -> None:
    """Every field mapping under `prefix`, read strictly: each is an object,
    a keyword's limit (if any) is an integer, and nested properties are an
    object. The keyword fields below the template's limit go in `low`."""
    for name, m in props.items():
        path = f"{prefix}.{name}"
        m = _dict(m, path)
        if m.get("type") == "keyword" and "ignore_above" in m:
            limit = m["ignore_above"]
            if not isinstance(limit, int) or isinstance(limit, bool):
                raise _Unreadable(f"{path}'s ignore_above isn't an integer")
            if limit < explicit.get(path, rule):
                low[path] = limit
        if "properties" in m:
            _read_low(_dict(m["properties"], f"{path}'s properties"), path, explicit, rule, low)


def evtx_limit_note(client, index: str) -> str:
    """What an evtx ingest into `index` says about its event-data limits.

    "" only when the index isn't made yet (404: the template applies), or on
    a positive read: the mapping is an object, every event-data field mapping
    in it is one, and every keyword limit and the rule's are integers at
    least the template's. Limits below the template's name their fields and
    the lowest limit. Anything else, including any error while reading, says
    the limits couldn't be checked: they are unknown, not fine. Nothing is
    raised into the ingest."""
    from opensearchpy.exceptions import NotFoundError

    try:
        try:
            got = client.indices.get_mapping(index=index)
        except NotFoundError:
            return ""
        explicit, rule = _evtx_limits()
        body = _dict(got, "the mapping reply").get(index)
        mapping = _dict(_dict(body, f"the reply for {index}").get("mappings"), "its mappings")
        rules = mapping.get("dynamic_templates")
        if not isinstance(rules, list):
            raise _Unreadable(f"its mapping has no readable {_EVTX_RULE} rule")
        limits_of_rule = [
            _dict(_dict(e[_EVTX_RULE], _EVTX_RULE).get("mapping"), f"{_EVTX_RULE}'s mapping").get(
                "ignore_above"
            )
            for e in rules
            if isinstance(e, dict) and _EVTX_RULE in e
        ]
        if not limits_of_rule or not all(
            isinstance(n, int) and not isinstance(n, bool) for n in limits_of_rule
        ):
            raise _Unreadable(f"its mapping has no readable {_EVTX_RULE} rule")
        node = _dict(mapping.get("properties"), "its properties")
        for key in ("winlog", "event_data"):
            if key not in node:
                node = {}
                break
            node = _dict(_dict(node[key], key).get("properties", {}), f"{key}'s properties")
        low: dict[str, int] = {}
        _read_low(node, _EVENT_DATA, explicit, rule, low)
    except Exception as e:  # an unreadable shape or any error: the ingest goes on, and says so
        return f"couldn't check {index}'s event-data limits: {e}"
    names = sorted(path[len(_EVENT_DATA) + 1 :] for path in low)
    limits = list(low.values())
    if (rule_limit := min(limits_of_rule)) < rule:
        names.append("new fields")
        limits.append(rule_limit)
    if not names:
        return ""
    shown = ", ".join(names[:10]) + (", …" if len(names) > 10 else "")
    return (
        f"{index}: winlog.event_data values longer than {min(limits):,} characters in "
        f"{shown} are stored but not indexed, so a search on those fields doesn't find "
        "them (the index's mapping predates 0.6.5 and wasn't updated)"
    )


def ensure_winlog_pipeline(
    client, audit=None, stamp_indices: str = "", limit=None
) -> dict[str, Any]:
    """Install winlog_data_normalize_v1 pipeline + update evtx template.

    Order (IMPORTANT):
      1. Collision check against any operator template at higher
         priority on matching pattern.
      2. Simulate pipeline inline against 5 input shapes BEFORE PUT:
         nested+object, nested+string, nested+list, flat-dotted+object,
         flat-dotted+string. Flat-dotted shapes are what parse_evtx.py
         actually emits — this was missed before because only
         nested shapes were tested. Existing pipeline (if any) stays
         in place on validation failure.
      3. PUT pipeline only after validation passes.
      4. PUT template (which binds default_pipeline to the now-valid
         pipeline).
      5. Warn operator about legacy indices predating the pipeline
         (non-fatal — just surfaces the re-ingest edge case).

    Returns {status, ...details}. status == "ok" on success;
    status == "error" with actionable message otherwise.

    `limit`, when given, is the whole install's, shared by every step in this
    order (_OneLimit): the other templates' (install_all_templates), then each
    evtx request below, the evtx indices' repairs too. Their failures are in
    "evtx_install", each check's and the old template's delete with them; a
    check that failed leaves the install not "ok"; once it cut one, nothing
    after it starts.
    """
    if limit is not None:
        limit = _OneLimit(limit)
    evtx_limit = _Limited(limit or dict)
    evtx_failed: list = []  # with a limit: the evtx requests that failed and the install went on

    def kept(result: dict, *more) -> dict:
        """`result`, with a limit given: with the evtx requests' failures."""
        if limit is not None:
            result["evtx_install"] = {"failed": evtx_failed + list(more)}
        return result

    def unchecked(check: str, e: Exception) -> None:
        """A check (or the old template's delete) that failed: with a limit, kept."""
        if limit is not None:
            key = "template" if check == _LEGACY_TEMPLATE_NAME else "index"
            evtx_failed.append(evtx_limit.failed(check, e, True, key))

    collision_check = "the check for another pipeline on the evtx indices"
    outrank_check = "the check for a template outranking the evtx template"
    # Non-evtx templates have zero dependency on the winlog pipeline
    # or evtx template. Install them first so they deploy even when
    # the evtx path below refuses (priority collision, default_pipeline
    # conflict, simulate-validation failure) or the whole function
    # raises. This matches CR's 2026-04-21 recommendation.
    try:
        limited = {"limit": limit} if limit is not None else {}
        other_templates_result = install_all_templates(client, audit, stamp_indices, **limited)
    except Exception as _ot_e:
        logger.warning("install_all_templates unexpected failure: %s", _ot_e)
        other_templates_result = {
            "installed": [],
            "failed": [{"template": "*", "error": str(_ot_e)}],
            "skipped": [],
        }

    try:
        # 1. Collision check — another template's default_pipeline on the
        # pattern. (A template outranking ours is found after our PUT, step 4:
        # _simulate_index names no priority, measured on 3.5.0.)
        probe = _TEMPLATE_PATTERN.replace("*", "PROBE")
        try:
            sim = client.indices.simulate_index_template(name=probe, **evtx_limit())
        except Exception as e:
            sim = {}
            unchecked(collision_check, e)  # a cut stops what follows
        existing_dp = (
            (sim.get("template", {}) or {})
            .get("settings", {})
            .get("index", {})
            .get("default_pipeline")
        )
        if existing_dp and existing_dp != _PIPELINE_ID:
            found = {
                "status": "error",
                "error": (
                    f"Existing default_pipeline '{existing_dp}' already "
                    f"bound to {_TEMPLATE_PATTERN}. Manual resolution "
                    f"required before installing {_PIPELINE_ID}."
                ),
                "other_templates": other_templates_result,
                "operator_template": True,
            }
            return kept(found)

        # 2. Simulate-pipeline validation BEFORE PUT — inline body form.
        # Test both document shapes: nested (ctx.winlog.event_data) and
        # flat-dotted-key (ctx['winlog.event_data']). parse_evtx.py
        # emits the flat form; missing that case in validation is how
        # this was missed before — the pipeline ran but early-
        # returned on real docs.
        pipeline_body = _load_json(_PIPELINE_FILE)
        validation_docs = [
            # Shape 0: nested, object Data
            {
                "_index": "case-probe-evtx-validate",
                "_source": {"winlog": {"event_data": {"Data": {"TargetUserName": "alice"}}}},
            },
            # Shape 1: nested, string Data
            {
                "_index": "case-probe-evtx-validate",
                "_source": {"winlog": {"event_data": {"Data": "raw string value"}}},
            },
            # Shape 2: nested, list Data
            {
                "_index": "case-probe-evtx-validate",
                "_source": {"winlog": {"event_data": {"Data": ["val1", "val2"]}}},
            },
            # Shape 3: flat-dotted key, object Data (parse_evtx shape)
            {
                "_index": "case-probe-evtx-validate",
                "_source": {"winlog.event_data": {"Data": {"LogonType": "3"}}},
            },
            # Shape 4: flat-dotted key, string Data
            {
                "_index": "case-probe-evtx-validate",
                "_source": {"winlog.event_data": {"Data": "flat raw"}},
            },
        ]
        sim_result = client.ingest.simulate(
            body={"pipeline": pipeline_body, "docs": validation_docs}, **evtx_limit()
        )
        for i, doc_result in enumerate(sim_result.get("docs", [])):
            source = doc_result.get("doc", {}).get("_source", {})
            # Fall back between nested and flat-dotted lookup to
            # mirror the script's own navigation.
            out = source.get("winlog", {}).get("event_data") or source.get("winlog.event_data", {})
            if "Data_raw" not in out:
                invalid = {
                    "status": "error",
                    "error": (
                        f"Simulate validation failed on input shape {i}: "
                        f"Data_raw missing post-pipeline. Existing "
                        f"pipeline (if any) left in place."
                    ),
                    "other_templates": other_templates_result,
                }
                return kept(invalid)
            # Object-shape inputs (shapes 0, 3) must retain Data.
            # Non-object inputs (shapes 1, 2, 4) must NOT retain Data.
            obj_shapes = {0, 3}
            if i in obj_shapes and "Data" not in out:
                invalid = {
                    "status": "error",
                    "error": f"Shape {i} (object): expected Data to survive",
                    "other_templates": other_templates_result,
                }
                return kept(invalid)
            if i not in obj_shapes and "Data" in out:
                invalid = {
                    "status": "error",
                    "error": (
                        f"Shape {i} (non-object): expected Data to be stripped but it remains"
                    ),
                    "other_templates": other_templates_result,
                }
                return kept(invalid)

        # 3. PUT pipeline (only after validation).
        client.ingest.put_pipeline(id=_PIPELINE_ID, body=pipeline_body, **evtx_limit())

        # 4. PUT index template (binds default_pipeline).
        # Non-evtx templates are already installed at the top of the
        # function so they land even if steps 1-3 refuse.
        # Legacy cleanup: prior versions installed under _LEGACY_TEMPLATE_NAME.
        # Delete that first (ignore 404) so upgraded clusters don't retain
        # two templates matching the same pattern at the same priority.
        try:
            client.indices.delete_index_template(
                name=_LEGACY_TEMPLATE_NAME, ignore=[404], **evtx_limit()
            )
        except Exception as _legacy_e:
            logger.debug("legacy evtx template delete non-fatal: %s", _legacy_e)
            unchecked(_LEGACY_TEMPLATE_NAME, _legacy_e)
        template_body = with_default_field(with_host_key_fields(_load_json(_EVTX_TEMPLATE_FILE)))
        _check_registry(template_body, _EVTX_TEMPLATE_FILE.name, _TEMPLATE_PRIORITY,
                        (_TEMPLATE_PATTERN,))  # fmt: skip
        client.indices.put_index_template(name=_TEMPLATE_NAME, body=template_body, **evtx_limit())
        # Ours is in `overlapping` when another template outranks it (as
        # write_context._outranked reads it): an operator's, so its indices
        # are written under it
        try:
            after = client.indices.simulate_index_template(name=probe, **evtx_limit())
        except Exception as e:
            after = {}
            unchecked(outrank_check, e)
        overlapping = after.get("overlapping") if isinstance(after, dict) else None
        if isinstance(overlapping, list) and any(
            isinstance(t, dict) and t.get("name") == _TEMPLATE_NAME for t in overlapping
        ):
            found = {
                "status": "error",
                "error": (
                    f"Another index template outranks ours ({_TEMPLATE_NAME}, "
                    f"priority {_TEMPLATE_PRIORITY}) for pattern "
                    f"{_TEMPLATE_PATTERN}. Resolve before install."
                ),
                "other_templates": other_templates_result,
                "operator_template": True,  # it governs evtx indices: they're still written
            }
            return kept(found)
        # Existing evtx indices get the template's event-data limits too
        limited = {"limit": limit, "mark_cut": True} if limit is not None else {}
        evtx_indices = patch_evtx_indices(client, audit, **limited)

        # 5. Legacy re-ingest guard (non-fatal).
        legacy_count = 0
        try:
            mappings = client.indices.get_mapping(index=_TEMPLATE_PATTERN, **evtx_limit())
            for idx, m in (mappings or {}).items():
                props = (
                    m.get("mappings", {})
                    .get("properties", {})
                    .get("winlog", {})
                    .get("properties", {})
                    .get("event_data", {})
                    .get("properties", {})
                )
                if "Data_raw" not in props:
                    legacy_count += 1
            if legacy_count:
                print(
                    f"NOTE: {legacy_count} legacy evtx indices predate "
                    f"pipeline {_PIPELINE_ID}. Re-ingest of their source "
                    f"evidence will require --recreate-index if shape "
                    f"conflicts arise.",
                    file=sys.stderr,
                )
        except Exception:
            pass  # legacy guard is informational only

        # Evtx path succeeded. Downgrade status to "partial" if any
        # non-evtx template failed — otherwise an "ok" response masks
        # 13-of-14 broken templates behind a green light.
        success_status = "ok"
        patched = other_templates_result.get("patched_indices") or {}
        caught_up = other_templates_result.get("case_indices") or {}
        case_failed = sorted({str(f.get("index")) for f in caught_up.get("failed") or []})
        # a check that failed was skipped: what it looks for may be there
        checks = (collision_check, outrank_check)
        check_failed = any(f.get("index") in checks for f in evtx_failed)
        if (
            other_templates_result.get("failed")
            or patched.get("failed")
            or evtx_indices["failed"]
            or case_failed
            or check_failed
        ):
            success_status = "partial"
        done = {
            "status": success_status,
            "pipeline": _PIPELINE_ID,
            "template": _TEMPLATE_NAME,
            "legacy_indices_without_data_raw": legacy_count,
            "evtx_patched": evtx_indices["patched"],
            "evtx_unchanged": evtx_indices["unchanged"],
            "evtx_failed": evtx_indices["failed"],
            "case_indices_failed": case_failed,
            "other_templates": other_templates_result,
        }
        return kept(done, *evtx_indices["failed"])  # as the other steps' failures are kept

    except Exception as e:
        # its callers report the error (the CLI's one WARNING line, the
        # server's log, idx_install_pipelines' reply); the traceback is debug
        logger.debug("ensure_winlog_pipeline failed: %s", e, exc_info=True)
        failed = {
            "status": "error",
            "error": str(e),
            "other_templates": other_templates_result,
        }
        if limit is not None:  # the evtx step that failed; one the limit cut leaves
            entry = evtx_limit.failed("the evtx pipeline and template", e, True)
            steps = [entry]  # the evtx indices' repairs not started, and named so
            if entry.get("cut"):
                from opensearch_mcp import triage_remote as tr

                left = tr._NOT_STARTED
                not_started = {"error": left, "again": True, "cut": left}
                steps.append({"index": _TEMPLATE_PATTERN, **not_started})
            kept(failed, *steps)  # after the checks that failed before it
        return failed
