"""A cut reply's note says what was left out, what to do, and where the rest is.

Each note a cut adds (the page note, the line over the limit, the hits not
returned, the values cut, a document's fields named as the reply's own, the
hosts left out of the case summary, the response not saved) says what it left
out and what to do in plain words, and names one place that holds the rest: a
tool, or this reply. It names a tool's parameter or a field of the reply in
words, never as a written call: no name=value, no call string, no query. Each
row checks the place it names returns the rest. Counts are in the reply's own
unit: idx_ingest_status counts runs and their checklist rows,
idx_host_inventory the case's machines, not the limit asked. The saved
response is the page as sent, and no note names it as holding the rest.
"""

from __future__ import annotations

import inspect
import json
import re
import uuid

import pytest
from sift_common import host_identity as hi
from sift_common import host_proposal as hp
from sift_common.audit import CaseResolution
from test_partial_shard_answers import run  # noqa: F401 (a fixture)
from test_reply_fits import (
    INDEX,
    LIMIT,
    LISTS,
    OUTCOMES,
    TYPES,
    _detections,
    _doc,
    _hits,
    _HostsCluster,
    _ingest,
    _ingests,
    _limit,
    _many_hosts,
    _runs_45,
    _sent,
    _summary_cluster,
    _walk,
    os_,  # noqa: F401 (a fixture)
)

import opensearch_mcp.server as srv
from opensearch_mcp import ingest_status
from opensearch_mcp import write_context as wc

# name=value (spaced, or :=), f(, <name>, a:b, "name": value
WRITTEN = re.compile(r"\w\s*:?=|\w\(|<\w[^>]*>|[\w.]+:[^\s,;)']|\"\w+\"\s*:")
WHERE = re.compile(r"\bidx_[a-z_]+\b|this tool|this reply")
LEFT = re.compile(r"left out|not recorded|not saved")


def _said(reply):
    return [reply[k] for k in ("page_note", "too_large", "_note", "hosts_note", "audit",
                               "warning") if k in reply]  # fmt: skip


def _paged(request):  # a list paged by offset: the rest, by its next_offset
    c, _ = request.getfixturevalue("os_")
    c.cluster.health.return_value = {"status": "green", "number_of_nodes": 1}
    name = "case-0123abcdef01-" + "z" * 30
    c.cat.indices.return_value = [{"index": f"{name}-{i:04d}", "docs.count": "1",
                                   "status": "open"} for i in range(600)]  # fmt: skip
    first = srv.idx_status()

    def rest():
        pages = _walk(lambda at: srv.idx_status(offset=at))
        assert sum(len(p["indices"]) for p in pages) == 600

    return first["page_note"], rest


def _unpaged(request):  # a list with no offset: the tool, asked for fewer
    c, _ = request.getfixturevalue("os_")
    buckets = [{"key": f"{i}{'k' * 400}", "doc_count": 1} for i in range(200)]
    c.search.return_value = {"hits": {"total": {"value": 9}, "hits": []},
                             "aggregations": {"agg": {"buckets": buckets}}}  # fmt: skip
    first = srv.idx_aggregate("host.name", index=INDEX, limit=500)

    def rest():
        n = first["returned"]
        c.search.return_value["aggregations"]["agg"]["buckets"] = buckets[:n]
        less = srv.idx_aggregate("host.name", index=INDEX, limit=n)
        assert len(less["buckets"]) == n and "page_note" not in less

    return first["page_note"], rest


def _hit_left_out(request):  # no hit fits: each named for idx_get_event
    c, _ = request.getfixturevalue("os_")
    _hits(c, 1, "x" * 120, fields=400)  # over even with each value cut to 100 characters
    first = srv.idx_search(query="*", index=INDEX, compact=False)
    (named,) = first["not_returned"]

    def rest():
        c.get.return_value = c.search.return_value["hits"]["hits"][0]
        pages = _walk(lambda at: srv.idx_get_event(event_id=named["_id"], index=named["_index"],
                                                   offset=at))  # fmt: skip
        assert {k for p in pages for k in p if k.startswith("f")} == {f"f{i}" for i in range(400)}

    return first["page_note"], rest


def _one_cut(request):  # the one hit returned, cut deeper: whole from idx_get_event
    c, _ = request.getfixturevalue("os_")
    _hits(c, 1, "x" * 400, fields=100)  # under the limit only with its values cut to 100
    first = srv.idx_search(query="*", index=INDEX, compact=False)
    assert first.get("returned") == 1 and srv._ONE_CUT in first.get("page_note", "")

    def rest():
        c.get.return_value = c.search.return_value["hits"]["hits"][0]
        pages = _walk(lambda at: srv.idx_get_event(event_id="d0", index=INDEX, offset=at))
        got = {k: v for p in pages for k, v in p.items() if k.startswith("f")}
        assert got == {f"f{i}": "x" * 400 for i in range(100)}

    return first.get("page_note", ""), rest


def _one_cut_listed(request):  # a finding returned cut deeper: this reply's _note says where
    c, _ = request.getfixturevalue("os_")
    rules = [{"name": f"{i}{'q' * 400}", "tags": ["high"]} for i in range(100)]
    found = {"id": "f0", "timestamp": 1, "index": INDEX, "queries": rules}
    c.transport.perform_request.return_value = {"total_findings": 1, "findings": [found]}
    first = srv.idx_list_detections(limit=500)
    assert len(first.get("findings", [])) == 1  # under the limit only with its names cut to 100
    assert srv._ONE_CUT in first.get("page_note", "")

    def rest():  # the place it names: this reply's _note, which says no place holds them
        assert "_cut" in first and WHERE.search(first.get("_note", ""))

    return first.get("page_note", ""), rest


def _value_cut(request):  # a value cut: whole from idx_get_event, by its field
    c, _ = request.getfixturevalue("os_")
    _hits(c, 1, "v" * 70_000, fields=1)
    first = srv.idx_search(query="*", index=INDEX, compact=False)

    def rest():
        c.get.return_value = c.search.return_value["hits"]["hits"][0]
        pages = _walk(lambda at: srv.idx_get_event(event_id="d0", index=INDEX, field="f0",
                                                   offset=at))  # fmt: skip
        assert "".join(p["value"] for p in pages) == "v" * 70_000

    return first["_note"], rest


def _own_keys(request):  # a document's field named as the reply's own key
    c, _ = request.getfixturevalue("os_")
    _doc(c, {"a": 1, "returned": "planted"})
    first = srv.idx_get_event(event_id="d1", index=INDEX)

    def rest():
        assert (
            srv.idx_get_event(event_id="d1", index=INDEX, field="returned")["value"] == "planted"
        )

    return first["page_note"], rest


def _hosts_left_out(request):  # the case summary's hosts: idx_host_inventory, idx_aggregate
    summary = request.getfixturevalue("run")
    hosts = _many_hosts(request.getfixturevalue("monkeypatch"), 240)
    big = _HostsCluster(hosts, TYPES)
    first = summary(big, "idx_case_summary", case="acme")

    def rest():
        its = ",".join(first["artifacts"][TYPES[0]]["indices"])
        out = summary(big, "idx_aggregate", case="acme", field="host.id", index=its, limit=500)
        assert [b["key"] for b in out["buckets"]] == hosts

    return first["hosts_note"], rest


def _over_with_entries(request):  # over the limit with its entries listed: ask for less
    out, _ = srv._fit_pages(lambda n: {"pad": list(range(9000)), "e": [1] * n}, 3, 0)
    return out["too_large"], None


def _over_with_none(request):  # over the limit with only its totals
    own = {"audit_id": "aid-9", "total": 7, **{f"k{i:05d}": i for i in range(4_000)}}
    out, _ = srv._fit_pages(lambda n: {**own, "rows": [1] * n}, 3, 0)
    return out["too_large"], None


def _runs(request, n=40):  # ingest runs: each whole by its run_id
    mp = request.getfixturevalue("monkeypatch")
    mp.setattr(ingest_status, "_STATUS_DIR", request.getfixturevalue("tmp_path") / "status")
    mp.setattr(srv, "_get_active_case", lambda: None)
    for r in range(32):
        _status(r, n)
    first = srv.idx_ingest_status(case_id="f1case")

    def rest():
        (one,) = srv.idx_ingest_status(case_id="f1case", run_id="run-007-host-08")["ingests"]
        assert len(one["checklist"]) == n and "checklist_total" not in one

    return first["page_note"], rest


def _not_saved(request):  # the response not saved: this reply is its only copy
    c, _ = request.getfixturevalue("os_")
    mp, case = request.getfixturevalue("monkeypatch"), request.getfixturevalue("tmp_path") / "c"
    case.mkdir()
    (case / "CASE.yaml").write_text("case_id: c\n")
    (case / "extractions").write_text("")  # a file: the response's folder is not made
    mp.setattr(srv.audit, "resolve", lambda *a, **k: CaseResolution("case", str(case)))
    _hits(c, 200, "x" * 400)
    return srv.idx_search("*", index=INDEX)["warning"], None


NOTES = {
    "a list paged by offset": _paged,
    "a list with no offset": _unpaged,
    "no hit fits": _hit_left_out,
    "one hit cut deeper": _one_cut,
    "one finding cut deeper": _one_cut_listed,
    "a value cut": _value_cut,
    "a document's own keys": _own_keys,
    "hosts left out": _hosts_left_out,
    "over the limit, entries listed": _over_with_entries,
    "over the limit, totals only": _over_with_none,
    "ingest runs": _runs,
    "response not saved": _not_saved,
}

NOTE_IDS = {  # each path's test id, with no spaces, so a run can name one
    "a list paged by offset": "a_list_paged_by_offset",
    "a list with no offset": "a_list_with_no_offset",
    "no hit fits": "no_hit_fits",
    "one hit cut deeper": "one_hit_cut_deeper",
    "one finding cut deeper": "one_finding_cut_deeper",
    "a value cut": "a_value_cut",
    "a document's own keys": "a_documents_own_keys",
    "hosts left out": "hosts_left_out",
    "over the limit, entries listed": "over_the_limit_entries_listed",
    "over the limit, totals only": "over_the_limit_totals_only",
    "ingest runs": "ingest_runs",
    "response not saved": "response_not_saved",
}


@pytest.mark.parametrize("path", list(NOTES), ids=[NOTE_IDS[k] for k in NOTES])
def test_each_note_says_what_was_left_out_and_where_with_no_written_call(request, path):
    note, rest = NOTES[path](request)
    assert not WRITTEN.findall(note), (WRITTEN.findall(note), note)
    assert LEFT.search(note) and WHERE.search(note), note
    if rest:  # the place it names holds the rest
        rest()


@pytest.mark.parametrize("kind", sorted(set(OUTCOMES) - {"recorded"}))
def test_each_not_recorded_note_says_where_with_no_written_call(kind):
    said = OUTCOMES[kind].note({})
    note = said.get("audit") or said.get("warning", "")
    assert LEFT.search(note) and WHERE.search(note) and not WRITTEN.findall(note), note


def test_the_saved_response_is_the_page_and_no_note_names_it_as_the_rest(
    os_,  # noqa: F811
    monkeypatch,
    tmp_path,
):
    c, _ = os_
    case = tmp_path / "case1"
    (case / "audit").mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: case1\n")
    monkeypatch.setattr(srv.audit, "resolve", lambda *a, **k: CaseResolution("case", str(case)))
    _hits(c, 200, "x" * 400)
    resp = srv.idx_search("*", index=INDEX)
    saved = json.loads((case / "extractions" / resp["audit_id"] / "response.json").read_text())
    n = resp["returned"]
    assert len(saved["results"]) == n < 200 and f"{n} of 200" in resp["page_note"]
    assert not any(re.search(r"response\.json|extractions", s) for s in _said(resp))
    assert "this tool" in resp["page_note"] and resp["next_offset"] == n


# --- counts in the reply's own unit, on the measured shapes --------------------


KAPE = ["amcache", "shimcache", "prefetch", "mft", "usn", "registry", "lnk", "jumplists"]


def _status(r, n):  # one host's run of n artifacts, as the measured case's
    arts = [{"name": f"evtx:Microsoft-Windows-Channel-{a:02d}/Operational" if a % 2
             else f"kape:{KAPE[a % 8]}-{a:02d}",
             "status": "complete", "indexed": 1234 * (a + 1)} for a in range(n)]  # fmt: skip
    host = f"host-{r % 30 + 1:02d}"
    ingest_status.write_status(case_id="f1case", pid=40000 + r, run_id=f"run-{r:03d}-{host}",
                               status="complete",
                               hosts=[{"hostname": host.upper(), "artifacts": arts}],
                               totals={"indexed": 1234 * n, "hosts_total": 1}, started="t0",
                               elapsed_seconds=600.0)  # fmt: skip


@pytest.mark.parametrize("n", [6, 40])  # 6: the control, whole
def test_ingest_status_counts_runs_and_rows_and_reads_a_run_whole_by_its_run_id(
    tmp_path, monkeypatch, n
):
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.setattr(srv, "_get_active_case", lambda: None)
    for r in range(32 if n == 40 else 2):
        _status(r, n)
    resp = srv.idx_ingest_status(case_id="f1case")
    assert len(_sent(resp)) <= LIMIT
    if n == 6:
        assert "page_note" not in resp and len(resp["ingests"]) == 2
        return
    shown = sum(len(s["checklist"]) for s in resp["ingests"])
    note = resp["page_note"]
    assert note.startswith(f"32 of 32 runs and {shown:,} of 1,280 checklist rows fit the")
    assert "run_id parameter" in note and "next_offset" in note


def test_ingest_status_says_run_id_only_where_one_run_comes_back_whole(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.setattr(srv, "_get_active_case", lambda: None)
    for r in range(2):
        _status(r, 400)  # one run alone is over the limit
    resp = srv.idx_ingest_status(case_id="f1case")
    assert "run_id" not in resp["page_note"] and "next_offset" in resp["page_note"]
    (one,) = srv.idx_ingest_status(case_id="f1case", run_id="run-001-host-02")["ingests"]
    assert len(one["checklist"]) < 400  # cut: not whole


@pytest.fixture
def machines(monkeypatch):
    cid = f"notes-{uuid.uuid4().hex[:8]}"
    d = wc.case_dir_for(cid)
    (d / "CASE.yaml").write_text(f"case_id: {cid}\ncase_uuid: {uuid.uuid4().hex}\n"
                                 "naming_version: 2\n")  # fmt: skip
    hi.ensure_host_files(d)
    monkeypatch.setattr(srv, "_get_active_case", lambda: cid)
    monkeypatch.setattr(srv, "_get_os", lambda: _NoDocs())

    def make(n):
        fq = [f"host-{i + 1:02d}.example.com" for i in range(n)]
        hp.upload_host_list(d, "".join(f + "\n" for f in fq), "ex1")
        units = ["kape-triage", "evtx-export", "memory", "kansa", "velociraptor", "srum"]
        for f in fq:
            for u in units:
                hi.get_or_mint(d, u, f, evidence=f"host.name in case-{u}-0")
                hi.append_observations(d, [{"kind": "name", "unit": u, "raw": f, "origin":
                                            "artifact", "evidence": f"{u}-{k}-{f}"}
                                           for k in range(8)])  # fmt: skip

    return make


class _NoDocs:
    def search(self, index, body, **k):
        return {"aggregations": {"k": {"buckets": []}}}


@pytest.mark.parametrize("n", [3, 58])  # 3: the control, whole
def test_host_inventory_counts_the_cases_machines_not_the_limit(machines, n):
    machines(n)
    resp = srv.idx_host_inventory()
    assert len(_sent(resp)) <= LIMIT and resp["machines_total"] == n
    if n == 3:
        assert "page_note" not in resp and len(resp["machines"]) == 3
        return
    shown = len(resp["machines"])
    assert 0 < shown < 50 and resp["page_note"].startswith(f"{shown} of {n} machines")
    assert "of 50" not in resp["page_note"]


def _counted(request, tool):  # tool's reply over the limit, and the entries its count names
    mp = request.getfixturevalue("monkeypatch")
    if tool in LISTS:
        answer, call, key, _ = LISTS[tool]
        answer(request.getfixturevalue("os_")[0], 500, "x" * 400)
        resp = call()
        return resp, resp.get(key, [])
    if tool == "idx_get_event":
        _doc(request.getfixturevalue("os_")[0], {f"f{i:03d}": "x" * 60 for i in range(600)})
        resp = srv.idx_get_event(event_id="d1", index=INDEX)
        return resp, [k for k in resp if re.fullmatch(r"f\d{3}", k)]
    if tool == "idx_status":
        c, _ = request.getfixturevalue("os_")
        c.cluster.health.return_value = {"status": "green", "number_of_nodes": 1}
        name = "case-0123abcdef01-" + "z" * 30
        c.cat.indices.return_value = [{"index": f"{name}-{i:04d}", "docs.count": "1",
                                       "status": "open"} for i in range(600)]  # fmt: skip
        resp = srv.idx_status()
        return resp, resp.get("indices", [])
    if tool == "idx_case_summary":
        from opensearch_mcp import case_scope

        mp.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
        big = _summary_cluster(TYPES, 150, "field")
        resp = request.getfixturevalue("run")(big, "idx_case_summary", case="acme",
                                              include_fields=True)  # fmt: skip
        return resp, list(resp.get("fields_per_type", {}))
    if tool == "idx_ingest_status":
        _ingests(mp, _runs_45())
        resp = srv.idx_ingest_status()
        return resp, resp.get("ingests", [])
    request.getfixturevalue("machines")(58)
    resp = srv.idx_host_inventory()
    return resp, resp.get("machines", [])


PAGED = ["idx_case_summary", "idx_get_event", "idx_host_inventory", "idx_ingest_status",
         "idx_status", *sorted(LISTS)]  # fmt: skip


@pytest.mark.parametrize("tool", PAGED)
def test_each_paged_reply_counts_the_entries_of_the_list_it_carries_and_fits(request, tool):
    resp, listed = _counted(request, tool)
    assert len(_sent(resp)) <= LIMIT and "returned" in resp, sorted(resp)
    assert resp["returned"] == len(listed), (resp["returned"], len(listed))


def test_a_none_fit_ingest_with_runs_listed_names_run_id_in_words(monkeypatch):
    done = [{"name": "evtx", "status": "complete", "indexed": 100}]
    _ingests(monkeypatch, [_ingest(f"run{i:04d}", done) for i in range(70)])
    resp = srv.idx_ingest_status(offset=5)  # past each run's one row: runs listed, no rows
    note = resp["too_large"]
    assert resp["ingests"] and not WRITTEN.findall(note) and "run_id parameter" in note, note
    (one,) = srv.idx_ingest_status(run_id="run0007")["ingests"]
    assert one["run_id"] == "run0007" and len(one["checklist"]) == 1


# --- a cut value: a place named only where the value is a document's ----------

LONG = 40_016  # a bucket key as long as the ScriptBlockText one measured


def _bucket_answer(c, own):
    buckets = [{"key": "k" * LONG, "doc_count": 3}]
    c.search.return_value = {"hits": {"total": {"value": 9}, "hits": []},
                             "aggregations": {own: {"buckets": buckets}}}  # fmt: skip


def _a_document(c):  # a search hit's value: whole from idx_get_event, by its field
    _hits(c, 1, "v" * LONG, fields=1)
    return srv.idx_search(query="*", index=INDEX, compact=False), "results[0].f0"


def _a_bucket_key(c):  # an aggregation's key: no document holds it as the reply gives it
    _bucket_answer(c, "agg")
    return srv.idx_aggregate("host.name", index=INDEX), "buckets[0].key"


def _a_field_value(c):  # field_values' value: the same, by its own key
    _bucket_answer(c, "values")
    return srv.idx_field_values("host.name", index=INDEX), "values[0].value"


SHAPES = {"a document": _a_document, "an aggregate bucket": _a_bucket_key,
          "a field_values value": _a_field_value}  # fmt: skip


@pytest.mark.parametrize("shape", list(SHAPES))
def test_a_cut_value_names_a_place_only_when_it_is_a_documents(os_, shape):  # noqa: F811
    c, _ = os_
    resp, path = SHAPES[shape](c)
    note = resp["_note"]
    assert resp["_cut"] == {path: LONG} and "(path: length)" in note, (resp["_cut"], note)
    assert LEFT.search(note) and not WRITTEN.findall(note), note
    if shape == "a document":
        assert "idx_get_event" in note and "field parameter" in note, note
        c.get.return_value = c.search.return_value["hits"]["hits"][0]
        pages = _walk(lambda at: srv.idx_get_event(event_id="d0", index=INDEX, field="f0",
                                                   offset=at))  # fmt: skip
        assert "".join(p["value"] for p in pages) == "v" * LONG
    else:  # no place: what it is, and the next step this tool offers
        assert "idx_get_event" not in note and "no place" in note, note
        _next_step(note, {"an aggregate bucket": "idx_aggregate"}.get(shape, "idx_field_values"))


def test_a_reply_with_both_kinds_cut_names_the_place_for_a_documents_alone():
    out = srv._cut_to({"results": [{"_id": "d0", "f0": "v" * 300}], "hint": "h" * 300}, 100,
                      docs=("results",), tool="idx_search")  # fmt: skip
    note = out["_note"]
    assert out["_cut"] == {"results[0].f0": 300, "hint": 300} and not WRITTEN.findall(note)
    doc, rest = note.split("Those under results: ")[1].split(". This reply names no place")
    assert "idx_get_event" in doc and "the others whole" in rest and "idx_" not in rest, note
    assert rest.endswith(srv._CUT_TIPS["idx_search"]), note


# --- a cut value no place holds whole: the next step its own route offers -----

STEP = re.compile(r"no place that holds (?:them|the others) whole: (.+)$")
NAMED = re.compile(r"(?:this tool's|its) (\w+)(?: and (\w+))? parameters?")


def _cut_status(request):  # a warning naming red indices: each is listed whole on a page
    c, _ = request.getfixturevalue("os_")
    c.cluster.health.return_value = {"status": "green", "number_of_nodes": 1}
    rows = [{"index": f"case-0123abcdef01-evtx-{'w' * 90}-{i:04d}", "store.size": "1kb",
             "docs.count": None if i < 8 else "1", "status": "open"}
            for i in range(600)]  # fmt: skip
    c.cat.indices.return_value = rows
    red = [r["index"] for r in rows if r["docs.count"] is None]

    def step():  # the red indices, each whole, from the pages its offset parameter returns
        pages = _walk(lambda at: srv.idx_status(offset=at))
        return [i["index"] for p in pages for i in p["indices"] if i["docs"] is None] == red

    return srv.idx_status, "warnings[0]", lambda r: r["warnings"][0], step


def _cut_case_summary(request):  # one host id of 3000 among 21: whole from a later type on
    summary = request.getfixturevalue("run")
    hosts = _many_hosts(request.getfixturevalue("monkeypatch"), 20) + ["z" * 3000]

    def call(**k):
        return summary(_HostsCluster(hosts, TYPES), "idx_case_summary", case="acme", **k)

    return call, "hosts[20]", lambda r: r["hosts"][20], lambda: call(offset=11)


def _cut_ingest_status(request):  # 8 runs each with a 5000-character error: one run alone
    runs = [_ingest(f"run{i}", [{"name": "evtx", "status": "failed", "error": "e" * 5000}])
            for i in range(8)]  # fmt: skip
    _ingests(request.getfixturevalue("monkeypatch"), runs)
    value = lambda r: r["ingests"][0]["checklist"][0]["detail"]  # noqa: E731
    return (
        srv.idx_ingest_status,
        "ingests[0].checklist[0].detail",
        value,
        lambda: srv.idx_ingest_status(run_id="run0"),
    )


def _cut_detections(request):  # 200 findings with 2000-character rule names: 10 of them
    c, _ = request.getfixturevalue("os_")
    _detections(c, 200, "q" * 2000)

    def step():  # the answer to a limit of 10
        _detections(c, 10, "q" * 2000)
        return srv.idx_list_detections(limit=10)

    value = lambda r: r["findings"][0]["rules"][0]["name"]  # noqa: E731
    return lambda: srv.idx_list_detections(limit=500), "findings[0].rules[0].name", value, step


def _cut_timeline(request):  # 3000 buckets, its hint echoing a 2000-character query: 300
    c, _ = request.getfixturevalue("os_")

    def answer(n):
        b = [{"key_as_string": f"2026-01-01T{i:06d}", "key": i, "doc_count": i} for i in range(n)]
        c.search.return_value = {"hits": {"total": {"value": 9}}, "aggregations": {
            "timeline": {"buckets": b}, "early": {"doc_count": 4}}}  # fmt: skip

    def step():  # the answer to a day's interval: a tenth of the buckets
        answer(300)
        return srv.idx_timeline(query="a" * 2000, index=INDEX, interval="1d")

    answer(3000)
    call = lambda: srv.idx_timeline(query="a" * 2000, index=INDEX)  # noqa: E731
    return call, "hint", lambda r: r["hint"], step


def _cut_host_inventory(request):  # a 3000-character raw name on the first machine: 5 of 59
    request.getfixturevalue("machines")(58)
    d = wc.case_dir_for(srv._get_active_case())
    hi.get_or_mint(d, "kansa", "a" * 3000, evidence="host.name in case-kansa-0")
    value = lambda r: r["machines"][0]["names"][0]["raw"]  # noqa: E731
    return (
        srv.idx_host_inventory,
        "machines[0].names[0].raw",
        value,
        lambda: srv.idx_host_inventory(limit=5),
    )


CUTS = {"idx_status": _cut_status, "idx_case_summary": _cut_case_summary,
        "idx_ingest_status": _cut_ingest_status, "idx_list_detections": _cut_detections,
        "idx_timeline": _cut_timeline, "idx_host_inventory": _cut_host_inventory}  # fmt: skip


def _whole(monkeypatch, call):  # the reply under a limit nothing reaches: no value cut
    _limit(monkeypatch, 10**9)
    try:
        return call()
    finally:
        _limit(monkeypatch, LIMIT)


def _next_step(note, tool):  # the step after "no place", each parameter its own
    step = STEP.search(note)
    assert step, note  # a next step, not "no place" alone
    named = {p for m in NAMED.finditer(step[1]) for p in m.groups() if p}
    assert named and named <= set(inspect.signature(getattr(srv, tool)).parameters), step[1]
    assert step[1] == srv._CUT_TIPS[tool].lstrip(": "), (step[1], tool)


@pytest.mark.parametrize("tool", list(CUTS))
def test_a_cut_value_no_place_holds_says_its_length_and_the_routes_next_step(
    request, monkeypatch, tool
):
    call, path, value, step = CUTS[tool](request)
    whole = value(_whole(monkeypatch, call))
    resp = call()
    note = resp["_note"]
    assert len(_sent(resp)) <= LIMIT and resp["_cut"][path] == len(whole) > 500, resp["_cut"]
    assert LEFT.search(note) and not WRITTEN.findall(note) and "idx_get_event" not in note
    _next_step(note, tool)
    again = step()  # the step it names: the value whole, or each name in it whole
    assert again is True or ("_cut" not in again and value(again) == whole), again.get("_cut")


def test_a_search_cuts_both_kinds_and_names_a_place_for_each(os_, monkeypatch):  # noqa: F811
    c, _ = os_
    c.indices.validate_query.return_value = {"valid": True, "explanations": [
        {"index": INDEX, "valid": True, "explanation": "+event.code:4688 host.name:" + "r" * 600}
    ]}  # fmt: skip
    _hits(c, 200, "v" * 2000, fields=1)

    def call(limit=200):
        return srv.idx_search(query="*", index=INDEX, compact=False, limit=limit)

    whole = _whole(monkeypatch, call)["query_note"]
    resp = call()
    note = resp["_note"]
    assert resp["_cut"]["results[0].f0"] == 2000 and resp["_cut"]["query_note"] == len(whole)
    doc, rest = note.split("Those under results: ")[1].split(". This reply names no place")
    assert "idx_get_event" in doc and "idx_get_event" not in rest and not WRITTEN.findall(note)
    _next_step(note, "idx_search")
    _hits(c, 10, "v" * 2000, fields=1)  # the answer to a limit of 10
    assert call(limit=10)["query_note"] == whole


def test_each_routes_next_step_names_only_its_own_parameters_in_words():
    assert set(CUTS) | {"idx_search"} <= set(srv._CUT_TIPS), sorted(srv._CUT_TIPS)
    for tool, tip in srv._CUT_TIPS.items():
        named = {p for m in NAMED.finditer(tip) for p in m.groups() if p}
        assert named <= set(inspect.signature(getattr(srv, tool)).parameters), (tool, named)
        assert named and not WRITTEN.findall(tip.lstrip(": ")), (tool, tip)


@pytest.mark.parametrize("bad", ["call again with offset=next_offset",
                                 "idx_aggregate(field='host.id')", "field=<name> gets each",
                                 "run_id=<a run's run_id>", "event.code:4624",
                                 "this tool returns them with offset = next_offset",
                                 'ask again with {"offset": 220}',
                                 "set offset := next_offset"])  # fmt: skip
def test_control_the_check_catches_each_written_form(bad):
    assert WRITTEN.findall(bad), bad


def test_control_a_note_in_words_passes_the_check():
    good =("6 of 58 machines fit the 32,000-byte reply limit; the rest are left out: this tool "
            "returns them from its offset parameter set to this reply's next_offset")  # fmt: skip
    assert not WRITTEN.findall(good) and LEFT.search(good) and WHERE.search(good)
