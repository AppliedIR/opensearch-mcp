"""A query's reply fits the smallest client limit, as whole entries.

A client shows a tool's reply only up to a size: Claude Code 50,000
characters (over that, an error and no data), Codex 40,000 bytes (over that,
the middle cut out, so the JSON breaks). idx_search's default 50 compact 4624
hits came to 72,399 characters, and 19 hits carrying CJK text to 38,189
characters but 58,329 bytes. Every reply that can pass sift_common's
REPLY_BYTES of FastMCP's own serialization is cut to the most whole entries
of its list that fit, with returned, next_offset when the tool pages, and a
note. Replies with no list have their own way to the rest: idx_get_event cuts
its longest values and returns one whole by field and offset; the case
summary pages its fields by artifact type; idx_status its indices;
idx_ingest_status each checklist; idx_host_inventory each of its lists. The
audit entry records the records the AI was given. The client is a mock; the
audit log is captured.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pydantic_core
import pytest
import sift_common
import test_partial_shard_answers as psa
from _mapping_shapes import get_mapping, serve
from sift_common.audit import AuditOutcome, CaseResolution
from test_partial_shard_answers import run  # noqa: F401 (a fixture)

import opensearch_mcp.server as srv
from opensearch_mcp import ingest_status

INDEX = "case-0123abcdef01-evtx-0"
LIMIT = 32_000  # under Codex's 40,000 bytes, with room for its own wrapper
CJK = "見積書データ签名報告書顧客一覧請求書契約書"
TEXTS = pytest.mark.parametrize("text", ["x" * 400, CJK * 20], ids=["ascii", "multibyte"])


def _hit(n, text="x" * 400, fields=3):
    src = {"event.code": "4688", "host.name": "RD01", "vhir.ingest_audit_id": f"x-{n:03d}"}
    src.update({f"f{i}": text for i in range(fields)})
    return {"_id": f"d{n}", "_index": INDEX, "_source": src}


@pytest.fixture
def os_(monkeypatch):
    c = MagicMock()
    c.cat.indices.return_value = [{"index": INDEX, "status": "open"}]
    serve(c, {INDEX: {"@timestamp": "date", "host.name": "keyword"}}, cat=False)
    logged = []
    monkeypatch.setattr(srv, "_get_os", lambda: c)
    monkeypatch.setattr(srv, "_get_active_case", lambda: None)
    monkeypatch.setattr(
        srv.audit, "record", lambda **kw: logged.append(kw) or AuditOutcome(audit_id="aid-9")
    )
    monkeypatch.setattr(srv, "_add_field_hint", lambda *a, **k: None)
    monkeypatch.setattr(srv, "_annotate_hosts", lambda *a, **k: None)
    monkeypatch.setattr(srv, "_resolve_index", lambda *a, **k: (INDEX, None))
    monkeypatch.setattr(srv, "_hayabusa_index", lambda **k: "")
    monkeypatch.setattr(srv, "_related_doc_params", lambda *a, **k: {})
    return c, logged


def _hits(c, n, text, fields=3):
    hits = [_hit(i, text, fields) for i in range(n)]
    c.search.return_value = {"hits": {"total": {"value": 900}, "hits": hits}}


def _buckets(own):
    def answer(c, n, text):
        buckets = [{"key": f"{i}{text}", "doc_count": 1} for i in range(n)]
        c.search.return_value = {"hits": {"total": {"value": 9}, "hits": []},
                                 "aggregations": {own: {"buckets": buckets}}}  # fmt: skip

    return answer


def _detections(c, n, text):
    found = [{"id": f"f{i}", "timestamp": 1, "index": INDEX, "related_doc_ids": ["d1"],
              "queries": [{"name": text, "tags": ["high"]}]} for i in range(n)]  # fmt: skip
    c.transport.perform_request.return_value = {"total_findings": 900, "findings": found}


# tool: (answer n entries of text, the call, the entries' key, whether it pages)
AT = {"index": INDEX, "limit": 500}
_search = lambda: srv.idx_search("*", index=INDEX, offset=100)  # noqa: E731
_aggregate = lambda: srv.idx_aggregate("host.name", **AT)  # noqa: E731
_values = lambda: srv.idx_field_values("host.name", **AT)  # noqa: E731
_listed = lambda: srv.idx_list_detections(offset=100, limit=500)  # noqa: E731
LISTS = {
    "idx_search": (_hits, _search, "results", True),
    "idx_aggregate": (_buckets("agg"), _aggregate, "buckets", False),
    "idx_field_values": (_buckets("values"), _values, "values", False),
    "idx_list_detections": (_detections, _listed, "findings", True),
}
# each tool's small reply at base, audit_id dropped:
# its keys, then its bytes for ascii and for multibyte
SMALL = {
    "idx_aggregate": (["buckets", "field", "query_note", "total_docs", "truncated"], 1067, 1867),
    "idx_field_values": (["field", "query_note", "truncated", "values"], 1287, 2087),
    "idx_list_detections": (["findings", "offset", "returned", "total"], 2863, 3663),
    "idx_search": (["compact", "note", "query_note", "results", "returned", "total"], 3400, 5800),
}


def _sent(resp):
    return pydantic_core.to_json(resp, fallback=str, indent=2)


def _limit(monkeypatch, n):
    """The reply limit, as the server and sift_common's fit_reply both read it."""
    monkeypatch.setattr(srv, "REPLY_BYTES", n, raising=False)
    monkeypatch.setattr(sift_common, "REPLY_BYTES", n, raising=False)


PAGES_MOST = 1000  # more pages than any walked reply has entries: a walk that never ends fails


def _walk(call):
    """Every page of call(offset) from 0 by next_offset; each fits the limit."""
    pages, at = [], 0
    while at is not None:
        assert len(pages) < PAGES_MOST, f"no last page in {PAGES_MOST}: next_offset {at}"
        page = call(at)
        assert len(_sent(page)) <= LIMIT, len(_sent(page))
        pages.append(page)
        at, last = page.get("next_offset"), at
        assert at is None or at > last, f"next_offset {at} after offset {last}"
    return pages


@TEXTS
@pytest.mark.parametrize("tool", sorted(LISTS))
def test_a_list_over_the_limit_returns_the_whole_entries_that_fit(os_, tool, text):
    c, logged = os_
    answer, call, key, pages = LISTS[tool]
    answer(c, 10, text[:40])  # control: a small reply is unchanged
    small = {k: v for k, v in call().items() if k != "audit_id"}
    keys, ascii, multibyte = SMALL[tool]
    assert sorted(small) == keys and len(small[key]) == 10
    assert len(_sent(small)) == (ascii if text[0] == "x" else multibyte)
    answer(c, 200, text)
    resp = call()
    sent = _sent(resp)
    n = resp["returned"]
    assert len(sent) <= LIMIT and 0 < n < 200 and len(resp[key]) == n
    answer(c, 200, text)
    assert json.loads(sent)[key] == json.loads(_sent(call()))[key][:n]  # whole, in order
    assert resp.get("next_offset") == (100 + n if pages else None)
    assert f"{n} of 200" in resp["page_note"]
    assert resp.get("truncated", True) is True
    assert logged[-1]["result_summary"].endswith(f"; {n} returned to fit")


def test_multibyte_text_is_cut_by_bytes_not_characters(os_, monkeypatch):
    c, _ = os_
    _hits(c, 20, CJK * 20, fields=2)
    _limit(monkeypatch, 10**9)
    whole = _sent(srv.idx_search(query="*", index=INDEX))
    assert len(whole.decode()) < LIMIT < len(whole)  # under the limit in characters only
    _limit(monkeypatch, LIMIT)
    resp = srv.idx_search(query="*", index=INDEX)
    assert len(_sent(resp)) <= LIMIT and resp["returned"] < 20


def test_a_search_records_only_the_records_it_returned(os_):
    c, logged = os_
    _hits(c, 50, "x" * 400)
    resp = srv.idx_search(query="*", index=INDEX)
    ids = [d["_id"] for d in logged[-1]["params"]["result_docs"]]
    assert ids == [r["_id"] for r in resp["results"]] and len(ids) == resp["returned"] < 50


@TEXTS
@pytest.mark.parametrize("tool", sorted(LISTS))
def test_a_70000_character_value_is_cut_and_the_replys_own_fields_stay(os_, tool, text):
    c, _ = os_
    answer, call, key, _ = LISTS[tool]
    if tool == "idx_search":  # compact cuts each value to 500 itself
        call = lambda: srv.idx_search("*", index=INDEX, offset=100, compact=False)  # noqa: E731
    answer(c, 1, text[:40])  # control: the same reply, small
    small = call()
    own = {k: v for k, v in small.items() if not isinstance(v, (list, dict)) and k != "audit_id"}
    answer(c, 1, (text * 2000)[:70_000])
    resp = call()
    assert len(_sent(resp)) <= LIMIT and "too_large" not in resp and len(resp[key]) == 1
    assert {k: resp.get(k) for k in own} == own  # status, totals: every field it had
    assert max(resp["_cut"].values()) >= 70_000 and "field=<name>" in resp["_note"]


def test_a_first_entry_over_the_limit_with_no_long_value_returns_none_and_names_it(os_):
    c, _ = os_
    _hits(c, 1, "x" * 400, fields=100)
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    assert resp["results"] == [] and resp["returned"] == 0 and "next_offset" not in resp
    assert resp["page_note"].startswith("none of the entries fit")
    assert resp["page_note"].endswith("idx_get_event takes each hit in not_returned")
    assert resp["not_returned"] == [{"_index": INDEX, "_id": "d0"}]  # what fetches it
    assert resp["total"] == 900 and len(_sent(resp)) <= LIMIT


def test_a_first_entry_with_a_50000_character_value_comes_back_cut_and_named(os_):
    c, _ = os_
    _hits(c, 1, "x" * 50_000, fields=1)
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    assert len(_sent(resp)) <= LIMIT and [r["_id"] for r in resp["results"]] == ["d0"]
    assert resp["_cut"] == {"results[0].f0": 50_000} and resp["results"][0]["f0"].endswith("...")


def test_a_long_value_outside_the_list_is_cut_and_every_entry_kept():
    pad = {"audit_id": "aid-9", "status": "ok", "pad": "y" * 40_000}
    resp, kept = srv._fit_pages(lambda n: {**pad, "rows": [1] * n}, 3, 0)
    assert kept == 3 and resp["rows"] == [1] * 3 and resp["_cut"] == {"pad": 40_000}
    assert resp["status"] == "ok" and len(_sent(resp)) <= LIMIT


def test_lists_that_are_not_paged_go_before_the_replys_own_fields():
    lines = {"audit_id": "aid-9", "status": "awaiting", "warnings": ["w" * 400] * 400}
    resp, kept = srv._fit_pages(lambda n: {**lines, "rows": [1] * n}, 3, 0)
    assert kept == 0 and resp["status"] == "awaiting" and "warnings" not in resp
    assert "bytes, over the 32,000" in resp["too_large"] and len(_sent(resp)) <= LIMIT


def test_a_reply_whose_own_fields_are_over_is_a_note():
    own = {"audit_id": "aid-9", "total": 7, **{f"k{i:05d}": i for i in range(4_000)}}
    resp, kept = srv._fit_pages(lambda n: {**own, "rows": [1] * n}, 3, 0)
    assert kept == 0 and set(resp) == {"audit_id", "total", "too_large"}
    assert "bytes, over the 32,000" in resp["too_large"] and len(_sent(resp)) <= LIMIT


def _docs(c, related):  # the documents the recorded findings name
    return {"docs": [d for r in related for d in r["related_doc_ids"]]}


def test_detections_cut_to_fit_record_only_the_findings_returned(os_, monkeypatch):
    c, logged = os_
    monkeypatch.setattr(srv, "_related_doc_params", _docs)
    _detections(c, 200, "x" * 400)
    for i, f in enumerate(c.transport.perform_request.return_value["findings"]):
        f["related_doc_ids"] = [f"d{i}"]
    resp = srv.idx_list_detections(limit=500)
    ids = [f["id"] for f in resp["findings"]]
    assert 0 < len(ids) < 200 and len(_sent(resp)) <= LIMIT
    params = logged[-1]["params"]
    assert [r["id"] for r in params["result_findings"]] == ids
    assert params["docs"] == [f"d{i[1:]}" for i in ids]


def test_detections_none_of_which_fits_record_no_finding(os_, monkeypatch):
    c, logged = os_
    asked = []  # the findings whose documents are looked up, per lookup

    def docs(c, related):
        asked.append([r["id"] for r in related])
        return _docs(c, related)

    monkeypatch.setattr(srv, "_related_doc_params", docs)
    rules = [{"name": f"r{j}" + "n" * 600, "tags": ["high", "t" * 600]} for j in range(60)]
    found = [{"id": f"f{i}", "timestamp": 1, "index": INDEX, "related_doc_ids": [f"d{i}"],
              "queries": rules} for i in range(5)]  # fmt: skip
    c.transport.perform_request.return_value = {"total_findings": 5, "findings": found}
    resp = srv.idx_list_detections(limit=5)
    assert resp["returned"] == 0 and not resp.get("findings") and len(_sent(resp)) <= LIMIT
    assert logged[-1]["params"]["result_findings"] == [] and logged[-1]["params"]["docs"] == []
    assert logged[-1]["result_summary"] == "5 findings; 0 returned to fit" and asked == [[]]


def _failed_shards(c, pad, hit):  # 140 failed indices: the reply alone near the limit
    failed = [f"{INDEX}-{i:03d}-" + "q" * 190 for i in range(140)] + ["p" * pad]
    shards = {"total": 141, "successful": 0, "failed": 141,
              "failures": [e for i in failed for e in psa.failures(i, "boom")]}  # fmt: skip
    c.search.return_value = {"_shards": shards, "hits": {"total": {"value": 1}, "hits": [hit]}}


def test_a_hit_none_of_which_fits_is_named_within_the_limit_or_the_note_says_narrow(os_):
    c, _ = os_
    named = 0
    for pad in range(0, 250, 10):  # the reply alone from far under to over the limit
        _failed_shards(c, pad, _hit(0))
        resp = srv.idx_search(query="*", index=INDEX)
        assert len(_sent(resp)) <= LIMIT, pad
        if resp.get("returned") == 0:
            note = resp.get("page_note", resp.get("too_large", ""))
            got = resp.get("not_returned")
            assert got == [{"_index": INDEX, "_id": "d0"}] or got is None and "narrow" in note
            named += bool(got)
    assert named


def test_a_hit_whose_id_alone_is_over_the_limit_is_not_named_and_the_note_says_narrow(os_):
    c, _ = os_
    _failed_shards(c, 0, {**_hit(0), "_id": "i" * 40_000})  # no id fits: none listed, not []
    resp = srv.idx_search(query="*", index=INDEX)
    assert "not_returned" not in resp and len(_sent(resp)) <= LIMIT
    assert "narrow" in resp.get("page_note", resp.get("too_large", ""))


def test_a_list_that_fits_only_cut_below_500_characters_keeps_every_entry():
    lines = [f"{i:03d}" + "w" * 600 for i in range(100)]  # over at 500 each, under at 100
    resp, kept = srv._fit_pages(lambda n: {"audit_id": "aid-9", "warnings": lines}, 0, 0)
    assert kept == 0 and "too_large" not in resp and len(_sent(resp)) <= LIMIT
    assert len(resp["warnings"]) == len(lines)
    assert resp["_cut"] == {f"warnings[{i}]": 603 for i in range(len(lines))}
    for shown, line in zip(resp["warnings"], lines):
        assert shown.endswith("...") and line.startswith(shown[:-3])
        assert 100 <= len(shown) - 3 < 500


# --- replies with no list of entries: each has a way to the rest ---------------


@TEXTS
def test_a_long_document_cuts_its_longest_values_and_field_returns_one_whole(os_, text):
    c, logged = os_
    c.get.return_value = _hit(1, text[:40], fields=2)  # control: a small document is whole
    small = srv.idx_get_event(event_id="d1", index=INDEX)
    assert small["f0"] == text[:40] and "_cut" not in small
    assert small["_note"].startswith("Full document")
    value = (text * 200)[:60_000]
    c.get.return_value = _hit(1, value, fields=2)
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    assert len(_sent(resp)) <= LIMIT
    assert resp["_cut"] == {"f0": len(value), "f1": len(value)}
    assert resp["f0"].endswith("...") and resp["host.name"] == "RD01"  # short values whole
    assert "field=<name>" in resp["_note"] and logged[-1]["audit_id"] == resp["audit_id"]
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, field="f0", offset=at))
    assert len(pages) > 1 and "".join(p["value"] for p in pages) == value
    assert {p["length"] for p in pages} == {len(value)} and pages[0]["offset"] == 0


def test_a_field_the_document_lacks_is_an_error(os_):
    c, _ = os_
    c.get.return_value = _hit(1)
    resp = srv.idx_get_event(event_id="d1", index=INDEX, field="nope")
    assert "no field 'nope'" in resp["error"]


TYPES = [f"type{i:02d}" for i in range(12)]


def _summary_cluster(types, fields, name):
    indices = [f"case-acac00000001-{t}-0" for t in types]
    c = psa.Cluster(psa.WHOLE, indices=indices)
    mapped = get_mapping({i: {f"{name}{j:03d}": "keyword" for j in range(fields)}
                          for i in indices})  # fmt: skip
    c.indices = SimpleNamespace(get_mapping=lambda index, **k: mapped("*", **k))
    return c


@pytest.mark.parametrize("name", ["field", "字段名称"], ids=["ascii", "multibyte"])
def test_the_case_summary_pages_its_fields_by_whole_artifact_type(run, monkeypatch, name):  # noqa: F811
    from opensearch_mcp import case_scope

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    ask = dict(case="acme", include_fields=True)
    small = run(_summary_cluster(TYPES[:2], 3, name), "idx_case_summary", **ask)
    assert sorted(small["fields_per_type"]) == TYPES[:2] and "page_note" not in small
    big = _summary_cluster(TYPES, 150, name)
    pages = _walk(lambda at: run(big, "idx_case_summary", offset=at, **ask))
    assert len(pages) > 1 and all(p["total_docs"] == 12 for p in pages)
    walked = [t for p in pages for t in p["fields_per_type"]]
    assert walked == TYPES  # each type once, in name order
    assert all(len(f) == 150 for p in pages for f in p["fields_per_type"].values())


@TEXTS
def test_idx_status_pages_its_indices(os_, text):
    c, _ = os_
    c.cluster.health.return_value = {"status": "green", "number_of_nodes": 1}

    def indices(n):
        return [{"index": f"case-0123abcdef01-{text[:30]}-{i:04d}", "docs.count": "1",
                 "store.size": "1kb", "status": "open"} for i in range(n)]  # fmt: skip

    c.cat.indices.return_value = indices(5)  # control
    small = srv.idx_status()
    assert len(small["indices"]) == 5 and "page_note" not in small
    c.cat.indices.return_value = indices(600)
    pages = _walk(lambda at: srv.idx_status(offset=at))
    walked = [i["index"] for p in pages for i in p["indices"]]
    assert len(pages) > 1 and walked == sorted(i["index"] for i in indices(600))
    assert {p["total_indices"] for p in pages} == {600}


@TEXTS
def test_idx_status_cuts_a_70000_character_index_name_and_keeps_the_cluster(os_, text):
    c, _ = os_
    c.cluster.health.return_value = {"status": "green", "number_of_nodes": 1}
    name = "case-0123abcdef01-" + (text * 2000)[:70_000]
    c.cat.indices.return_value = [{"index": name, "docs.count": "1", "status": "open"}]
    resp = srv.idx_status()
    assert len(_sent(resp)) <= LIMIT and "too_large" not in resp
    assert resp["cluster_status"] == "green" and resp["total_indices"] == 1
    assert resp["_cut"] == {"indices[0].index": len(name)} and len(resp["indices"]) == 1


def test_the_case_summary_cuts_a_70000_character_field_name_and_keeps_its_totals(run, monkeypatch):  # noqa: F811
    from opensearch_mcp import case_scope

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    resp = run(_summary_cluster(TYPES[:1], 1, "f" * 70_000), "idx_case_summary", case="acme",
               include_fields=True)  # fmt: skip
    assert len(_sent(resp)) <= LIMIT and "too_large" not in resp and resp["total_docs"] == 1
    assert list(resp["fields_per_type"]) == TYPES[:1] and 70_003 in resp["_cut"].values()


@TEXTS
def test_ingest_status_pages_each_checklist(tmp_path, monkeypatch, text):
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.setattr(srv, "_get_active_case", lambda: None)

    def write(hosts, arts):
        rows = [{"hostname": f"host{h:02d}", "artifacts": [
            {"name": f"{text[:20]}-{a:02d}", "status": "complete", "indexed": 9}
            for a in range(arts)]} for h in range(hosts)]  # fmt: skip
        ingest_status.write_status("c-many", 99999999, "r", "complete", rows, {"indexed": 9}, "t0")
        return [(r["hostname"], a["name"]) for r in rows for a in r["artifacts"]]

    write(1, 3)  # control
    (small,) = srv.idx_ingest_status(case_id="c-many")["ingests"]
    assert len(small["checklist"]) == 3 and "checklist_total" not in small
    every = write(20, 30)
    pages = _walk(lambda at: srv.idx_ingest_status(case_id="c-many", offset=at))
    walked = [(r["host"], r["artifact"]) for p in pages for r in p["ingests"][0]["checklist"]]
    assert len(pages) > 1 and walked == every
    assert {p["ingests"][0]["checklist_total"] for p in pages[:-1]} == {600}


def _ingests(monkeypatch, ingests):
    monkeypatch.setattr(ingest_status, "read_active_ingests", lambda: ingests)
    monkeypatch.setattr(srv, "_get_active_case", lambda: None)


def _ingest(run_id, artifacts):
    return {"case_id": "c1", "status": "complete", "pid": 1, "run_id": run_id,
            "elapsed_seconds": 60, "totals": {"indexed": 100, "hosts_total": 1},
            "hosts": [{"hostname": f"{run_id}-HOST", "artifacts": artifacts}]}  # fmt: skip


@TEXTS
def test_ingest_status_cuts_a_70000_character_error_and_keeps_its_state(monkeypatch, text):
    long = (text * 2000)[:70_000]
    failed = {"name": "evtx", "status": "failed", "error": long}
    _ingests(monkeypatch, [_ingest("runL", [failed])])
    resp = srv.idx_ingest_status()
    assert len(_sent(resp)) <= LIMIT and "too_large" not in resp
    (s,) = resp["ingests"]
    said = ("complete", "runL", "Ingest complete with 1 error(s).")
    assert (s["status"], s["run_id"], s["message"]) == said
    assert len(s["checklist"]) == 1 and len(s["errors"]) == 1
    assert {70_000, len(f"runL-HOST/evtx: {long}")} <= set(resp["_cut"].values())


# --- what a cut keeps: ids whole, cuts visible, counts as they were -----------


def test_ids_up_to_512_characters_stay_whole_beside_cut_values(os_):
    c, _ = os_
    ids = [f"{n:03d}" + "i" * 509 for n in range(40)]  # OpenSearch's own _id limit: 512
    hits = [{"_id": i, "_index": INDEX, "_source": {"f0": "x" * 70_000}} for i in ids]
    c.search.return_value = {"hits": {"total": {"value": 40}, "hits": hits}}
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    got = json.loads(_sent(resp))["results"]  # values cut to 500: shorter than each id
    assert 0 < len(got) < 40 and len(_sent(resp)) <= LIMIT
    assert [(r["_id"], r["_index"]) for r in got] == [(i, INDEX) for i in ids[: len(got)]]
    assert resp["_cut"] == {f"results[{n}].f0": 70_000 for n in range(len(got))}


BUCKETS = {"idx_aggregate": ("agg", _aggregate, "buckets", "key"),
           "idx_field_values": ("values", _values, "values", "value")}  # fmt: skip


@pytest.mark.parametrize("tool", sorted(BUCKETS))
def test_a_cut_bucket_key_shows_its_cut_and_is_named(os_, tool):
    c, _ = os_
    own, call, key, name = BUCKETS[tool]
    long = "k" * 70_000
    buckets = [{"key": long, "doc_count": 7}]
    c.search.return_value = {"hits": {"total": {"value": 9}, "hits": []},
                             "aggregations": {own: {"buckets": buckets}}}  # fmt: skip
    resp = call()
    (b,) = resp[key]
    assert b[name].endswith("...") and long.startswith(b[name][:-3])
    assert resp["_cut"] == {f"{key}[0].{name}": 70_000} and len(_sent(resp)) <= LIMIT


def test_a_cut_leaves_every_count_and_total_as_it_was(os_):
    c, _ = os_
    counts = [9, 7, 5]

    def answer(first):
        buckets = [{"key": k, "doc_count": n} for k, n in zip([first, "b", "c"], counts)]
        c.search.return_value = {"hits": {"total": {"value": 21}, "hits": []},
                                 "aggregations": {"agg": {"buckets": buckets}}}  # fmt: skip

    answer("a")  # control: nothing cut
    small = _aggregate()
    answer("a" * 70_000)
    resp = _aggregate()
    assert "_cut" in resp and resp["total_docs"] == small["total_docs"] == 21
    assert [b["count"] for b in resp["buckets"]] == [b["count"] for b in small["buckets"]]


# --- the reply as recorded, and each tool's own cut ---------------------------


def test_the_saved_response_is_the_reply_as_cut(os_, monkeypatch, tmp_path):
    c, _ = os_
    case = tmp_path / "case1"
    (case / "audit").mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: case1\n")
    monkeypatch.setattr(srv.audit, "resolve", lambda *a, **k: CaseResolution("case", str(case)))
    _hits(c, 200, "x" * 400)
    resp = srv.idx_search("*", index=INDEX)
    saved = case / "extractions" / resp["audit_id"] / "response.json"
    assert len(_sent(resp)) <= LIMIT and 0 < resp["returned"] < 200
    assert json.loads(saved.read_text()) == json.loads(json.dumps(resp, default=str))


def test_a_reply_not_recorded_is_cut_and_says_so(os_, monkeypatch):
    c, _ = os_
    monkeypatch.setattr(srv.audit, "record", lambda **kw: AuditOutcome("no_case"))
    _hits(c, 200, "x" * 400)
    resp = srv.idx_search("*", index=INDEX)
    assert resp["audit"].startswith("not recorded") and "audit_id" not in resp
    assert len(_sent(resp)) <= LIMIT and 0 < resp["returned"] < 200  # room for the note


# Each way a call's entry ends, with a long note: a case path of 4,000 characters
# (PATH_MAX is 4,096), an error naming one twice (a rename's two paths)
LONG = "/cases/" + "/".join(["d" * 249] * 16)
OUTCOMES = {
    "recorded": AuditOutcome(audit_id="aid-9"),
    "no_case": AuditOutcome("no_case"),
    "case_gone": AuditOutcome("case_gone", detail=LONG),
    "write_failed": AuditOutcome("write_failed", detail=f"[Errno 28] No space: {LONG} -> {LONG}"),
}


def _note(outcome):
    """The words a reply not recorded carries, as sift_common writes them."""
    said = outcome.note({})
    return said.get("audit") or said.get("warning", "")


@pytest.mark.parametrize("kind", sorted(OUTCOMES))
def test_a_large_reply_fits_on_every_audit_outcome_with_its_note_whole(os_, monkeypatch, kind):
    c, _ = os_
    monkeypatch.setattr(srv.audit, "record", lambda **kw: OUTCOMES[kind])
    _hits(c, 200, "x" * 400)
    resp = srv.idx_search("*", index=INDEX)
    assert len(_sent(resp)) <= LIMIT and 0 < resp["returned"] < 200
    if kind == "recorded":
        assert resp["audit_id"].startswith("opensearch-") and "warning" not in resp
    else:
        assert _note(OUTCOMES[kind]) == resp.get("audit", resp.get("warning"))


def test_a_response_not_saved_fits_with_its_whole_error_text(os_, monkeypatch, tmp_path):
    c, _ = os_
    case = tmp_path.joinpath(*["d" * 200] * 17)  # the error names this path
    case.mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: c\n")
    (case / "extractions").write_text("")  # a file: the response's folder is not made
    monkeypatch.setattr(srv.audit, "resolve", lambda *a, **k: CaseResolution("case", str(case)))
    _hits(c, 200, "x" * 400)
    resp = srv.idx_search("*", index=INDEX)
    assert f"File exists: '{case / 'extractions'}'" in resp["warning"]
    assert resp["warning"].startswith("Audit write failed") and len(resp["warning"]) > 3_500
    assert len(_sent(resp)) <= LIMIT and 0 < resp["returned"] < 200 and "audit_id" not in resp


@pytest.mark.parametrize("kind", ["case_gone", "write_failed"])
def test_a_documents_own_70000_character_warning_is_cut_and_the_note_kept(os_, monkeypatch, kind):
    c, _ = os_
    monkeypatch.setattr(srv.audit, "record", lambda **kw: OUTCOMES[kind])
    src = {"event.code": "4104", "warning": "w" * 70_000}  # the evidence's field, not the tool's
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": src}
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    assert len(_sent(resp)) <= LIMIT and resp["_cut"] == {"warning": 70_000}
    tool, note = resp["warning"].split("... | ")  # the most of the document's that fits, cut
    assert tool == "w" * len(tool) and 500 <= len(tool) and note == _note(OUTCOMES[kind])


# Guard row: the note is never cut, so a
# note over REPLY_BYTES on its own comes back whole and the reply is over by the note. Its
# detail is configuration only, never evidence.
def test_a_note_over_the_limit_alone_comes_back_whole_with_the_total(os_, monkeypatch):
    c, _ = os_
    gone = AuditOutcome("case_gone", detail="/" + "d" * 40_000)  # a pointer file holds any text
    monkeypatch.setattr(srv.audit, "record", lambda **kw: gone)
    _hits(c, 200, "x" * 400)
    resp = srv.idx_search("*", index=INDEX)
    assert set(resp) == {"total", "too_large", "warning"}  # no id fits: no empty list, it says
    assert resp["warning"] == _note(gone) and "narrow" in resp["too_large"]
    assert LIMIT < len(_sent(resp)) < len(_note(gone)) + 1_000  # over by the note alone


def test_a_documents_70000_character_total_is_cut_when_only_the_totals_fit(os_):
    c, _ = os_
    src = {**{f"k{i:05d}": i for i in range(4_000)}, "total": "t" * 70_000}
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": src}
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    assert len(_sent(resp)) <= LIMIT and resp["total"] == "t" * 100 + "..."
    assert set(resp) == {"total", "_cut", "_note", "too_large", "audit_id"}


def test_an_object_value_that_is_cut_is_named_by_its_field(os_):
    c, _ = os_
    data = {"ScriptBlockText": "s" * 40_000, "Path": "C:\\x.ps1"}
    src = {"event.code": "4104", "host.name": "RD01", "message": "m" * 30_000,
           "winlog.event_data": data}  # fmt: skip
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": src}
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    assert len(_sent(resp)) <= LIMIT and set(resp["_cut"]) == {"winlog.event_data", "message"}
    assert resp["winlog.event_data"].startswith('{"ScriptBlockText": "sss')  # its JSON text


def test_a_document_of_many_short_fields_is_the_note_and_its_audit_id(os_):
    c, _ = os_
    src = {f"k{i:05d}": i for i in range(4_000)}  # no long value to cut: the fields alone are over
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": src}
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    assert set(resp) == {"audit_id", "too_large"} and len(_sent(resp)) <= LIMIT
    assert "bytes, over the 32,000" in resp["too_large"]


def test_ingest_status_walks_the_checklist_of_every_ingest(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    monkeypatch.setattr(srv, "_get_active_case", lambda: None)

    def write(pid, hosts, arts):
        rows = [{"hostname": f"h{pid % 10}{h:02d}", "artifacts": [
            {"name": f"art-{'y' * 20}-{a:02d}", "status": "complete", "indexed": 9}
            for a in range(arts)]} for h in range(hosts)]  # fmt: skip
        ingest_status.write_status("c-two", pid, "r", "complete", rows, {"indexed": 9}, "t0")
        return [(r["hostname"], a["name"]) for r in rows for a in r["artifacts"]]

    every = [write(11111111, 1, 3), write(22222222, 20, 30)]  # the shorter run sorts first
    pages = _walk(lambda at: srv.idx_ingest_status(case_id="c-two", offset=at))
    for k in (0, 1):  # each ingest's checklist, once and in order
        walked = [(r["host"], r["artifact"]) for p in pages for r in p["ingests"][k]["checklist"]]
        assert walked == every[k]


def _indices(c, reverse=False):
    c.cluster.health.return_value = {"status": "green", "number_of_nodes": 1}
    rows = [{"index": f"case-0123abcdef01-{'z' * 30}-{i:04d}", "docs.count": "1",
             "store.size": "1kb", "status": "open"} for i in range(600)]  # fmt: skip
    c.cat.indices.return_value = rows[::-1] if reverse else rows
    return sorted(r["index"] for r in rows)


def test_idx_status_records_how_many_indices_it_returned(os_):
    c, logged = os_
    _indices(c)
    resp = srv.idx_status(offset=0)
    entry = [e for e in logged if e.get("tool") == "idx_status"][-1]
    assert entry["result_summary"].endswith(f"; {resp['returned']} returned to fit")


def test_idx_status_pages_indices_given_out_of_order_in_name_order(os_):
    c, _ = os_
    want = _indices(c, reverse=True)
    pages = _walk(lambda at: srv.idx_status(offset=at))
    assert [i["index"] for p in pages for i in p["indices"]] == want


def test_fit_reply_returns_the_most_entries_that_fit():
    size = lambda r: len(json.dumps(r).encode())  # noqa: E731
    page = lambda n: {"rows": ["x" * 97] * n}  # noqa: E731
    out, n = sift_common.fit_reply(page, 1000, size)
    assert size(page(n)) <= sift_common.REPLY_BYTES < size(page(n + 1)) and out == page(n)
    assert sift_common.fit_reply(page, 3, size) == (page(3), None)  # all fit: not cut


def test_a_timeline_over_the_limit_returns_its_first_whole_buckets(os_):
    c, _ = os_
    b = [{"key_as_string": f"2026-01-01T{i:06d}", "key": i, "doc_count": i} for i in range(3000)]
    c.search.return_value = {"hits": {"total": {"value": 9}},
                             "aggregations": {"timeline": {"buckets": b}}}  # fmt: skip
    resp = srv.idx_timeline(index=INDEX)
    n = resp["returned"]
    assert len(_sent(resp)) <= LIMIT and 0 < n < 3000 and len(resp["buckets"]) == n
    assert resp["buckets"][-1]["time"] == b[n - 1]["key_as_string"]


def test_detections_filtered_by_severity_are_cut_with_no_next_offset(os_):
    c, _ = os_
    _detections(c, 200, "x" * 400)
    resp = srv.idx_list_detections(severity="high", offset=0, limit=500)
    assert len(_sent(resp)) <= LIMIT and 0 < resp["returned"] < 200
    assert "next_offset" not in resp  # filtered here, after the cluster's paging


# --- the reply is sent once: no tool has an output schema -----------------------


def test_no_tool_has_an_output_schema_so_its_reply_is_sent_once():
    """A tool with an output schema has FastMCP send its reply twice, as text
    and as structuredContent, and REPLY_BYTES measures the text alone; a bare
    dict has none."""
    tools = asyncio.run(srv.server.list_tools())
    assert tools and [t.name for t in tools if t.outputSchema] == []


# --- the manifest pins the sift-common with fit_reply (guard: v2 backlog) -------


def test_the_manifest_pins_a_sift_common_with_fit_reply():
    pyproject = (Path(__file__).parents[1] / "pyproject.toml").read_text()
    pin = re.search(r'"sift-common>=([\d.]+)",', pyproject)
    assert pin and tuple(map(int, pin[1].split("."))) >= (0, 6, 6, 3)
