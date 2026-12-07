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
import tracemalloc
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


def test_a_walk_with_no_last_page_fails_naming_the_offset():
    """A pager whose next_offset keeps rising and never ends fails the walk at
    PAGES_MOST pages; it never hangs. The stub stops itself a little past that,
    so a walk without the bound fails here on that stop instead."""
    asked = []

    def pager(at):
        asked.append(at)
        if len(asked) > PAGES_MOST + 5:
            raise RuntimeError("the walk asked past PAGES_MOST pages")
        return {"next_offset": at + 1}

    with pytest.raises(AssertionError, match=f"no last page in {PAGES_MOST}: next_offset"):
        _walk(pager)
    assert len(asked) == PAGES_MOST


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
    assert max(resp["_cut"].values()) >= 70_000
    assert ("idx_get_event" in resp["_note"]) == (key == "results")  # a document's only


def test_a_first_entry_over_the_limit_with_no_long_value_returns_none_and_names_it(os_):
    c, _ = os_
    _hits(c, 1, "x" * 120, fields=400)  # over even with each value cut to 100 characters
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    assert resp["results"] == [] and resp["returned"] == 0 and "next_offset" not in resp
    assert resp["page_note"].startswith("none of the entries fit")
    assert resp["page_note"].endswith("by its _index and _id in not_returned")
    assert resp["not_returned"] == [{"_index": INDEX, "_id": "d0"}]  # what fetches it
    assert resp["total"] == 900 and len(_sent(resp)) <= LIMIT


def test_a_first_entry_with_a_50000_character_value_comes_back_cut_and_named(os_):
    c, _ = os_
    _hits(c, 1, "x" * 50_000, fields=1)
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    assert len(_sent(resp)) <= LIMIT and [r["_id"] for r in resp["results"]] == ["d0"]
    assert resp["_cut"] == {"results[0].f0": 50_000} and resp["results"][0]["f0"].endswith("...")


def test_a_first_entry_over_the_limit_whose_values_cut_fit_comes_back_cut(os_):
    c, _ = os_
    _hits(c, 1, "x" * 400, fields=100)  # over at 500 characters a value, under at 100
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    (hit,) = resp["results"]
    assert hit["_id"] == "d0" and len(_sent(resp)) <= LIMIT and "not_returned" not in resp
    assert {f"f{i}" for i in range(100)} <= set(hit) and "next_offset" not in resp
    assert {f"results[0].f{i}" for i in range(100)} == set(resp["_cut"])
    assert all(100 <= len(hit[f"f{i}"]) - 3 < 400 for i in range(100))


@pytest.mark.parametrize("hid", ["d0", "i" * 600], ids=["short", "600"])
def test_one_hit_that_fits_only_cut_deeper_keeps_its_ids_and_its_page_note_says_so(os_, hid):
    c, _ = os_
    _hits(c, 1, "x" * 400, fields=100)  # 40,000 characters of values; under the limit at 100
    c.search.return_value["hits"]["hits"][0]["_id"] = hid  # 600: over any cut
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    hits = resp.get("results", [])
    assert len(hits) == 1 and resp.get("returned") == 1 and len(_sent(resp)) <= LIMIT
    assert hits[0].get("_id") == hid
    assert "_cut" in resp and not [p for p in resp["_cut"] if "_id" in p or "_index" in p]
    one_cut = getattr(srv, "_ONE_CUT", None)  # a missing name fails the assert, not the lookup
    assert one_cut and one_cut in resp.get("page_note", "") and "not_returned" not in resp


def test_one_hit_cut_deeper_keeps_its_own_ids_whole_and_cuts_its_documents_ids(os_):
    c, _ = os_
    _hits(c, 1, "x" * 400, fields=100)  # under the limit only with its values cut to 100
    hit = c.search.return_value["hits"]["hits"][0]
    hit["_id"] = "i" * 600  # the reply's id for it, what idx_get_event takes: whole
    hit["_source"].update(run_id="r" * 600, audit_id="a" * 600)  # the document's fields: cut
    hit["_source"]["nest"] = {"_id": "n" * 20_000, "run_id": "s" * 20_000}
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    hits = resp.get("results", [])
    assert len(hits) == 1 and resp.get("returned") == 1 and len(_sent(resp)) <= LIMIT
    assert hits[0].get("_id") == "i" * 600 and hits[0].get("_index") == INDEX
    cut = resp.get("_cut", {})
    assert cut.get("results[0].run_id") == 600 and cut.get("results[0].audit_id") == 600
    assert hits[0]["run_id"].endswith("...") and hits[0]["audit_id"].endswith("...")
    assert cut.get("results[0].nest._id") == 20_000
    assert cut.get("results[0].nest.run_id") == 20_000
    assert not [p for p in cut if p in ("results[0]._id", "results[0]._index")]
    one_cut = getattr(srv, "_ONE_CUT", None)
    assert one_cut and one_cut in resp.get("page_note", "") and "not_returned" not in resp


def test_one_entry_cut_deeper_says_so_in_its_page_note():
    one = {f"f{i}": "x" * 400 for i in range(100)}  # one entry over the limit, its values cut

    def build(n):
        return {"total": 5, "e": [one] * n}

    out, kept = srv._fit_pages(build, 5, 7, listed="e")
    assert kept == 1 and len(out.get("e", [])) == 1 and len(_sent(out)) <= LIMIT
    one_cut = getattr(srv, "_ONE_CUT", None)
    assert one_cut and one_cut in out.get("page_note", "")
    assert out["page_note"].startswith("1 of 5 entries fit")  # the page's own note first


def test_no_page_is_empty_while_one_entry_cut_fits_and_next_offset_moves_past_it():
    one = {f"f{i}": "x" * 400 for i in range(100)}  # one entry over the limit, its values cut
    out, kept = srv._fit_pages(lambda n: {"total": 5, "e": [one] * n}, 5, 7)
    assert kept == 1 and len(out["e"]) == 1 and out["next_offset"] == 8 and out["returned"] == 1
    assert out["page_note"].startswith("1 of 5 entries fit") and len(_sent(out)) <= LIMIT
    assert set(out["e"][0]) == set(one) and out["_cut"]["e[0].f0"] == 400


def test_a_first_field_name_over_the_limit_is_cut_and_every_field_returned(os_):
    c, _ = os_
    key = "k" * 40_000  # the name alone over the limit
    _doc(c, {key: "v", "ordinary": 42})
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, offset=at))
    (shown,) = [k for p in pages for k in p if k.startswith("kkk")]  # the name cut, to fit
    assert shown.endswith("...") and key.startswith(shown[:-3]) and 500 <= len(shown) - 3
    assert [p[shown] for p in pages if shown in p] == ["v"]  # its value whole
    assert [p["ordinary"] for p in pages if "ordinary" in p] == [42]
    assert [p["_cut_names"] for p in pages if "_cut_names" in p] == [{shown: 40_000}]


def _named(field):  # the value of each name field reaches, from every page of idx_get_event
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, field=field, offset=at))
    return json.loads("".join(p["value"] for p in pages))


KEY, NEAR = "k" * 40_000, "k" * 39_999 + "j"  # two names that read the same, cut


def test_field_set_to_a_name_as_cut_returns_each_whole_name_and_its_value(os_):
    c, _ = os_
    _doc(c, {KEY: "v", NEAR: "w", "ordinary": 42})
    page = srv.idx_get_event(event_id="d1", index=INDEX)
    assert len(page["_cut_names"]) == 2 and "idx_get_event" in page["_note"], page.get("_note")
    for shown in page["_cut_names"]:
        assert _named(shown) == [{"keys": [KEY], "value": "v"}, {"keys": [NEAR], "value": "w"}]


def test_a_name_cut_in_a_search_hit_is_returned_whole_by_its_path_in_the_hit(os_):
    c, _ = os_
    src = {"event.code": "1", "winlog": {"event_data": {KEY: "v", NEAR: "w", "ordinary": 42}}}
    c.get.return_value = hit = {"_id": "d1", "_index": INDEX, "_source": src}
    c.search.return_value = {"hits": {"total": {"value": 1}, "hits": [hit]}}
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    assert len(resp["_cut_names"]) == 2 and "idx_get_event" in resp["_note"], resp.get("_note")
    at = ["winlog", "event_data"]
    for path in resp["_cut_names"]:
        assert path.startswith("results[0].winlog.event_data."), path
        got = _named(path.removeprefix("results[0]."))
        assert got == [{"keys": [*at, KEY], "value": "v"}, {"keys": [*at, NEAR], "value": "w"}]


def test_a_name_cut_under_a_list_is_returned_whole_by_its_path_in_the_hit(os_):
    """Each name the note offers resolves: a cut name inside a list item too, by
    its path with the item's index, as _cut_names writes it."""
    c, _ = os_
    src = {"event.code": "1", "x": [{"a": 1}, {KEY: "v", NEAR: "w"}]}
    c.get.return_value = hit = {"_id": "d1", "_index": INDEX, "_source": src}
    c.search.return_value = {"hits": {"total": {"value": 1}, "hits": [hit]}}
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    assert len(resp["_cut_names"]) == 2 and "idx_get_event" in resp["_note"], resp.get("_note")
    for path in resp["_cut_names"]:
        assert path.startswith("results[0].x[1]."), path
        got = _named(path.removeprefix("results[0]."))
        at = ["x", 1]
        assert got == [{"keys": [*at, KEY], "value": "v"}, {"keys": [*at, NEAR], "value": "w"}]


def test_field_set_to_a_path_through_a_list_returns_the_value_there(os_):
    """[i] reaches a list's item, as _cut names write it: the value whole."""
    c, _ = os_
    _doc(c, {"x": [{"y": "first"}, {"y": "z" * 40_000}]})
    assert _named("x[1]") == {"y": "z" * 40_000}
    field = "x[1].y"
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, field=field, offset=at))
    assert "".join(p["value"] for p in pages) == "z" * 40_000


@pytest.mark.parametrize("field", ["x[2].y", "x[-1].y", "x[a].y", "x[].y"])
def test_an_index_the_list_lacks_is_no_field_and_names_the_list_holding_it(os_, field):
    c, _ = os_
    _doc(c, {"x": [{"y": 1}, {"y": 2}]})
    resp = srv.idx_get_event(event_id="d1", index=INDEX, field=field)
    assert resp["error"] == f"Document d1 has no field {field!r}; 'x' holds what is under it"


def test_a_key_written_x0_beside_a_list_x_returns_both_values(os_):
    """field "x[0]" names the key "x[0]" and list x's first item: both, in order,
    under the note for a field that names several values."""
    c, _ = os_
    _doc(c, {"x": [{"y": 1}], "x[0]": "literal"})
    page = srv.idx_get_event(event_id="d1", index=INDEX, field="x[0]")
    note = "field names 2 values in this document, by keys whose names hold dots or brackets"
    assert page["_note"].startswith(note), page["_note"]
    assert _named("x[0]") == [
        {"keys": ["x[0]"], "value": "literal"},
        {"keys": ["x", 0], "value": {"y": 1}},
    ]


def test_field_set_to_a_name_as_cut_keeps_the_note_for_its_own_cut_echo(os_):
    """The name as cut is over 500 characters, so the reply's echo of field is cut
    too: its _note says what _cut holds and what value holds, both."""
    c, _ = os_
    _doc(c, {KEY: "v", NEAR: "w", "ordinary": 42})
    shown = next(iter(srv.idx_get_event(event_id="d1", index=INDEX)["_cut_names"]))
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, field=shown, offset=at))
    for page in pages:
        assert page["_cut"]["field"] == len(shown), page.get("_cut")
        note = page["_note"]
        assert "Values in _cut" in note and "field is a name cut" in note, note


def test_a_name_cut_to_fit_says_so_and_keeps_names_that_cut_alike_apart():
    a, b = "a" * 40_000, "a" * 39_000 + "b"  # both read the same, cut
    out, kept = srv._fit_pages(lambda n: {"e": [{a: 1, b: 2}][:n]}, 1, 0)
    (row,) = out["e"]
    assert sorted(row.values()) == [1, 2] and len(row) == 2 and len(_sent(out)) <= LIMIT
    assert sorted(out["_cut_names"].values()) == [39_001, 40_000]
    assert all(f"e[0].{k}" in out["_cut_names"] for k in row) and "_cut_names" in out["_note"]


def test_a_negative_search_offset_is_read_as_0_and_next_offset_follows_the_hits_given(os_):
    c, _ = os_
    _hits(c, 200, "x" * 400)
    resp = srv.idx_search("*", index=INDEX, offset=-100, limit=200)
    assert "from" not in c.search.call_args.kwargs["body"]  # the search began at hit 0
    assert 0 < resp["returned"] == resp.get("next_offset"), resp.get("next_offset")


@pytest.mark.parametrize("offset", [9_990, 10_000, 20_000])
def test_a_search_stays_in_the_first_10000_hits_and_past_them_says_to_narrow(os_, offset):
    c, _ = os_
    hits = [_hit(i, "x" * 400, fields=30) for i in range(200)]  # each about 12 KB

    def asked(body, **kw):  # as many hits as the body asks for
        return {"hits": {"total": {"value": 90_000}, "hits": hits[: body["size"]]}}

    c.search.side_effect = asked
    resp = srv.idx_search("*", index=INDEX, offset=offset, limit=200)
    for call in c.search.call_args_list:  # past it, OpenSearch refuses the search
        assert call.kwargs["body"].get("from", 0) + call.kwargs["body"]["size"] <= 10_000
    assert resp.get("next_offset", 0) <= 10_000, resp.get("next_offset")
    if offset >= 10_000:
        assert "10,000" in str(resp) and "narrow" in str(resp) and not resp.get("results"), resp


def test_a_not_returned_list_cut_to_fit_says_how_many_it_leaves_out_and_where_they_are(os_):
    c, _ = os_
    hits = [{**_hit(i, "x" * 120, 400), "_id": f"{i:03d}" + "i" * 509} for i in range(200)]
    c.search.return_value = {"hits": {"total": {"value": 900}, "hits": hits}}  # none fits, cut
    resp = srv.idx_search(query="*", index=INDEX, compact=False, limit=200)
    listed = resp.get("not_returned", [])
    assert resp["returned"] == 0 and 0 < len(listed) < 200 and len(_sent(resp)) <= LIMIT
    assert listed == [{"_index": INDEX, "_id": h["_id"]} for h in hits[: len(listed)]]
    note = resp["page_note"]
    assert re.search(rf"\b{200 - len(listed)}\b", note) and "each hit left out" not in note, note
    assert resp.get("next_offset") == len(listed)  # where the hits not listed begin


def test_not_returned_lists_walked_by_next_offset_name_every_hit_once(os_):
    c, _ = os_
    hits = [{**_hit(i, "x" * 120, 400), "_id": f"{i:03d}" + "i" * 509} for i in range(200)]

    def asked(body, **kw):  # the hits from the body's from, as many as its size
        at = body.get("from", 0)
        return {"hits": {"total": {"value": 200}, "hits": hits[at : at + body["size"]]}}

    c.search.side_effect = asked
    pages = _walk(lambda at: srv.idx_search("*", index=INDEX, compact=False, offset=at, limit=200))
    starts = [0] + [p["next_offset"] for p in pages[:-1]]
    assert len([s for s in starts if s]) >= 2, starts  # past page 1, more than once
    named = []
    for at, p in zip(starts, pages):
        listed = [h["_id"] for h in p["not_returned"]]
        left = 200 - at - len(listed)  # fetched by this page and not in its list
        assert p["returned"] == 0 and p.get("next_offset", at + len(listed)) == at + len(listed)
        assert ("each hit left out" in p["page_note"]) == (not left), p["page_note"]
        assert not left or re.search(rf"\b{left} more hits left out\b", p["page_note"])
        named += listed
    assert named == [h["_id"] for h in hits]  # each hit once, in order


def test_a_name_that_reaches_a_dotted_key_and_nested_keys_returns_each_value_labelled(os_):
    c, _ = os_
    src = {"a.b": "y" * 70_000, "a": {"b": "z" * 80_000}}
    c.get.return_value = hit = {"_id": "d1", "_index": INDEX, "_source": src}
    c.search.return_value = {"hits": {"total": {"value": 1}, "hits": [hit]}}
    cut = srv.idx_search(query="*", index=INDEX, compact=False)["_cut"]
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, field="a.b", offset=at))
    each = json.loads("".join(p["value"] for p in pages))
    assert each == [{"keys": ["a.b"], "value": "y" * 70_000},
                    {"keys": ["a", "b"], "value": "z" * 80_000}]  # fmt: skip
    for path, n in cut.items():  # each length listed is a value the name listed returns
        assert path.endswith(".a.b") and n in {len(e["value"]) for e in each}, cut
    assert all("2 values" in p.get("_note", "") for p in pages), pages[0]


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
    rules = [{"name": f"r{j}" + "n" * 600, "tags": ["high", "t" * 600]} for j in range(200)]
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
            assert got == [{"_index": INDEX, "_id": "d0"}] or got is None and srv._NARROW in note
            named += bool(got)
        else:  # returned, cut or whole: not a pad that names it in not_returned
            assert [r["_id"] for r in resp.get("results", [])] == ["d0"], pad
    assert named  # some pad names the hit in not_returned


def test_a_hit_whose_id_alone_is_over_the_limit_is_not_named_and_the_note_says_narrow(os_):
    c, _ = os_
    _failed_shards(c, 0, {**_hit(0), "_id": "i" * 40_000})  # no id fits: none listed, not []
    resp = srv.idx_search(query="*", index=INDEX)
    assert "not_returned" not in resp and len(_sent(resp)) <= LIMIT
    assert srv._NARROW in resp.get("page_note", resp.get("too_large", ""))


def test_a_hit_that_fits_only_beside_index_names_cut_is_named_and_they_stay_whole(os_):
    """The reply's own fields are never cut to make room for an entry: a hit that would fit
    only beside its failed index names cut below 500 characters is named in not_returned."""
    c, _ = os_
    failed = [f"{INDEX}-{i:03d}-" + "q" * 190 for i in range(100)]  # about 23 KB of names
    shards = {"total": 100, "successful": 0, "failed": 100,
              "failures": [e for i in failed for e in psa.failures(i, "boom")]}  # fmt: skip
    hit = _hit(0, "x" * 400, fields=70)  # about 13 KB with each value cut to 100 characters
    c.search.return_value = {"_shards": shards, "hits": {"total": {"value": 1}, "hits": [hit]}}
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    assert len(_sent(resp)) <= LIMIT and resp["results"] == [] and resp["returned"] == 0
    assert resp["not_returned"] == [{"_index": INDEX, "_id": "d0"}]
    assert resp["failed_indices"] == failed  # every name whole


def test_a_bucket_that_fits_only_with_the_reply_cut_below_500_characters_is_returned_cut(os_):
    """Nothing names a bucket left out, so the one bucket is returned cut, with the reply's
    own fields cut below 500 characters beside it, rather than none and a note to narrow."""
    c, _ = os_
    failed = [f"{INDEX}-{i:03d}-" + "q" * 190 for i in range(150)]  # about 34 KB of names
    shards = {"total": 150, "successful": 0, "failed": 150,
              "failures": [e for i in failed for e in psa.failures(i, "boom")]}  # fmt: skip
    long = "k" * 2_000
    agg = {"agg": {"buckets": [{"key": long, "doc_count": 7}]}}
    c.search.return_value = {"_shards": shards, "hits": {"total": {"value": 7}, "hits": []},
                             "aggregations": agg}  # fmt: skip
    resp = _aggregate()
    assert len(_sent(resp)) <= LIMIT
    (b,) = resp["buckets"]  # the one bucket, cut
    assert b["count"] == 7 and b["key"].endswith("...") and long.startswith(b["key"][:-3])
    assert resp["_cut"]["buckets[0].key"] == 2_000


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
    assert "its field parameter" in resp["_note"] and logged[-1]["audit_id"] == resp["audit_id"]
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, field="f0", offset=at))
    assert len(pages) > 1 and "".join(p["value"] for p in pages) == value
    assert {p["length"] for p in pages} == {len(value)} and pages[0]["offset"] == 0


def test_a_field_the_document_lacks_is_an_error(os_):
    c, _ = os_
    c.get.return_value = _hit(1)
    resp = srv.idx_get_event(event_id="d1", index=INDEX, field="nope")
    assert "no field 'nope'" in resp["error"]


@pytest.mark.parametrize(
    ("field", "depth"), [("." * 40_000, 0), ("a." * 10_000 + "x", 0), ("a." * 10_000 + "x", 20)]
)
def test_a_long_dotted_field_is_looked_up_in_little_memory(os_, field, depth):
    c, _ = os_
    c.get.return_value = hit = _hit(1)
    for _ in range(depth):  # the document under "a", depth objects deep
        hit["_source"] = {"a": hit["_source"]}
    tracemalloc.start()
    try:
        resp = srv.idx_get_event(event_id="d1", index=INDEX, field=field)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert "error" in resp and peak < 20_000_000, peak  # each dotted prefix kept at once: GBs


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


BIG = "f" * 400  # 150 fields named this and a number: over the limit alone, none cut (under 500)


def _mixed_cluster(names):
    """One index per type, 150 fields each named names[type] and a number; one host."""
    indices = {t: f"case-acac00000001-{t}-0" for t in names}
    mapped = get_mapping({i: {f"{names[t]}{j:03d}": "keyword" for j in range(150)}
                          for t, i in indices.items()})  # fmt: skip
    c = psa.Cluster(psa.WHOLE, indices=list(indices.values()), buckets=[("WKSTN05", 3)])
    c.indices = SimpleNamespace(get_mapping=lambda index, **k: mapped("*", **k))
    return c


@pytest.mark.parametrize(
    "names",
    [{"type00": BIG}, {"type00": "a", "type01": BIG, "type02": "b"}],
    ids=["alone", "between"],
)
def test_a_type_whose_fields_cannot_fit_alone_is_named_and_passed(run, monkeypatch, names):  # noqa: F811
    from opensearch_mcp import case_scope

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    c = _mixed_cluster(names)
    ask = dict(case="acme", include_fields=True)
    pages = _walk(lambda at: run(c, "idx_case_summary", offset=at, **ask))
    big = next(t for t, n in names.items() if n == BIG)
    walked = [(t, f) for p in pages for t, f in p["fields_per_type"].items()]
    assert [t for t, _ in walked] == list(names)  # each once, in name order, the big one too
    assert all(isinstance(f, str) if t == big else len(f) == 150 for t, f in walked), walked
    assert all(p.get("returned", len(p["fields_per_type"])) == len(p["fields_per_type"])
               for p in pages)  # fmt: skip
    assert all(p.get("hosts") == ["WKSTN05"] for p in pages)  # a fields overflow keeps them
    notes = [p.get("page_note", "") for p in pages]
    told = [n for n in notes if big in n]
    assert len(told) == 1 and f"case-acac00000001-{big}-0" in told[0], notes
    assert "can't return" in told[0] and "fewer" not in " ".join(notes), notes


def _leads_over(n):  # leads as _case_leads gives them: many short values, none cut
    rules = {f"h{i:03d}": {"rules": [[f"rule {i:03d} fired", 5]]} for i in range(n)}
    return {"advice": {"rules": "the top rules"}, "hosts": rules}


def test_a_type_that_fits_alone_but_not_beside_the_leads_is_on_the_next_page(run, monkeypatch):  # noqa: F811
    from opensearch_mcp import case_scope

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    names = {"type00": "a", "type01": "m" * 100, "type02": "b"}
    c = _mixed_cluster(names)
    ask = dict(case="acme", include_fields=True)
    monkeypatch.setattr(srv, "_case_leads", lambda *a, **k: {})
    alone = run(c, "idx_case_summary", offset=1, **ask)  # page 1 carries no leads
    assert len(alone["fields_per_type"]["type01"]) == 150, alone.get("page_note")  # it fits alone
    size = len(_sent({**alone, "fields_per_type": {"type01": alone["fields_per_type"]["type01"]}}))
    n = next(n for n in range(1, 2000) if len(_sent(_leads_over(n))) > LIMIT - size + 500)
    monkeypatch.setattr(srv, "_case_leads", lambda *a, **k: _leads_over(n))
    pages = _walk(lambda at: run(c, "idx_case_summary", offset=at, **ask))
    first = pages[0]
    assert first.get("leads") == _leads_over(n) and list(first["fields_per_type"]) == ["type00"]
    assert first["next_offset"] == 1, first.get("page_note")  # pointing at type01
    walked = [(t, f) for p in pages for t, f in p["fields_per_type"].items()]
    assert [t for t, _ in walked] == list(names)
    assert all(len(f) == 150 for _, f in walked), walked  # type01 whole, never "too large"
    assert "can't return" not in " ".join(p.get("page_note", "") for p in pages)


RULE = "A rule title long enough to need the room of a real one, on {} number {}"


def _with_rules(c, hosts):
    """c, its leads' counts answered: each host 3 rules high and above, no value judged."""
    plain = c.search

    def search(index=None, body=None, **kw):
        aggs = (body or {}).get("aggs") or {}
        if "h" in aggs:  # the leads' per-host counts
            if aggs["h"]["aggs"]["v"]["terms"]["field"] != "RuleTitle":
                return {"_shards": {}, "aggregations": {"h": {"buckets": []}}}
            buckets = [{"key": h, "doc_count": 9,
                        "v": {"buckets": [{"key": RULE.format(h, i), "doc_count": 3}
                                          for i in range(3)]}} for h in hosts]  # fmt: skip
            return {"_shards": {}, "aggregations": {"h": {"buckets": buckets}}}
        reply = plain(index, body, **kw)
        if "a" in reply["aggregations"]:  # the leads' stamps with no value: none in this case
            reply["aggregations"]["a"]["buckets"] = []
        return reply

    c.search = search
    return c


ASK = dict(case="acme", include_fields=True)


def _leads_case(run, monkeypatch):  # noqa: F811
    """cluster(m): 3 types, the first's 150 field names m characters long, its leads 200 hosts'
    rules; alone(m): that first type's page with no leads, as sent, None when it isn't whole."""
    from opensearch_mcp import case_scope, triage_remote

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    monkeypatch.setattr(srv, "_hayabusa_index", lambda case_id="", client=None: "c-hayabusa")
    monkeypatch.setattr(triage_remote, "_index", lambda *a, **k: "c-*")
    hosts = [f"H{h:03d}" for h in range(200)]
    leads = srv._case_leads

    def cluster(m):
        names = {"type00": "m" * m, "type01": "a", "type02": "b"}
        return _with_rules(_mixed_cluster(names), hosts)

    def alone(m):
        monkeypatch.setattr(srv, "_case_leads", lambda *a, **k: {})
        page = run(cluster(m), "idx_case_summary", **ASK)
        monkeypatch.setattr(srv, "_case_leads", leads)
        got = page["fields_per_type"].get("type00") or ""
        whole = len(got) == 150
        return len(_sent({**page, "fields_per_type": {"type00": got}})) if whole else None

    return cluster, alone


def test_a_first_type_that_fits_alone_but_not_beside_the_leads_shortens_them(run, monkeypatch):  # noqa: F811
    cluster, alone = _leads_case(run, monkeypatch)
    ask = ASK
    full = srv._case_leads(cluster(20), "acme", None)  # with all the room they may take
    assert full["hosts_left_out"] > 0
    sizes = {m: alone(m) for m in range(20, 400, 10)}
    low, high = LIMIT - len(_sent(full)) + 1000, LIMIT - 1000  # over beside full leads, not alone
    m = next(m for m, s in sizes.items() if s and low < s < high)
    pages = _walk(lambda at: run(cluster(m), "idx_case_summary", offset=at, **ask))
    first = pages[0]
    shown = list(first["fields_per_type"])
    assert shown[0] == "type00" and len(first["fields_per_type"]["type00"]) == 150, shown
    assert len(first["leads"]["hosts"]) < len(full["hosts"]), first["leads"].get("hosts_left_out")
    assert first["leads"]["hosts_left_out"] > full["hosts_left_out"]  # its own note says so
    assert first.get("next_offset") == (len(shown) if len(shown) < 3 else None)
    walked = [(t, f) for p in pages for t, f in p["fields_per_type"].items()]
    assert [t for t, _ in walked] == ["type00", "type01", "type02"]
    assert all(len(f) == 150 for _, f in walked), walked
    assert "can't return" not in " ".join(p.get("page_note", "") for p in pages)


def test_a_first_type_with_no_room_for_even_the_shortest_leads_says_they_are_left_out(
    run,  # noqa: F811
    monkeypatch,
):
    cluster, alone = _leads_case(run, monkeypatch)
    lo, hi = 20, 400  # the longest names whose type still comes back whole with no leads
    assert alone(lo) and not alone(hi)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if alone(mid) else (lo, mid)
    for m in range(lo, lo - 12, -1):  # the least room left beside it first
        first = run(cluster(m), "idx_case_summary", **ASK)
        if "leads" not in first:
            break
    else:
        pytest.fail("no first type here leaves too little room for the shortest leads")
    assert len(_sent(first)) <= LIMIT and len(first["fields_per_type"]["type00"]) == 150
    note = first.get("leads_note", "")
    assert "left out" in note and "include_fields false" in note, sorted(first)


@pytest.mark.parametrize("fields", [True, False], ids=["fields", "types"])
@pytest.mark.parametrize("leads", ["fit", "none"])
def test_no_leads_note_when_the_leads_fit_or_there_are_none(run, monkeypatch, leads, fields):  # noqa: F811
    cluster, _ = _leads_case(run, monkeypatch)
    if leads == "none":
        monkeypatch.setattr(srv, "_case_leads", lambda *a, **k: {})
    first = run(cluster(20), "idx_case_summary", case="acme", include_fields=fields)
    assert ("leads" in first) == (leads == "fit") and "leads_note" not in first, sorted(first)


def test_leads_fit_beside_a_first_type_that_fits_only_with_the_host_lists_left_out(
    run,  # noqa: F811
    monkeypatch,
):
    from opensearch_mcp import triage_remote

    monkeypatch.setattr(srv, "_hayabusa_index", lambda case_id="", client=None: "c-hayabusa")
    monkeypatch.setattr(triage_remote, "_index", lambda *a, **k: "c-*")
    hosts = _many_hosts(monkeypatch, 1000)  # no type fits with its host lists
    c = _with_rules(_HostsCluster(hosts, TYPES), [f"H{h:03d}" for h in range(20)])
    pages = _walk(lambda at: run(c, "idx_case_summary", case="acme", offset=at))
    first = pages[0]
    assert "hosts" not in first and first["hosts_note"].startswith("1000 hosts, left out")
    assert first["leads"]["hosts"] and "leads_note" not in first, sorted(first)
    assert [t for p in pages for t in p["artifacts"]] == TYPES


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
    assert "run_id" not in resp["_note"], resp["_note"]  # run_id returns this run no smaller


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


def test_ids_over_512_characters_stay_whole_beside_cut_values(os_):
    c, _ = os_
    ids = [f"{n:03d}" + "i" * 1997 for n in range(10)]  # past OpenSearch's 512: never cut either
    hits = [{"_id": i, "_index": INDEX, "_source": {"f0": "x" * 70_000}} for i in ids]
    c.search.return_value = {"hits": {"total": {"value": 10}, "hits": hits}}
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    got = json.loads(_sent(resp))["results"]  # the ids whole, each value cut
    assert got and len(_sent(resp)) <= LIMIT
    assert [(r["_id"], r["_index"]) for r in got] == [(i, INDEX) for i in ids[: len(got)]]
    assert resp["_cut"] == {f"results[{n}].f0": 70_000 for n in range(len(got))}


# A document's own fields named as the reply's ids: content, cut like any other field
HUGE = "r" * 70_000
NAMED_AS_IDS = {"event.code": "1", "run_id": HUGE, "audit_id": HUGE, "next_offset": HUGE,
                "meta": {"_id": HUGE, "_index": HUGE, "run_id": HUGE}}  # fmt: skip


def test_a_hits_fields_named_as_ids_are_cut_and_its_own_id_and_index_stay_whole(os_):
    c, _ = os_
    c.get.return_value = hit = {"_id": "d1", "_index": INDEX, "_source": NAMED_AS_IDS}
    c.search.return_value = {"hits": {"total": {"value": 1}, "hits": [hit]}}
    resp = srv.idx_search(query="*", index=INDEX, compact=False)
    assert len(_sent(resp)) <= LIMIT and "not_returned" not in resp
    (got,) = resp["results"]
    assert (got["_id"], got["_index"], got["event.code"]) == ("d1", INDEX, "1")
    cut = ["run_id", "audit_id", "next_offset", "meta._id", "meta._index", "meta.run_id"]
    assert resp["_cut"] == {f"results[0].{p}": 70_000 for p in cut}
    assert got["run_id"].endswith("...") and got["meta"]["_id"].endswith("...")
    assert "idx_get_event" in resp["_note"], resp["_note"]
    for field in cut:  # each whole, by its path in the hit
        pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, field=field,
                                                   offset=at))  # fmt: skip
        assert "".join(p["value"] for p in pages) == HUGE, field


def test_a_documents_fields_named_as_ids_are_cut_in_idx_get_event(os_):
    c, _ = os_
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": NAMED_AS_IDS}
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, offset=at))
    fields = ("event.code", "run_id", "meta")  # audit_id, next_offset: the reply's own, named
    got = {k: v for p in pages for k, v in p.items() if k in fields}
    assert set(got) == set(fields) and all(HUGE not in str(p.values()) for p in pages)
    assert got["run_id"].endswith("...") and len(got["run_id"]) < len(HUGE)
    assert all((p["_id"], p["_index"]) == ("d1", INDEX) for p in pages)
    assert [p["_cut"]["run_id"] for p in pages if "run_id" in p] == [70_000]
    assert all("['audit_id', 'next_offset']" in p["page_note"] for p in pages)
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, field="run_id",
                                               offset=at))  # fmt: skip
    assert "".join(p["value"] for p in pages) == HUGE


def test_a_runs_own_run_id_stays_whole_beside_a_cut_error(monkeypatch):
    own_run = "run" + "i" * 997  # over any cut: the run's own id, which run_id= takes
    failed = {"name": "evtx", "status": "failed", "error": "e" * 70_000}
    _ingests(monkeypatch, [_ingest(own_run, [failed])])
    resp = srv.idx_ingest_status()
    assert len(_sent(resp)) <= LIMIT and resp["ingests"][0]["run_id"] == own_run
    assert 70_000 in resp["_cut"].values() and not any("run_id" in p for p in resp["_cut"])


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
    assert resp["warning"] == _note(gone) and srv._NARROW in resp["too_large"]
    assert LIMIT < len(_sent(resp)) < len(_note(gone)) + 1_000  # over by the note alone


def test_a_70000_character_total_is_cut_when_only_the_totals_fit():
    # Direct: with fields paged, no tool reply reaches this step with a long total.
    own = {"audit_id": "aid-9", "total": "t" * 70_000, **{f"k{i:05d}": i for i in range(4_000)}}
    resp, kept = srv._fit_pages(lambda n: {**own, "rows": [1] * n}, 3, 0)
    assert kept == 0 and len(_sent(resp)) <= LIMIT and resp["total"] == "t" * 100 + "..."
    assert set(resp) == {"audit_id", "total", "_cut", "_note", "too_large"}


def test_an_object_value_that_is_cut_is_named_by_its_field(os_):
    c, _ = os_
    data = {"ScriptBlockText": "s" * 40_000, "Path": "C:\\x.ps1"}
    src = {"event.code": "4104", "host.name": "RD01", "message": "m" * 30_000,
           "winlog.event_data": data}  # fmt: skip
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": src}
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    assert len(_sent(resp)) <= LIMIT and set(resp["_cut"]) == {"winlog.event_data", "message"}
    assert resp["winlog.event_data"].startswith('{"ScriptBlockText": "sss')  # its JSON text


def test_a_document_of_many_short_fields_pages_them_each_page_with_its_audit_id(os_):
    c, _ = os_
    src = {f"k{i:05d}": i for i in range(4_000)}  # no long value to cut: the fields are paged
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": src}
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, offset=at))
    assert len(pages) > 1 and all(p["audit_id"] for p in pages)
    assert [k for p in pages for k in p if k.startswith("k")] == list(src)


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


# --- the manifest requires the sift-common with fit_reply -------------------------
# The floor is 0.6.6.3: 0.6.6.2 has no fit_reply.


def test_the_manifest_pins_a_sift_common_with_fit_reply():
    pyproject = (Path(__file__).parents[1] / "pyproject.toml").read_text()
    pin = re.search(r'"sift-common>=([\d.]+)",', pyproject)
    assert pin and tuple(map(int, pin[1].split("."))) >= (0, 6, 6, 3)


# --- paging what the limit cut: a case summary's types, a document's fields, a run's errors ---


@TEXTS
def test_a_document_of_600_fields_pages_its_fields_by_offset(os_, text):
    c, _ = os_
    c.get.return_value = _hit(1, text[:60], fields=6)  # control: a small document is whole
    small = srv.idx_get_event(event_id="d1", index=INDEX)
    assert small["f5"] == text[:60] and "next_offset" not in small
    c.get.return_value = _hit(1, text[:60], fields=600)
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, offset=at))
    keys = [k for p in pages for k in p if k[:1] == "f" and k[1:].isdigit()]
    assert len(pages) > 1 and keys == [f"f{i}" for i in range(600)]  # each field once, in order
    assert {p[k] for p in pages for k in p if k in keys} == {text[:60]}  # whole values
    assert pages[0]["host.name"] == "RD01" and {p["_id"] for p in pages} == {"d1"}


def test_field_takes_the_dotted_path_that_cut_names_a_nested_value_by(os_):
    c, _ = os_
    data = {"ScriptBlockText": "s" * 40_000, "Path": "C:\\x.ps1"}
    src = {"event.code": "4104", "winlog.event_data": data, "winlog": {"channel": "PS"}}
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": src}
    path = "winlog.event_data.ScriptBlockText"
    resp = srv.idx_get_event(event_id="d1", index=INDEX, field=path)
    assert resp["length"] == 40_000 and set(resp["value"]) == {"s"} and resp["next_offset"]
    assert srv.idx_get_event(event_id="d1", index=INDEX, field="winlog.channel")["value"] == "PS"
    flat = srv.idx_get_event(event_id="d1", index=INDEX, field="event.code")  # control: a flat key
    assert flat["value"] == "4104"
    gone = srv.idx_get_event(event_id="d1", index=INDEX, field="winlog.event_data.Nope")
    assert "no field" in gone["error"]


class _HostsCluster(psa.Cluster):
    """psa's cluster, with every host on every index (by_index), as a many-host case's."""

    def __init__(self, hosts, types):
        super().__init__(psa.WHOLE, buckets=[(h, 1) for h in hosts],
                         indices=[f"case-acac00000001-{t}-0" for t in types])  # fmt: skip
        self.hosts = hosts

    def search(self, index=None, body=None, **kw):
        reply = super().search(index, body, **kw)
        if "by_index" in reply["aggregations"]:
            reply["aggregations"]["by_index"]["buckets"] = [
                {"key": r["index"], "hosts": {"buckets": [{"key": h} for h in self.hosts]}}
                for r in self.rows]  # fmt: skip
        if "a" in reply["aggregations"]:  # the leads' stamps with no value: none in this case
            reply["aggregations"]["a"]["buckets"] = []
        return reply


def test_the_case_summary_pages_its_artifact_types_for_a_case_of_many_hosts(run, monkeypatch):  # noqa: F811
    from opensearch_mcp import case_scope

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    hosts = [f"{i:04d}-{'h' * 28}" for i in range(80)]  # host ids, as long as a machine's
    small = run(_HostsCluster(hosts[:2], TYPES), "idx_case_summary", case="acme")  # control
    assert sorted(small["artifacts"]) == TYPES and "page_note" not in small
    big = _HostsCluster(hosts, TYPES)
    pages = _walk(lambda at: run(big, "idx_case_summary", case="acme", offset=at))
    assert len(pages) > 1 and all(len(p["hosts"]) == 80 and p["total_docs"] == 12 for p in pages)
    assert [t for p in pages for t in p["artifacts"]] == TYPES  # each type once, in name order
    assert {len(a["hosts"]) for p in pages for a in p["artifacts"].values()} == {80}


@pytest.mark.parametrize("n", [40, 45])
def test_ingest_status_with_many_runs_keeps_each_run_and_names_run_id(monkeypatch, n):
    done = [{"name": "evtx", "status": "complete", "indexed": 100}]
    every = [_ingest(f"run{i:02d}", done) for i in range(n)]
    _ingests(monkeypatch, every[:2])  # control: two runs, whole
    small = srv.idx_ingest_status()
    assert [s["run_id"] for s in small["ingests"]] == ["run00", "run01"]
    assert "page_note" not in small and "too_large" not in small
    _ingests(monkeypatch, every)
    resp = srv.idx_ingest_status()
    assert len(_sent(resp)) <= LIMIT
    runs = [(s["run_id"], s["status"]) for s in resp["ingests"]]
    assert runs == [(f"run{i:02d}", "complete") for i in range(n)]  # each run's state
    assert "its run_id parameter" in resp.get("page_note", "") + resp.get("too_large", "")
    (one,) = srv.idx_ingest_status(run_id="run07")["ingests"]
    assert one["run_id"] == "run07" and [r["host"] for r in one["checklist"]] == ["run07-HOST"]


def _runs_45():  # 45 runs of 5 artifacts, a measured case's shape: no rows fit, next_steps
    arts = ["evtx", "shimcache", "registry", "prefetch", "amcache"]
    done = [{"name": a, "status": "complete", "indexed": 100 + 37 * i} for i, a in enumerate(arts)]
    runs = [_ingest(f"{i:08x}-f965-5ad5-b159-58cf7007ca8e", done) for i in range(45)]
    home = "/home/examiner/cases/acme-intrusion-2026/wkstn-triage/homes/rig/.vhir/ingest-logs"
    return [{**r, "log_file": f"{home}/{r['run_id']}.log"} for r in runs]


def test_45_runs_of_5_rows_count_the_runs_listed_and_say_the_size_sent_and_what_is_left(
    monkeypatch,
):
    every = _runs_45()
    _ingests(monkeypatch, every[:1])  # control: one run, whole, with its next steps
    (one,) = srv.idx_ingest_status()["ingests"]
    assert one["next_steps"] and len(one["checklist"]) == 5
    _ingests(monkeypatch, every)
    resp = srv.idx_ingest_status()
    sent, too = len(_sent(resp)), resp.get("too_large", "")
    n = resp.get("returned")
    assert sent <= LIMIT and n == len(resp["ingests"]) == 45, n
    assert re.search(rf"\bthis reply is {sent:,} bytes\b", too), too
    named = "next_steps" in too and "its run_id parameter" in too
    assert named or all(s.get("next_steps") for s in resp["ingests"]), too
    note = resp["page_note"]
    assert "none of 225 checklist rows" in note and "its run_id parameter" in note, note


@TEXTS
def test_ingest_status_pages_the_errors_of_a_run_with_many_failed_artifacts(monkeypatch, text):
    failed = [
        {"name": f"evtx-{a:03d}", "status": "failed", "error": text[:300]} for a in range(120)
    ]
    _ingests(monkeypatch, [_ingest("runE", failed[:2])])  # control
    (small,) = srv.idx_ingest_status()["ingests"]
    assert len(small["errors"]) == 2 and "checklist_total" not in small
    _ingests(monkeypatch, [_ingest("runE", failed)])
    pages = _walk(lambda at: srv.idx_ingest_status(offset=at))
    walked = [r["artifact"] for p in pages for r in p["ingests"][0]["checklist"]]
    assert len(pages) > 1 and walked == [f"evtx-{a:03d}" for a in range(120)]
    errors = [e for p in pages for e in p["ingests"][0]["errors"]]
    assert errors == [f"runE-HOST/evtx-{a:03d}: {text[:300]}" for a in range(120)]


@TEXTS
def test_each_page_of_ingest_status_has_the_errors_of_its_own_failed_rows(monkeypatch, text):
    done = [{"name": f"done-{a:03d}", "status": "complete", "indexed": 9} for a in range(60)]
    failed = [
        {"name": f"evtx-{a:03d}", "status": "failed", "error": text[:300]} for a in range(60)
    ]
    _ingests(monkeypatch, [_ingest("runM", done + failed)])  # completed rows first
    pages = _walk(lambda at: srv.idx_ingest_status(offset=at))
    assert len(pages) > 1
    for p in pages:
        (s,) = p["ingests"]
        own = [r for r in s["checklist"] if r["status"] == "failed"]
        assert s.get("errors", []) == [f"runM-HOST/{r['artifact']}: {text[:300]}" for r in own]


def test_a_list_that_fits_only_as_its_json_text_is_named_so(os_):
    c, _ = os_
    src = {"event.code": "4688", "a": [{"k": 1}] * 2_500}  # it fits only as text
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": src}
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    assert len(_sent(resp)) <= LIMIT and json.loads(resp["a"]) == src["a"]
    assert resp.get("_as_json_text") == ["a"] and "_cut" not in resp


def test_field_naming_a_40000_character_key_fits_with_the_name_cut(os_):
    c, _ = os_
    key = "k" * 40_000  # echoed whole, the name alone was over the limit
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": {"event.code": "1", key: "v"}}
    resp = srv.idx_get_event(event_id="d1", index=INDEX, field=key)
    assert len(_sent(resp)) <= LIMIT and resp["value"] == "v"
    assert resp.get("_cut") == {"field": 40_000} and resp["field"] == "k" * 500 + "..."


def test_a_cut_document_records_how_many_of_its_fields_it_returned(os_):
    c, logged = os_
    src = {"event.code": "4688", "f0": "x" * 60_000, "f1": "y" * 60_000}
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": src}
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    assert len(_sent(resp)) <= LIMIT and set(resp["_cut"]) == {"f0", "f1"}
    assert logged[-1]["result_summary"] == "doc d1; 3 returned to fit"  # all 3, two cut


def test_a_cut_case_summary_records_how_many_artifact_types_it_returned(run, monkeypatch):  # noqa: F811
    from opensearch_mcp import case_scope

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    logged = []
    monkeypatch.setattr(
        srv.audit, "record", lambda **kw: logged.append(kw) or AuditOutcome(audit_id="aid-9")
    )
    hosts = [f"{i:04d}-{'h' * 28}" for i in range(80)]
    resp = run(_HostsCluster(hosts, TYPES), "idx_case_summary", case="acme")
    n = resp.get("returned", 0)
    assert 0 < n < len(TYPES) and logged[-1]["result_summary"].startswith("80 hosts, 12 artifact")
    assert logged[-1]["result_summary"].endswith(f"12 docs; {n} returned to fit")


@pytest.mark.parametrize("include_fields", [False, True])
def test_two_case_summary_pages_record_the_offset_and_fields_each_was_asked_for(
    run,  # noqa: F811
    monkeypatch,
    include_fields,
):
    from opensearch_mcp import case_scope

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    logged = []
    monkeypatch.setattr(
        srv.audit, "record", lambda **kw: logged.append(kw) or AuditOutcome(audit_id="aid-9")
    )
    hosts = [f"{i:04d}-{'h' * 28}" for i in range(2)]
    for at in (0, 1):
        run(_HostsCluster(hosts, TYPES), "idx_case_summary", case="acme", offset=at,
            include_fields=include_fields)  # fmt: skip
    first, second = (e["params"] for e in logged if e.get("tool") == "idx_case_summary")
    assert first != second and (first["offset"], second["offset"]) == (0, 1)
    assert first["include_fields"] is second["include_fields"] is include_fields


def test_the_no_field_error_for_a_40000_character_name_fits(os_):
    c, _ = os_
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": {"event.code": "1"}}
    resp = srv.idx_get_event(event_id="d1", index=INDEX, field="k" * 40_000)
    assert len(_sent(resp)) <= LIMIT and "no field 'kkk" in resp["error"]


# --- edge-case rows ---


def _doc(c, src):
    c.get.return_value = {"_id": "d1", "_index": INDEX, "_source": src}


@pytest.mark.parametrize("big", ["k" * 40_000, "見" * 12_000], ids=["ascii", "multibyte"])
def test_the_no_field_error_cuts_a_long_holders_name_as_it_cuts_the_field(os_, big):
    c, _ = os_
    _doc(c, {"event.code": "1", big: {"a": 1}})
    resp = srv.idx_get_event(event_id="d1", index=INDEX, field=big + ".x")
    cut = big[:500] + "..."
    assert len(_sent(resp)) <= LIMIT and f"no field {cut!r}; {cut!r} holds" in resp["error"]


def test_the_no_field_error_names_the_key_that_holds_the_path(os_):
    c, _ = os_
    src = {"event.code": "4104", "win": 1, "winlog.event_data": {"Path": "x"}, "winlog": {"a": 1}}
    _doc(c, src)
    gone = srv.idx_get_event(event_id="d1", index=INDEX, field="winlog.event_data.Nope")
    other = srv.idx_get_event(event_id="d1", index=INDEX, field="winlog.nope")
    flat = srv.idx_get_event(event_id="d1", index=INDEX, field="nope")
    assert "'winlog.event_data' holds what is under it" in gone["error"]
    assert other["error"].endswith("no field 'winlog.nope'; 'winlog' holds what is under it")
    assert "holds" not in flat["error"]


def test_a_dotted_path_that_reaches_a_dotted_key_and_nested_keys_returns_both(os_):
    c, _ = os_
    _doc(c, {"a.b": {"c": "LONG"}, "a": {"b": {"c": "SHORT"}}})
    resp = srv.idx_get_event(event_id="d1", index=INDEX, field="a.b.c")
    assert json.loads(resp["value"]) == [{"keys": ["a.b", "c"], "value": "LONG"},
                                         {"keys": ["a", "b", "c"], "value": "SHORT"}]  # fmt: skip


def test_a_key_that_only_starts_a_name_reaches_nothing_under_it(os_):
    c, _ = os_
    _doc(c, {"proc": {"ss": 1}})
    whole = srv.idx_get_event(event_id="d1", index=INDEX, field="proc.ss")
    part = srv.idx_get_event(event_id="d1", index=INDEX, field="process")
    assert whole["value"] == "1", whole  # control: the dotted name reaches it
    assert "value" not in part and "no field 'process'" in part["error"], part


class _Probed(dict):
    """A document level that counts the characters of each key read, probed or listed in it."""

    read = 0

    def _add(self, n):
        _Probed.read += n

    def __contains__(self, k):
        self._add(len(k))
        return super().__contains__(k)

    def __getitem__(self, k):
        self._add(len(k))
        return super().__getitem__(k)

    def get(self, k, default=None):
        self._add(len(k))
        return super().get(k, default)

    def __iter__(self):
        keys = list(super().__iter__())
        self._add(sum(map(len, keys)))
        return iter(keys)


LONG = "a." * 10_000 + "z"  # 20,001 characters, 10,000 dots


@pytest.mark.parametrize(
    "src,found",
    [({"a." * 9_999 + "a": _Probed({"z": "V"}), "b": "w"}, True),
     ({"a.a": 1, "a": _Probed({"a": 2}), "b": "w"}, False)],
    ids=["match", "miss"],
)  # fmt: skip
def test_a_long_name_with_many_dots_reads_the_document_in_proportion_to_its_size(os_, src, found):
    c, _ = os_
    _doc(c, _Probed(src))
    _Probed.read = 0
    resp = srv.idx_get_event(event_id="d1", index=INDEX, field=LONG)
    size = len(LONG) + sum(len(k) for k in src) + 2  # the name, and every key in the document
    assert _Probed.read <= 3 * size, f"read {_Probed.read:,} key characters for a {size:,} lookup"
    if found:
        assert resp["value"] == "V" and "values" not in resp.get("_note", ""), resp  # just one
    else:
        assert "no field" in resp["error"], resp


def test_values_on_a_page_keep_their_type_and_each_page_names_only_its_own_text(os_):
    c, _ = os_
    src = {f"f{i}": "x" * 60 for i in range(600)}
    src.update({"f5": {"a": 1}, "f6": [1, 2], "f7": None, "f8": 7, "f9": True, "f10": 1.5})
    _doc(c, src)
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, offset=at))
    assert {k: v for p in pages for k, v in p.items() if k in src} == src  # as they are
    assert not any("_as_json_text" in p for p in pages)
    src.update({"f10": [{"k": i} for i in range(80)], "f550": {f"k{i}": i for i in range(80)}})
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, offset=at))
    named = [(p.get("_as_json_text", []), [k for k in ("f10", "f550") if k in p]) for p in pages]
    assert all(n == own for n, own in named) and sum(len(own) for _, own in named) == 2


def test_offset_on_a_small_document_starts_there(os_):
    c, _ = os_
    _doc(c, {f"f{i}": "x" * 60 for i in range(6)})
    resp = srv.idx_get_event(event_id="d1", index=INDEX, offset=3)
    assert [k for k in resp if k[:1] == "f"] == ["f3", "f4", "f5"] and "next_offset" not in resp


def test_each_page_of_a_document_records_its_offset_in_the_audit(os_):
    c, logged = os_
    _doc(c, {f"f{i}": "x" * 60 for i in range(600)})
    pages = _walk(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, offset=at))
    offsets = [p.get("next_offset") for p in pages[:-1]]
    assert len(pages) > 1
    assert [e["params"].get("offset") for e in logged[-len(pages) :]] == [None, *offsets]


def test_one_run_that_fills_the_reply_is_not_told_run_id(monkeypatch):
    rows = [{"name": f"evtx-{i:03d}", "status": "complete", "indexed": 1,
             "no_rows": [f"file-{j:04d}-{'n' * 40}.evtx" for j in range(10)]}
            for i in range(400)]  # fmt: skip
    _ingests(monkeypatch, [_ingest("runOne", rows)])
    resp = srv.idx_ingest_status()
    said = resp.get("page_note", "") + resp.get("too_large", "")
    assert said and "run_id" not in said  # cut, and told so without run_id


def test_each_tool_names_its_entries_and_the_default_narrow(run, monkeypatch, os_):  # noqa: F811
    from opensearch_mcp import case_scope

    c, _ = os_
    _doc(c, {f"f{i}": "x" * 60 for i in range(600)})
    page = srv.idx_get_event(event_id="d1", index=INDEX)
    assert page["page_note"].startswith(f"{page['returned']} of 600 fields fit the 32,000-byte")
    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    hosts = [f"{i:04d}-{'h' * 28}" for i in range(80)]
    first = run(_HostsCluster(hosts, TYPES), "idx_case_summary", case="acme")
    assert first["page_note"].startswith(f"{first['returned']} of 12 artifact types fit the")
    out, kept = srv._fit_pages(lambda n: {"pad": list(range(9000)), "e": [1] * n}, 3, 0)
    assert kept == 0 and out["too_large"].endswith(f": {srv._NARROW}")
    out, kept = srv._fit_pages(lambda n: {"e": ["y" * 400] * n}, 200, None)  # no next_offset
    assert 0 < kept < 200 and out["page_note"].endswith(
        f" reply limit; the rest are left out: {srv._NARROW}"
    )


@pytest.mark.parametrize("big", [{"pad": list(range(9000))}, {f"k{i}": i for i in range(5000)}])
def test_the_too_line_of_a_tool_without_narrow_is_the_same_at_both_last_steps(big):
    out, kept = srv._fit_pages(lambda n: {**big, "e": [1] * n}, 3, 0)  # its values; its totals
    line = r"this reply is ([\d,]+) bytes; with its (pad|entries and its other fields) it was "
    line += r"[\d,]+ bytes, over the 32,000 a client is sure to show whole, so they are left out: "
    said = re.fullmatch(line + srv._NARROW, out["too_large"])
    assert kept == 0 and said and int(said[1].replace(",", "")) == len(_sent(out)), out
    assert ("returned" in out) == ("pad" in big)  # the scalars step says it; the last, its totals


def _over(os_, way):  # a reply over the limit, by each way to a too_large
    c, _ = os_
    pad = {"total": 200, "pad": list(range(9000))}
    if way in ("pad", "totals"):
        big = pad if way == "pad" else {f"k{i}": i for i in range(5000)}
        return srv._fit_pages(lambda n: {**big, "e": [1] * n}, 3, 0)[0]
    docs = [{"msg": "z" * 300, "n": i} for i in range(200)]
    hits = [{"_index": f"{INDEX}-{i % 3}", "_id": f"doc{i:06d}" * 3} for i in range(200)]
    if way == "failed":  # 400 failed indices beside 200 hits
        failed = [f"{INDEX}-{i:03d}-" + "q" * 190 for i in range(400)]
        shards = {"total": 400, "successful": 0, "failed": 400,
                  "failures": [e for i in failed for e in psa.failures(i, "boom")]}  # fmt: skip
        c.search.return_value = {"_shards": shards, "hits": {"total": {"value": 900},
                                 "hits": [_hit(i) for i in range(200)]}}  # fmt: skip
        return srv.idx_search(query="*", index=INDEX, limit=200)
    return srv._logged_query({**pad, "results": docs}, srv.audit.resolve(), tool="idx_search",
                             items="results",
                             docs=("results",), offset=0, hits=hits if way == "hits" else None,
                             params={}, result_summary="x")  # fmt: skip


@pytest.mark.parametrize("way", ["pad", "totals", "logged", "hits", "failed", "unlogged",
                                 "unlogged hits"])  # fmt: skip
def test_a_reply_over_the_limit_states_the_bytes_it_is_sent_in(os_, monkeypatch, way):
    if way.startswith("unlogged"):  # its audit entry not written: the reply carries the note
        monkeypatch.setattr(srv.audit, "record", lambda **kw: OUTCOMES["write_failed"])
    out = _over(os_, way.removeprefix("unlogged").strip() or "logged")
    said = re.match(r"this reply is ([\d,]+) bytes;", out.get("too_large", ""))
    sent = len(_sent(out))
    assert said and int(said[1].replace(",", "")) == sent <= LIMIT, (sent, out.get("too_large"))


def _many_hosts(monkeypatch, n):
    from opensearch_mcp import case_scope

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    monkeypatch.setenv("VHIR_EXAMINER", "exam")  # an audit_id of one length: the edge rows' edge
    return [f"{i:04d}-{'h' * 28}" for i in range(n)]  # host ids, as long as a machine's


@pytest.mark.parametrize("n", [180, 240, 1000])
def test_a_case_summary_of_too_many_hosts_leaves_every_host_list_out_and_keeps_all_types(
    run,  # noqa: F811
    monkeypatch,
    n,
):
    big = _HostsCluster(_many_hosts(monkeypatch, n), TYPES)
    pages = _walk(lambda at: run(big, "idx_case_summary", case="acme", offset=at))
    assert [t for p in pages for t in p["artifacts"]] == TYPES  # all 12 types, as core
    assert not any("hosts" in p or "host_names" in p for p in pages)
    assert not any("hosts" in a for p in pages for a in p["artifacts"].values())
    note = pages[0]["hosts_note"]
    assert note.startswith(f"{n} hosts, left out") and "idx_host_inventory" in note


@pytest.mark.parametrize("n", [80, 160])
def test_a_case_summary_whose_hosts_fit_keeps_every_host_list(run, monkeypatch, n):  # noqa: F811
    big = _HostsCluster(_many_hosts(monkeypatch, n), TYPES)  # guard: hosts stay where they fit
    pages = _walk(lambda at: run(big, "idx_case_summary", case="acme", offset=at))
    assert [t for p in pages for t in p["artifacts"]] == TYPES
    assert all(len(p["hosts"]) == len(p["host_names"]) == n for p in pages)
    assert {len(a["hosts"]) for p in pages for a in p["artifacts"].values()} == {n}
    assert not any("hosts_note" in p for p in pages)


def test_the_call_the_hosts_note_names_lists_a_types_hosts(run, monkeypatch):  # noqa: F811
    hosts, asked = _many_hosts(monkeypatch, 240), []

    class Asked(_HostsCluster):
        def search(self, index=None, body=None, **kw):
            asked.append((index, body))
            return super().search(index, body, **kw)

    big = Asked(hosts, TYPES)
    note = run(big, "idx_case_summary", case="acme")["hosts_note"]
    words = "idx_aggregate groups one type's indices in this reply by the host.id field"
    assert words in note and "its limit parameter set over 240" in note
    its = ",".join(
        run(big, "idx_case_summary", case="acme", offset=3)["artifacts"]["type03"]["indices"]
    )
    asked.clear()
    out = run(big, "idx_aggregate", case="acme", field="host.id", index=its, limit=500)
    assert [b["key"] for b in out["buckets"]] == hosts
    index, body = asked[-1]
    assert index == its and body["aggs"]["agg"]["terms"] == {"field": "host.id", "size": 500}


def _bounded(call, most=40):
    """Pages of call(offset) by next_offset, at most `most` calls: (pages, the next offset)."""
    pages, at = [], 0
    while at is not None and len(pages) < most:
        pages.append(call(at))
        at = pages[-1].get("next_offset")
    return pages, at


def test_a_documents_next_offset_0_as_its_last_field_does_not_restart_the_walk(os_):
    c, _ = os_
    own = {"returned": 7, "page_note": "planted", "next_offset": 0}  # its last fields
    _doc(c, {**{f"f{i:03d}": "x" * 60 for i in range(600)}, **own})
    pages, at = _bounded(lambda at: srv.idx_get_event(event_id="d1", index=INDEX, offset=at))
    assert at is None and 1 < len(pages) < 40  # the walk ends: a bounded number of calls
    keys = [k for p in pages for k in p if k[:1] == "f" and k[1:].isdigit()]
    assert keys == [f"f{i:03d}" for i in range(600)]
    assert all(p.get("returned", 0) == len([k for k in p if k in keys]) for p in pages[:-1])
    assert "returned" not in pages[-1]  # the last page is whole from its offset, as in core
    named = (
        "fields ['returned', 'page_note', 'next_offset'] share names with this reply's own keys"
    )
    assert all(named in p["page_note"] and "planted" not in p["page_note"] for p in pages)
    assert srv.idx_get_event(event_id="d1", index=INDEX, field="next_offset")["value"] == "0"


@pytest.mark.parametrize(
    "key", ["_note", "_cut", "_as_json_text", "too_large", "audit_id", "returned", "page_note"]
)
def test_a_documents_field_named_as_a_reply_key_on_an_uncut_page_gives_way_and_is_named(os_, key):
    c, _ = os_
    _doc(c, {"a": 1, key: "planted"})
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    assert resp["a"] == 1 and resp.get(key) != "planted"  # the tool's own value, or none
    assert resp["audit_id"].startswith("opensearch-") and "returned" not in resp
    assert resp["_note"].startswith("Full document") and f"['{key}']" in resp["page_note"]
    assert srv.idx_get_event(event_id="d1", index=INDEX, field=key)["value"] == "planted"


@pytest.mark.parametrize("n", [80, 1000, 5000])
def test_ingest_status_names_run_id_only_with_a_run_listed(monkeypatch, n):
    done = [{"name": "evtx", "status": "complete", "indexed": 100}]
    _ingests(monkeypatch, [_ingest(f"run{i:04d}", done) for i in range(n)])
    resp = srv.idx_ingest_status()  # too many runs to list one: run_id= would name none
    said = resp.get("page_note", "") + resp.get("too_large", "")
    assert len(_sent(resp)) <= LIMIT
    assert ("run_id=" in said) == bool(resp.get("ingests")), said[-200:]
    assert "ingests" not in resp and said.endswith(srv._NARROW)


def test_a_key_that_only_starts_with_a_reply_key_is_the_documents_own(os_):
    c, _ = os_
    _doc(c, {"a": 1, "page_note.x": "v", "next_offsets": 2})
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    assert resp["page_note.x"] == "v" and resp["next_offsets"] == 2 and "page_note" not in resp


def test_a_paged_documents_own_key_is_named_after_the_pagers_note(os_):
    c, _ = os_
    _doc(c, {**{f"f{i:03d}": "x" * 60 for i in range(600)}, "returned": "planted"})
    page = srv.idx_get_event(event_id="d1", index=INDEX)
    own = "this tool returns each whole when its field parameter names it"
    note = page["page_note"]
    assert note.startswith(f"{page['returned']} of ") and "fit the" in note
    assert note.endswith(own) and "; fields ['returned'] share names" in note  # pager's first


@pytest.mark.parametrize(
    ("n", "pad"), [(177, p) for p in range(9)] + [(174, 111), (174, 112)]
)  # 174: a type fits only as the page is sent, with its audit_id, next_offset and note
def test_a_case_summary_at_the_edge_of_its_hosts_returns_a_type_at_every_offset(
    run,  # noqa: F811
    monkeypatch,
    n,
    pad,
):
    hosts = _many_hosts(monkeypatch, n)  # hosts just short of crowding out every type
    hosts[-1] += "x" * pad
    big = _HostsCluster(hosts, TYPES)
    for at in range(12):
        out = run(big, "idx_case_summary", case="acme", offset=at)
        assert len(_sent(out)) <= LIMIT and TYPES[at] in out["artifacts"], at


def _long_warning(monkeypatch):
    real = srv._add_investigation_hints

    def hints(resp, *a, **k):
        real(resp, *a, **k)
        resp.setdefault("warnings", []).append("w" * 70_000)  # cut to fit: the hosts stay

    monkeypatch.setattr(srv, "_add_investigation_hints", hints)


@pytest.mark.parametrize("at", [0, 12])  # 12: past the last type
def test_two_hosts_and_one_long_warning_keep_their_hosts(run, monkeypatch, at):  # noqa: F811
    hosts = _many_hosts(monkeypatch, 2)
    _long_warning(monkeypatch)
    pages = _walk(lambda o: run(_HostsCluster(hosts, TYPES), "idx_case_summary", case="acme",
                                offset=o + at))  # fmt: skip
    assert [t for p in pages for t in p["artifacts"]] == (TYPES if at == 0 else [])
    assert all(p["hosts"] == hosts and "hosts_note" not in p for p in pages)


@pytest.mark.parametrize("at", [0, 3])
def test_two_hosts_and_one_long_field_name_keep_their_hosts(run, monkeypatch, at):  # noqa: F811
    from _mapping_shapes import get_mapping

    hosts = _many_hosts(monkeypatch, 2)
    big = _HostsCluster(hosts, TYPES)
    idx = [r["index"] for r in big.rows]
    mapped = get_mapping({i: {("f" * 70_000 if i == idx[at] else "f1"): "keyword"} for i in idx})
    big.indices.get_mapping = lambda index, **k: mapped("*", **k)
    pages = _walk(lambda o: run(big, "idx_case_summary", case="acme", include_fields=True,
                                offset=o))  # fmt: skip
    assert [t for p in pages for t in p["fields_per_type"]] == TYPES
    assert all(p["hosts"] == hosts and "hosts_note" not in p for p in pages)


def test_a_case_summary_of_too_many_hosts_pages_its_fields_with_no_hosts(run, monkeypatch):  # noqa: F811
    from _mapping_shapes import get_mapping

    big = _HostsCluster(_many_hosts(monkeypatch, 1000), TYPES)
    fields = {f"{'f' * 70}{j:03d}": "keyword" for j in range(150)}  # each type's 150, long names
    mapped = get_mapping({r["index"]: fields for r in big.rows})
    big.indices.get_mapping = lambda index, **k: mapped("*", **k)
    pages = _walk(lambda o: run(big, "idx_case_summary", case="acme", include_fields=True,
                                offset=o))  # fmt: skip
    assert len(pages) > 1 and [t for p in pages for t in p["fields_per_type"]] == TYPES
    assert all(p["hosts_note"].startswith("1000 hosts, left out") for p in pages)
    assert not any("hosts" in p or "host_names" in p for p in pages)


@pytest.mark.parametrize("at", [0, 5], ids=["first", "between"])
def test_too_many_hosts_and_a_type_whose_fields_cannot_fit_alone_page_past_it(
    run,  # noqa: F811
    monkeypatch,
    at,
):
    from _mapping_shapes import get_mapping

    big = _HostsCluster(_many_hosts(monkeypatch, 1000), TYPES)  # no host list fits
    idx = f"case-acac00000001-{TYPES[at]}-0"
    mapped = get_mapping({r["index"]: ({f"{BIG}{j:03d}": "keyword" for j in range(150)}
                                       if r["index"] == idx else {"f1": "keyword"})
                          for r in big.rows})  # fmt: skip
    big.indices.get_mapping = lambda index, **k: mapped("*", **k)
    pages = _walk(lambda o: run(big, "idx_case_summary", case="acme", include_fields=True,
                                offset=o))  # fmt: skip
    walked = [(t, f) for p in pages for t, f in p["fields_per_type"].items()]
    assert [t for t, _ in walked] == TYPES  # each once, in name order, the big one too
    small = [[x["field"] for x in f] for t, f in walked if t != TYPES[at]]
    assert isinstance(dict(walked)[TYPES[at]], str) and small == [["f1"]] * 11, walked
    assert all(p["hosts_note"].startswith("1000 hosts, left out") for p in pages)
    told = [p["page_note"] for p in pages if TYPES[at] in p.get("page_note", "")]
    assert len(told) == 1 and idx in told[0] and "can't return" in told[0], told


@pytest.mark.parametrize(
    ("n", "how"), [(50, "past-the-end"), (70, "past-the-end"), (70, "empty-checklists")]
)
def test_runs_listed_with_no_checklist_rows_to_page_name_run_id(monkeypatch, n, how):
    done = [{"name": "evtx", "status": "complete", "indexed": 100}]
    _ingests(monkeypatch, [_ingest(f"run{i:04d}", done if how == "past-the-end" else [])
                           for i in range(n)])  # fmt: skip
    resp = srv.idx_ingest_status(offset=5 if how == "past-the-end" else 0)
    assert len(_sent(resp)) <= LIMIT and resp["ingests"]  # runs listed: run_id= names one
    assert resp["too_large"].endswith("from its run_id parameter set to a run_id in this reply")


def _edge(run, monkeypatch, at=0):  # noqa: F811
    """A case summary two hosts short of crowding out its types at offset `at`, the last host id
    padded: the pad where its hosts are first left out, and call(pad, at). Found, not fixed, so
    the edge rows hold as the reply's words change."""
    base = _many_hosts(monkeypatch, 300)

    def call(n, pad, at=at):
        hosts = base[: n - 1] + [base[n - 1] + "x" * pad]
        return run(_HostsCluster(hosts, TYPES), "idx_case_summary", case="acme", offset=at)

    n = next(n for n in range(100, 300) if "hosts_note" in call(n, 0)) - 2
    pad = next(p for p in range(2, 400) if "hosts_note" in call(n, p))
    return pad, lambda p, at=at: call(n, p, at)


@pytest.mark.parametrize("at", [0, 10])
def test_a_case_summary_keeps_its_hosts_to_the_last_byte_a_type_fits_with_them(
    run,  # noqa: F811
    monkeypatch,
    at,
):
    pad, call = _edge(run, monkeypatch, at)
    kept, before, left = call(pad - 1), call(pad - 2), call(pad)
    assert kept["hosts"] and "hosts_note" not in kept and [*kept["artifacts"]] == [TYPES[at]]
    step = len(_sent(kept)) - len(_sent(before))  # one character of the pad, as sent
    assert 0 < step and 0 <= LIMIT - len(_sent(kept)) < step  # one more would not fit
    assert "hosts" not in left and "hosts_note" in left and TYPES[at] in left["artifacts"]
    assert len(_sent(left)) <= LIMIT


_GONE = AuditOutcome("case_gone", detail="/home/examiner/cases/case-2026-10-30")


@pytest.mark.parametrize(
    "state", [_GONE, AuditOutcome("write_failed", detail="disk full")], ids=["gone", "failed"]
)
def test_a_call_not_recorded_leaves_out_the_hosts_its_warning_crowds_out(
    run,  # noqa: F811
    monkeypatch,
    state,
):
    pad, call = _edge(run, monkeypatch)  # the hosts fit by a few bytes, with an audit_id
    monkeypatch.setattr(srv.audit, "record", lambda **kw: state)  # a longer warning instead
    for at in range(12):
        out = call(pad - 1, at)
        assert len(_sent(out)) <= LIMIT and TYPES[at] in out["artifacts"], at
        assert "not recorded" in out["warning"] and ("hosts_note" in out or at), at


def test_a_call_with_no_case_leaves_out_the_hosts_its_note_crowds_out_and_says_where(
    run,  # noqa: F811
    monkeypatch,
):
    pad, call = _edge(run, monkeypatch)  # the hosts fit by a few bytes, with an audit_id
    monkeypatch.setattr(srv.audit, "record", lambda **kw: OUTCOMES["no_case"])  # longer
    out = call(pad - 1)
    assert out["audit"] == _note(OUTCOMES["no_case"]) and "audit_id" not in out
    assert len(_sent(out)) <= LIMIT and TYPES[0] in out["artifacts"] and "hosts" not in out
    note = out["hosts_note"]  # what was left out, and the tool that lists it
    assert "left out" in note and "idx_host_inventory" in note
    assert callable(srv.idx_host_inventory)


def _ladders(monkeypatch):
    real, seen = srv._fit_pages, []
    monkeypatch.setattr(srv, "_fit_pages", lambda *a, **k: seen.append(1) or real(*a, **k))
    return seen


@pytest.mark.parametrize(("n", "runs"), [(2, 1), (80, 1), (1000, 2)])
def test_a_case_summary_runs_the_pager_again_only_to_leave_its_hosts_out(
    run,  # noqa: F811
    monkeypatch,
    n,
    runs,
):
    seen = _ladders(monkeypatch)
    out = run(_HostsCluster(_many_hosts(monkeypatch, n), TYPES), "idx_case_summary", case="acme")
    assert len(seen) == runs and ("hosts_note" in out) == (runs == 2)


def test_a_case_summary_whose_types_fit_with_no_hosts_either_is_cut_once_without_them(
    run,  # noqa: F811
    monkeypatch,
):
    real = srv._add_investigation_hints

    def hints(resp, *a, **k):
        real(resp, *a, **k)
        resp.setdefault("warnings", []).extend(f"{i} " + "w" * 600 for i in range(400))

    monkeypatch.setattr(srv, "_add_investigation_hints", hints)
    seen = _ladders(monkeypatch)
    out = run(_HostsCluster(_many_hosts(monkeypatch, 2), TYPES), "idx_case_summary", case="acme")
    assert len(seen) == 2 and "hosts_note" in out and not out["artifacts"]  # the ladder says so
    assert out["too_large"].endswith(srv._NARROW) and len(_sent(out)) <= LIMIT


def test_run_id_keeps_only_a_run_of_the_active_case(monkeypatch):
    done = [{"name": "evtx", "status": "complete", "indexed": 100}]
    _ingests(monkeypatch, [_ingest("runA", done), {**_ingest("runX", done), "case_id": "c2"}])
    monkeypatch.setattr(srv, "_get_active_case", lambda: "c1")
    assert [s["run_id"] for s in srv.idx_ingest_status(run_id="runA")["ingests"]] == ["runA"]
    assert srv.idx_ingest_status(run_id="runX")["ingests"] == []  # another case's run
    every = srv.idx_ingest_status(case_id="*", run_id="runX")["ingests"]
    assert [s["run_id"] for s in every] == ["runX"]


def test_a_dotted_path_falls_back_to_a_shorter_key_when_the_longer_lacks_the_rest(os_):
    c, _ = os_
    _doc(c, {"a.b": {"z": 1}, "a": {"b": {"c": "deep"}}})
    assert srv.idx_get_event(event_id="d1", index=INDEX, field="a.b.c")["value"] == "deep"


def test_a_dotted_key_inside_an_object_is_matched_whole(os_):
    c, _ = os_
    _doc(c, {"w": {"e.d": {"S": "s1"}}})
    assert srv.idx_get_event(event_id="d1", index=INDEX, field="w.e.d.S")["value"] == "s1"
    _doc(c, {"w": {"e.d": "s2"}})
    assert srv.idx_get_event(event_id="d1", index=INDEX, field="w.e.d")["value"] == "s2"


def test_a_case_listing_its_indices_out_of_name_order_pages_its_types_in_name_order(
    run,  # noqa: F811
    monkeypatch,
):
    from opensearch_mcp import case_scope

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    hosts = [f"{i:04d}-{'h' * 28}" for i in range(80)]
    big = _HostsCluster(hosts, TYPES[::-1])  # the cluster lists type11's index first
    pages = _walk(lambda at: run(big, "idx_case_summary", case="acme", offset=at))
    assert len(pages) > 1
    assert [t for p in pages for t in p["artifacts"]] == TYPES  # each type once, in name order
