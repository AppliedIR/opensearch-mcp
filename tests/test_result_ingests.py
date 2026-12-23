"""A search's audit entry records which ingests its results came from.

Every indexed record carries `vhir.ingest_audit_id`, the audit id of the
parser entry that wrote it. idx_search and idx_get_event add the distinct ids
of the records they returned to their audit entry, as
`params.result_ingests` (sorted), so a finding citing those results traces to
the files and tools behind them. idx_count, idx_aggregate, idx_timeline and
idx_field_values summarise records, so the same request carries a sibling
terms aggregation on the id; the records with no id and any past the cap are
logged too, never dropped silently. The reply is unchanged. The client is a
mock; the audit log is captured.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest
from _mapping_shapes import serve
from sift_common.audit import AuditOutcome

import opensearch_mcp.server as srv

INDEX = "case-0123abcdef01-evtx-0"


def _hit(n, aid, nested=False):
    src = {"event.code": "4624", "host.name": "RD01"}
    if aid is not None:
        if nested:
            src["vhir"] = {"ingest_audit_id": aid}
        else:
            src["vhir.ingest_audit_id"] = aid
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
    return c, logged


def _search(c, hits):
    c.search.return_value = {"hits": {"total": {"value": len(hits)}, "hits": hits}}
    return srv.idx_search(query="event.code:4624", index=INDEX, compact=True)


def test_a_search_records_the_distinct_ingests_of_its_results_sorted(os_):
    c, logged = os_
    hits = [_hit(1, "opensearch-ex-20261008-007"), _hit(2, "opensearch-ex-20261008-003"),
            _hit(3, "opensearch-ex-20261008-007"), _hit(4, "opensearch-ex-20261008-005",
                                                         nested=True)]  # fmt: skip
    resp = _search(c, hits)
    (entry,) = logged
    assert entry["tool"] == "idx_search"
    assert entry["params"]["result_ingests"] == [
        "opensearch-ex-20261008-003", "opensearch-ex-20261008-005",
        "opensearch-ex-20261008-007",
    ]  # fmt: skip
    assert "result_ingests" not in resp  # the reply is unchanged


def test_records_without_an_ingest_id_record_none(os_):
    c, logged = os_
    _search(c, [_hit(1, None), _hit(2, "")])
    assert logged[0]["params"]["result_ingests"] == []


def test_compact_results_still_record_the_ingests(os_):
    """Compact mode trims what the reply shows, not what is recorded."""
    c, logged = os_
    _search(c, [_hit(1, "opensearch-ex-20261008-001")])
    assert logged[0]["params"]["result_ingests"] == ["opensearch-ex-20261008-001"]


def test_a_fetched_event_records_its_ingest(os_, monkeypatch):
    c, logged = os_
    c.get.return_value = _hit(1, "opensearch-ex-20261008-004")
    monkeypatch.setattr(srv, "_resolve_index", lambda *a, **k: (INDEX, None))
    doc = srv.idx_get_event(event_id="d1", index=INDEX)
    (entry,) = logged
    assert entry["tool"] == "idx_get_event"
    assert entry["params"]["result_ingests"] == ["opensearch-ex-20261008-004"]
    assert "result_ingests" not in doc


def _stamped(n, aid):
    hit = _hit(n, aid)
    hit["_source"].update({"vhir.content_hash": f"{n:064x}", "vhir.original.sha256": "ab" * 32})
    return hit


def test_a_search_records_each_record_it_returned_and_how_many_carry_no_ingest(os_):
    c, logged = os_
    _search(c, [_stamped(1, "opensearch-ex-20261009-001"), _stamped(2, None)])
    params = logged[0]["params"]
    assert params["result_ingests"] == ["opensearch-ex-20261009-001"]
    assert params["result_ingests_missing"] == 1  # never dropped silently
    assert params["result_docs"] == [
        {"_index": INDEX, "_id": "d1", "ingest_audit_id": "opensearch-ex-20261009-001",
         "content_hash": f"{1:064x}", "original_sha256": "ab" * 32},
        {"_index": INDEX, "_id": "d2", "ingest_audit_id": "",
         "content_hash": f"{2:064x}", "original_sha256": "ab" * 32},
    ]  # fmt: skip


def test_a_fetched_event_records_its_record(os_, monkeypatch):
    c, logged = os_
    c.get.return_value = _stamped(1, "opensearch-ex-20261009-004")
    monkeypatch.setattr(srv, "_resolve_index", lambda *a, **k: (INDEX, None))
    srv.idx_get_event(event_id="d1", index=INDEX)
    (doc,) = logged[0]["params"]["result_docs"]
    assert doc["_id"] == "d1" and doc["content_hash"] == f"{1:064x}"
    assert doc["ingest_audit_id"] == "opensearch-ex-20261009-004"
    assert "result_ingests_missing" not in logged[0]["params"]


def _summary(ids=(), missing=0, other=0, **own):
    return {
        "hits": {"total": {"value": 9}, "hits": []},
        "aggregations": {
            **own,
            "result_ingests": {
                "buckets": [{"key": k, "doc_count": 1} for k in ids],
                "sum_other_doc_count": other,
            },
            "result_ingests_missing": {"doc_count": missing},
        },
    }


SUMMARIES = {
    "idx_count": (lambda: srv.idx_count(query="*", index=INDEX), {}),
    "idx_aggregate": (
        lambda: srv.idx_aggregate(field="host.name", index=INDEX),
        {"agg": {"buckets": [{"key": "RD01", "doc_count": 9}]}},
    ),
    "idx_timeline": (
        lambda: srv.idx_timeline(index=INDEX),
        {
            "timeline": {"buckets": [{"key_as_string": "2026-10-08T00:00:00Z", "doc_count": 9}]},
            "early": {"doc_count": 0},  # the default timeline also counts records before 1990
            "late": {"doc_count": 0},  # and records after a day from now
        },
    ),
    "idx_field_values": (
        lambda: srv.idx_field_values(field="host.name", index=INDEX),
        {"values": {"buckets": [{"key": "RD01", "doc_count": 9}]}},
    ),
}


@pytest.mark.parametrize("tool", sorted(SUMMARIES))
def test_a_summary_records_the_ingests_of_the_records_it_counted(os_, tool):
    c, logged = os_
    call, own = SUMMARIES[tool]
    ids = ["opensearch-ex-20261008-007", "opensearch-ex-20261008-003"]
    c.search.return_value = _summary(ids, **own)
    resp = call()
    (entry,) = logged
    assert entry["tool"] == tool
    assert entry["params"]["result_ingests"] == sorted(ids)
    assert "result_ingests_missing" not in entry["params"]
    assert "result_ingests_overflow" not in entry["params"]
    assert "result_ingests" not in json.dumps(resp)  # the reply is unchanged
    aggs = c.search.call_args.kwargs["body"]["aggs"]  # top-level siblings
    assert aggs["result_ingests"] == {
        "terms": {"field": "vhir.ingest_audit_id", "size": srv._INGEST_AGG_CAP}
    }
    assert aggs["result_ingests_missing"] == {"missing": {"field": "vhir.ingest_audit_id"}}
    covered = {"searched"} if tool in COVERED else set()
    assert set(aggs) == {"result_ingests", "result_ingests_missing", *own, *covered}


@pytest.mark.parametrize("tool", sorted(SUMMARIES))
def test_records_with_no_id_and_ids_past_the_cap_are_logged(os_, tool):
    c, logged = os_
    call, own = SUMMARIES[tool]
    c.search.return_value = _summary(["opensearch-ex-20261008-001"], missing=4, other=12, **own)
    call()
    params = logged[0]["params"]
    assert params["result_ingests"] == ["opensearch-ex-20261008-001"]
    assert params["result_ingests_missing"] == 4
    assert params["result_ingests_overflow"] == 12
    assert params["result_ingests_cap"] == srv._INGEST_AGG_CAP


def test_a_count_is_a_search_of_no_records_counting_every_match(os_):
    c, _ = os_
    c.search.return_value = {**_summary(), "hits": {"total": {"value": 12345}, "hits": []}}
    assert srv.idx_count(query="*", index=INDEX)["count"] == 12345
    body = c.search.call_args.kwargs["body"]
    assert body["size"] == 0 and body["track_total_hits"] is True
    c.count.assert_not_called()


COVERED = {"idx_count", "idx_aggregate"}  # and idx_search: they record what they searched

SHARDS = {"total": 3, "successful": 3, "skipped": 0, "failed": 0}


def _nothing_found(own=None, indices=(("case-x-evtx-rd01", 9),), ingests=(("opensearch-ex-1", 9),),
                   missing=0, other=0):  # fmt: skip
    """A reply that matched nothing, with the searched coverage of the indices."""
    return {
        "_shards": SHARDS,
        "timed_out": False,
        "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
        "aggregations": {
            **(own or {}),
            "result_ingests": {"buckets": [], "sum_other_doc_count": 0},
            "result_ingests_missing": {"doc_count": 0},
            "searched": {
                "doc_count": sum(n for _, n in indices),
                "indices": {"buckets": [{"key": k, "doc_count": n} for k, n in indices],
                            "sum_other_doc_count": 0},
                "ingests": {"buckets": [{"key": k, "doc_count": n} for k, n in ingests],
                            "sum_other_doc_count": other},
                "ingests_missing": {"doc_count": missing},
            },
        },
    }  # fmt: skip


NOTHING = {
    "idx_search": lambda: srv.idx_search(query="evil.exe", index=INDEX),
    "idx_count": lambda: srv.idx_count(query="evil.exe", index=INDEX),
    "idx_aggregate": lambda: srv.idx_aggregate(field="host.name", query="evil", index=INDEX),
}
OWN = {"idx_aggregate": {"agg": {"buckets": []}}}


@pytest.mark.parametrize("tool", sorted(NOTHING))
def test_a_query_that_found_nothing_records_every_index_and_ingest_it_searched(os_, tool):
    c, logged = os_
    c.search.return_value = _nothing_found(
        OWN.get(tool), indices=(("case-x-evtx-rd01", 9), ("case-x-evtx-dc01", 4)),
        ingests=(("opensearch-ex-1", 9), ("opensearch-ex-2", 3)), missing=1)  # fmt: skip
    resp = NOTHING[tool]()
    searched = logged[0]["params"]["searched"]
    assert searched == {
        "v": 1, "hits": 0, "hits_relation": "eq", "shards": SHARDS, "timed_out": False,
        "records": 13,
        "indices": [{"index": "case-x-evtx-rd01", "records": 9},
                    {"index": "case-x-evtx-dc01", "records": 4}],
        "indices_overflow": 0,
        "ingests": [{"id": "opensearch-ex-1", "records": 9},
                    {"id": "opensearch-ex-2", "records": 3}],
        "ingests_overflow": 0, "ingests_missing": 1, "cap": srv._SEARCHED_INGEST_CAP,
        "closed": [],
    }  # fmt: skip
    assert "searched" not in json.dumps(resp)  # the reply is unchanged
    agg = c.search.call_args.kwargs["body"]["aggs"]["searched"]
    assert agg["global"] == {}  # every record in the indices, not only the matches
    assert agg["aggs"]["indices"]["terms"]["field"] == "_index"
    assert agg["aggs"]["ingests"]["terms"] == {"field": "vhir.ingest_audit_id", "size": 10_000}
    assert agg["aggs"]["indices"]["terms"]["size"] == 1000
    assert agg["aggs"]["ingests_missing"] == {"missing": {"field": "vhir.ingest_audit_id"}}


@pytest.mark.parametrize("tool", sorted(NOTHING))
def test_an_incomplete_answer_and_ingests_past_the_cap_are_recorded(os_, tool):
    c, logged = os_
    reply = _nothing_found(OWN.get(tool), other=5)
    reply["_shards"] = {"total": 3, "successful": 2, "skipped": 0, "failed": 1}
    reply["timed_out"] = True
    c.search.return_value = reply
    NOTHING[tool]()
    searched = logged[0]["params"]["searched"]
    assert searched["shards"]["failed"] == 1 and searched["timed_out"] is True
    assert searched["ingests_overflow"] == 5


def test_a_search_that_found_records_keeps_only_its_counts(os_):
    c, logged = os_
    c.search.return_value = {"_shards": SHARDS, "timed_out": False,
                             "hits": {"total": {"value": 1, "relation": "eq"},
                                      "hits": [_hit(1, "opensearch-ex-1")]}}  # fmt: skip
    srv.idx_search(query="*", index=INDEX)
    assert logged[0]["params"]["searched"] == {
        "v": 1,
        "hits": 1,
        "hits_relation": "eq",
        "shards": SHARDS,
        "timed_out": False,
    }


def test_a_refused_query_records_no_coverage(os_):
    c, logged = os_
    none = {"total": 0, "successful": 0, "skipped": 0, "failed": 0}
    c.search.return_value = {"_shards": none, "hits": {"total": {"value": 0}, "hits": []}}
    assert "error" in srv.idx_count(query="*", index="case-x-nosuch-*")
    assert "searched" not in logged[0]["params"]


QUERIES = {
    "idx_search": lambda c: (_search_reply(c), srv.idx_search(query="*", index=INDEX))[1],
    "idx_get_event": lambda c: srv.idx_get_event(event_id="d1", index=INDEX),
    **{name: (lambda c, run=run: run()) for name, (run, _own) in SUMMARIES.items()},
}


def _search_reply(c):
    c.search.return_value = {"hits": {"total": {"value": 1}, "hits": [_hit(1, "x-001")]}}


@pytest.mark.parametrize("tool", sorted(QUERIES))
def test_a_query_saves_its_response_as_returned_and_its_entry_holds_the_hash(
    os_, tool, tmp_path, monkeypatch
):
    import hashlib

    from sift_common.audit import AuditWriter

    c, _ = os_
    case = tmp_path / "case"
    (case / "audit").mkdir(parents=True)
    monkeypatch.setattr(srv, "audit", AuditWriter("opensearch-mcp", audit_dir=str(case / "audit")))
    monkeypatch.setattr(srv, "_resolve_index", lambda *a, **k: (INDEX, None))
    c.get.return_value = _hit(1, "x-001")
    if tool in SUMMARIES:
        c.search.return_value = _summary(["x-001"], **SUMMARIES[tool][1])
    resp = QUERIES[tool](c)
    lines = (case / "audit" / "opensearch-mcp.jsonl").read_text().splitlines()
    (entry,) = [json.loads(line) for line in lines]
    saved = case / "extractions" / entry["audit_id"] / "response.json"
    assert entry["tool"] == tool and resp["audit_id"] == entry["audit_id"]
    assert json.loads(saved.read_text()) == json.loads(json.dumps(resp, default=str))
    assert entry["response"] == {
        "path": str(saved),
        "sha256": hashlib.sha256(saved.read_bytes()).hexdigest(),
    }


def _real_case(tmp_path, monkeypatch):
    from sift_common.audit import AuditWriter

    case = tmp_path / "case"
    (case / "audit").mkdir(parents=True)
    monkeypatch.setattr(srv, "audit", AuditWriter("opensearch-mcp", audit_dir=str(case / "audit")))
    return case


@pytest.mark.parametrize("tool", sorted(NOTHING))
def test_the_ingests_searched_are_saved_beside_the_reply_and_the_entry_stays_small(
    os_, tool, tmp_path, monkeypatch
):
    import hashlib

    c, _ = os_
    case = _real_case(tmp_path, monkeypatch)
    many = tuple((f"opensearch-ex-{i}", 1) for i in range(10_000))
    c.search.return_value = _nothing_found(
        OWN.get(tool), indices=(("case-x-evtx-rd01", 10_000),), ingests=many, missing=0
    )
    resp = NOTHING[tool]()
    (line,) = (case / "audit" / "opensearch-mcp.jsonl").read_text().splitlines()
    entry = json.loads(line)
    searched = entry["params"]["searched"]
    saved = case / "extractions" / resp["audit_id"] / "searched.json"
    assert "ingests" not in searched and len(line) < 5000
    assert searched["ingests_file"] == {
        "path": str(saved),
        "sha256": hashlib.sha256(saved.read_bytes()).hexdigest(),
        "count": 10_000,
    }
    assert json.loads(saved.read_text()) == [{"id": k, "records": n} for k, n in many]
    assert searched["ingests_overflow"] == 0 and searched["cap"] == 10_000


def test_a_search_that_found_records_saves_no_list_of_ingests(os_, tmp_path, monkeypatch):
    c, _ = os_
    case = _real_case(tmp_path, monkeypatch)
    c.search.return_value = {"_shards": SHARDS, "timed_out": False,
                             "hits": {"total": {"value": 1, "relation": "eq"},
                                      "hits": [_hit(1, "opensearch-ex-1")]}}  # fmt: skip
    resp = srv.idx_search(query="*", index=INDEX)
    folder = case / "extractions" / resp["audit_id"]
    assert [p.name for p in folder.iterdir()] == ["response.json"]


def test_an_entry_that_wasnt_written_leaves_no_list_of_ingests(os_, tmp_path, monkeypatch):
    from sift_common.audit import AuditOutcome

    c, _ = os_
    case = _real_case(tmp_path, monkeypatch)
    c.search.return_value = _nothing_found()
    monkeypatch.setattr(srv.audit, "record", lambda **k: AuditOutcome("write_failed", detail="x"))
    NOTHING["idx_search"]()
    assert not list((case / "extractions").iterdir())


def test_a_query_s_entry_stays_in_the_case_its_id_was_minted_for(os_, tmp_path, monkeypatch):
    from sift_common.audit import AuditWriter

    c, _ = os_
    a, b = tmp_path / "case-a", tmp_path / "case-b"
    for d in (a, b):
        (d / "audit").mkdir(parents=True)
        (d / "CASE.yaml").write_text(f"case_id: {d.name}\n")
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    pointer = home / ".vhir" / "active_case"
    pointer.write_text(str(a))
    monkeypatch.setenv("HOME", str(home))
    for var in ("VHIR_ACTIVE_CASE", "VHIR_CASE_DIR", "VHIR_AUDIT_DIR"):
        monkeypatch.delenv(var, raising=False)
    writer = AuditWriter("opensearch-mcp")
    real = writer.resolve

    def then_switch(*x, **k):  # b is active by the time it logs
        got = real(*x, **k)
        pointer.write_text(str(b))
        return got

    monkeypatch.setattr(writer, "resolve", then_switch)
    monkeypatch.setattr(srv, "audit", writer)
    monkeypatch.setattr(srv, "_resolve_index", lambda *a, **k: (INDEX, None))
    c.get.return_value = _hit(1, "x-001")
    resp = srv.idx_get_event(event_id="d1", index=INDEX)
    (entry,) = [
        json.loads(x) for x in (a / "audit" / "opensearch-mcp.jsonl").read_text().splitlines()
    ]
    assert entry["audit_id"] == resp["audit_id"] and entry["case_id"] == "case-a"
    assert (a / "extractions" / resp["audit_id"] / "response.json").exists()
    assert not (b / "audit" / "opensearch-mcp.jsonl").exists()


@pytest.mark.parametrize("tool", sorted(NOTHING))
def test_a_closed_index_a_search_left_out_is_recorded(os_, tool):
    c, logged = os_
    c.search.return_value = _nothing_found(OWN.get(tool))
    c.cat.indices.side_effect = lambda **kw: (
        [{"index": "case-x-mft-rd01", "status": "close"}]
        if kw.get("expand_wildcards") == "closed"
        else []
    )
    NOTHING[tool]()
    assert logged[0]["params"]["searched"]["closed"] == ["case-x-mft-rd01"]


@pytest.mark.parametrize("tool", sorted(NOTHING))
def test_closed_indices_that_couldnt_be_read_are_recorded_as_unknown(os_, tool):
    c, logged = os_
    c.search.return_value = _nothing_found(OWN.get(tool))

    def cat(**kw):
        if kw.get("expand_wildcards") == "closed":
            raise RuntimeError("no")
        return []

    c.cat.indices.side_effect = cat
    NOTHING[tool]()
    assert logged[0]["params"]["searched"]["closed"] is None


TEXT_FAILURE = {"index": "case-x-old-rd01", "reason": {
    "type": "illegal_argument_exception",
    "reason": "Text fields are not optimised for operations that require per-document field "
              "data like aggregations and sorting, so these operations are disabled by default. "
              "Please use a keyword field instead. Alternatively, set fielddata=true on "
              "[vhir.ingest_audit_id]"}}  # fmt: skip


@pytest.mark.parametrize("tool", sorted(NOTHING))
def test_an_index_that_keeps_the_ingest_id_as_text_is_searched_again_without_tracing(os_, tool):
    # the aggregation on a text field fails that index's shards: the search
    # would lose its hits there, so it runs again without the aggregations
    c, logged = os_
    failed = _nothing_found(OWN.get(tool))
    failed["_shards"] = {"total": 3, "successful": 2, "skipped": 0, "failed": 1,
                         "failures": [TEXT_FAILURE]}  # fmt: skip
    again = {"_shards": SHARDS, "timed_out": False, "aggregations": OWN.get(tool) or {},
             "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}  # fmt: skip
    c.search.side_effect = [failed, again]
    resp = NOTHING[tool]()
    assert not resp.get("partial"), resp  # the second answer, from every shard
    first, second = (call.kwargs["body"] for call in c.search.call_args_list)
    assert "searched" in first["aggs"]
    assert not {"searched", "result_ingests", "result_ingests_missing"} & set(
        second.get("aggs", {})
    )
    assert first["query"] == second["query"]
    searched = logged[0]["params"]["searched"]
    assert searched["untraceable"] == ["case-x-old-rd01"] and "indices" not in searched


def test_a_request_that_failed_on_the_text_ingest_id_is_searched_again(os_):
    c, logged = os_

    class Failed(Exception):
        info = {"error": {"root_cause": [TEXT_FAILURE]}}

    again = {"_shards": SHARDS, "timed_out": False,
             "hits": {"total": {"value": 2, "relation": "eq"},
                      "hits": [_hit(1, "opensearch-ex-1"),
                               _hit(2, "opensearch-ex-1")]}}  # fmt: skip
    c.search.side_effect = [Failed("search_phase_execution_exception"), again]
    resp = srv.idx_search(query="event.code:4624", index=INDEX)
    assert resp["total"] == 2
    assert logged[0]["params"]["searched"]["untraceable"] == ["case-x-old-rd01"]


def test_an_unrelated_failure_isnt_searched_again(os_):
    c, _ = os_
    c.search.side_effect = [ValueError("boom")]
    with pytest.raises(ValueError):
        srv.idx_search(query="*", index=INDEX)
    assert c.search.call_count == 1


def test_a_window_counts_the_records_it_left_out_for_having_no_event_time(os_):
    c, logged = os_
    reply = _nothing_found()
    reply["aggregations"]["searched"]["indices"]["buckets"] = [
        {"key": "case-x-mft-rd01", "doc_count": 9, "untimed": {"doc_count": 9}}]  # fmt: skip
    c.search.return_value = reply
    srv.idx_search(
        query="FileName:*.evtx", index=INDEX, time_from="2015-03-20", time_to="2015-03-25"
    )
    agg = c.search.call_args.kwargs["body"]["aggs"]["searched"]["aggs"]["indices"]
    assert agg["aggs"] == {"untimed": {"missing": {"field": "@timestamp"}}}
    assert logged[0]["params"]["searched"]["indices"] == [
        {"index": "case-x-mft-rd01", "records": 9, "untimed": 9}]  # fmt: skip


@pytest.mark.parametrize("tool", sorted(NOTHING))
def test_every_search_asks_for_records_with_no_event_time(os_, tool):
    # a window can be in the query itself: idx_count and idx_aggregate have no other
    c, _ = os_
    c.search.return_value = _nothing_found(OWN.get(tool))
    NOTHING[tool]()
    agg = c.search.call_args.kwargs["body"]["aggs"]["searched"]["aggs"]["indices"]
    assert agg["aggs"] == {"untimed": {"missing": {"field": "@timestamp"}}}


@pytest.mark.parametrize(
    "reason, said",
    [
        ({"type": "illegal_argument_exception", "reason": None,
          "caused_by": {"reason": "Text fields are not optimised"}},
         "Text fields are not optimised"),
        ({"type": "illegal_argument_exception"}, "illegal_argument_exception"),
        (None, "no reason given"),
    ],
)  # fmt: skip
def test_a_shard_failure_names_its_reason_never_none(reason, said):
    failure = {"index": "case-x-old-rd01", "reason": reason}
    result = {"_shards": {"total": 2, "successful": 1, "failed": 1, "failures": [failure]}}
    warning = srv._shard_gap(result)["partial_warning"]
    assert said in warning and "None" not in warning
