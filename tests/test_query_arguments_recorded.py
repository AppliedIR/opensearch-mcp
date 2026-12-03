# ruff: noqa: F811 - `cases` is the fixture imported below
"""A query's audit entry carries every argument that shapes its answer, with the value
used, on the result path and on the no-index path. Both paths take the call's case
once and record it, and the case a query named, by the same rule.

The audit writer is real; OpenSearch is the stand-in from test_partial_shard_answers.
"""

from __future__ import annotations

import pytest
from test_partial_shard_answers import Cluster
from test_query_record_and_errors import BRAVO, OK, ask, cases, entries  # noqa: F401

from opensearch_mcp import server as srv

NONE = {"total": 0, "successful": 0, "skipped": 0, "failed": 0}  # nothing was searched
WIN = {"time_from": "2026-01-01T00:00:00Z", "time_to": "2026-01-02T00:00:00Z"}
CALLS = {
    "idx_search": ({"query": "event.code:4624", "limit": 900, "offset": 5,
                    "sort": "@timestamp:asc", "compact": False, **WIN},
                   {"query": "event.code:4624", "limit": 200, "offset": 5,
                    "sort": "@timestamp:asc", "compact": False, **WIN}),
    "idx_timeline": ({"query": "event.code:4624", "interval": "1d",
                      "time_field": "@timestamp", **WIN},
                     {"query": "event.code:4624", "interval": "1d",
                      "time_field": "@timestamp", **WIN}),
    "idx_aggregate": ({"field": "host.id", "query": "*", "limit": 900},
                      {"field": "host.id", "query": "*", "limit": 500}),
    "idx_field_values": ({"field": "host.id", "query": "*", "limit": 900},
                         {"field": "host.id", "query": "*", "limit": 500}),
}  # fmt: skip
USED = {
    "time-field-not-the-default": ("idx_timeline", {"query": "event.code:4624", "interval": "1d",
                                                    "time_field": "event.created", **WIN},
                                   {"query": "event.code:4624", "interval": "1d",
                                    "time_field": "event.created", **WIN}),
}  # fmt: skip
REFUSED = {  # (tool, call, what the refusal says, what its entry records)
    "offset-over-the-window": ("idx_search", {"query": "event.code:4624", "offset": 12000, **WIN},
                               "offset 12000 is past the first 10,000 hits", {"offset": 12000}),
    "sort-order-not-asc-or-desc": ("idx_search", {"query": "*", "sort": "@timestamp:up"},
                                   "sort order must be asc or desc", {"sort": "@timestamp:up"}),
    "aggregate-field-a-wildcard": ("idx_aggregate", {"field": "host.*", "query": "*"},
                                   "'host.*' is not one field name", {"field": "host.*"}),
    "field-values-field-a-wildcard": ("idx_field_values", {"field": "host.*", "query": "*"},
                                      "'host.*' is not one field name", {"field": "host.*"}),
}  # fmt: skip


def _params(root, reply):
    (e,) = [e for e in entries(root / "alpha") if e["audit_id"] == reply["audit_id"]]
    return e["params"]


def _wrong(params, want):
    got = {k: params.get(k, "<absent>") for k in want}
    return {k: v for k, v in got.items() if v != want[k]}


def _clusters(path, cls=Cluster):
    if path == "result":
        return cls(OK, total=1, buckets=[("WKS1", 1)], indices=[BRAVO]), {}
    return cls(NONE, indices=[BRAVO]), {"index": BRAVO}


class Bodies(Cluster):
    """The stand-in, keeping each search body it was sent."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.bodies = []

    def search(self, index=None, body=None, **kw):
        self.bodies.append(body or {})
        return super().search(index=index, body=body, **kw)


@pytest.mark.parametrize("tool", list(CALLS))
def test_the_result_records_every_argument(cases, monkeypatch, tool):
    root, activate = cases
    activate("alpha")
    call, want = CALLS[tool]
    cluster, _ = _clusters("result")
    params = _params(root, ask(monkeypatch, tool, cluster=cluster, case_id="bravo", **call))
    assert params["query"] == call["query"]
    assert _wrong(params, want) == {}


@pytest.mark.parametrize("tool", list(CALLS))
def test_the_no_index_answer_records_the_same(cases, monkeypatch, tool):
    root, activate = cases
    activate("alpha")
    call, want = CALLS[tool]
    cluster, extra = _clusters("noindex")
    reply = ask(monkeypatch, tool, cluster=cluster, case_id="bravo", **extra, **call)
    assert "nothing was searched" in reply.get("error", ""), reply
    params = _params(root, reply)
    assert params["query"] == call["query"]
    assert _wrong(params, {**want, "queried_case": "bravo"}) == {}


@pytest.mark.parametrize("path", ["result", "noindex"])
@pytest.mark.parametrize("name", list(USED))
def test_the_value_used_is_recorded(cases, monkeypatch, name, path):
    root, activate = cases
    activate("alpha")
    tool, call, want = USED[name]
    cluster, extra = _clusters(path)
    if path == "noindex":
        want = {**want, "queried_case": "bravo"}
    reply = ask(monkeypatch, tool, cluster=cluster, case_id="bravo", **extra, **call)
    params = _params(root, reply)
    assert params["query"] == call["query"]
    assert _wrong(params, want) == {}


@pytest.mark.parametrize("path", ["result", "noindex"])
@pytest.mark.parametrize("offset", [10000, 12000])
def test_an_offset_past_the_first_10000_hits_is_refused_unsearched(
    cases, monkeypatch, offset, path
):
    """OpenSearch refuses a search that reaches past its max_result_window: an offset
    there is refused before any search, on both paths."""
    _, activate = cases
    activate("alpha")
    cluster, extra = _clusters(path, Bodies)
    reply = ask(monkeypatch, "idx_search", cluster=cluster, case_id="bravo", **extra,
                query="event.code:4624", offset=offset, **WIN)  # fmt: skip
    assert reply["error"].startswith(f"offset {offset} is past the first 10,000 hits"), reply
    assert cluster.bodies == []  # no search sent, with a query or without


@pytest.mark.parametrize("path", ["result", "noindex"])
@pytest.mark.parametrize("name", list(REFUSED))
def test_a_refused_call_has_one_entry_with_what_it_was_given(cases, monkeypatch, name, path):
    """Refused before any search, the call still has one entry, in the case it began
    in, saying what it was given and why it was refused, as a query that matched no
    index has."""
    root, activate = cases
    activate("alpha")
    tool, call, says, want = REFUSED[name]
    cluster, extra = _clusters(path)
    reply = ask(monkeypatch, tool, cluster=cluster, case_id="bravo", **extra, **call)
    assert says in reply.get("error", ""), reply
    got = [e for c in ("alpha", "bravo") for e in entries(root / c) if e.get("tool") == tool]
    assert [(e["audit_id"], e.get("result_summary")) for e in got] == [
        (reply.get("audit_id"), {"value": reply["error"]})
    ]  # a str summary is stored as {"value": ...}
    want = {**want, "query": call["query"], "queried_case": "bravo"}
    assert _wrong(got[0]["params"], want) == {}


@pytest.mark.parametrize("path", ["result", "noindex"])
def test_a_negative_offset_is_searched_and_recorded_as_0(cases, monkeypatch, path):
    root, activate = cases
    activate("alpha")
    cluster, extra = _clusters(path, Bodies)
    reply = ask(monkeypatch, "idx_search", cluster=cluster, case_id="bravo", **extra,
                query="event.code:4624", offset=-5)  # fmt: skip
    sent = [b.get("from", "<absent>") for b in cluster.bodies if "query" in b]
    assert all(f == "<absent>" or f >= 0 for f in sent)
    assert _params(root, reply).get("offset") == 0


def test_two_windows_give_two_entries_that_differ(cases, monkeypatch):
    root, activate = cases
    activate("alpha")
    got = []
    for frm in ("2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"):
        reply = ask(
            monkeypatch,
            "idx_search",
            cluster=Cluster(OK, total=1, indices=[BRAVO]),
            case_id="bravo",
            query="event.code:4624",
            time_from=frm,
        )
        got.append({k: v for k, v in _params(root, reply).items()
                    if k not in ("result_docs", "result_ingests")})  # fmt: skip
    assert got[0] != got[1]


def test_a_count_records_its_query_index_and_scope(cases, monkeypatch):
    root, activate = cases
    activate("alpha")
    reply = ask(
        monkeypatch,
        "idx_count",
        cluster=Cluster(OK, total=1, indices=[BRAVO]),
        case_id="bravo",
        query="event.code:4624",
    )
    assert {"query", "index", "scope"} <= set(_params(root, reply))


def test_a_window_in_the_query_string_is_recorded(cases, monkeypatch):
    root, activate = cases
    activate("alpha")
    q = 'event.code:4624 AND @timestamp:["2026-01-01" TO "2026-01-02"]'
    reply = ask(
        monkeypatch,
        "idx_search",
        cluster=Cluster(OK, total=1, indices=[BRAVO]),
        case_id="bravo",
        query=q,
    )
    assert _params(root, reply)["query"] == q


INDEX = {"alpha": "case-a1a100000001-evtx-0", "bravo": BRAVO}


def _where(root, reply):
    """Each copy of the reply's entry: (folder it is in, its case_id, its queried_case)."""
    return [(c, e["case_id"], e["params"].get("queried_case", ""))
            for c in ("alpha", "bravo", "run") for e in entries(root / c)
            if e.get("audit_id") == reply.get("audit_id")]  # fmt: skip


def _copies(root, reply):
    """Each copy of the reply's entry: (folder it is in, its queried_case, whether its
    case_id is the name "run", whether it carries a caller_case_id)."""
    return [(c, e["params"].get("queried_case", ""), e.get("case_id") == "run",
             "caller_case_id" in e)
            for c in ("alpha", "bravo", "run") for e in entries(root / c)
            if e.get("audit_id") == reply.get("audit_id")]  # fmt: skip


def _matched_and_not(root, activate, monkeypatch, tool, named, switch="", where=_where):
    """Where the entry of a query of case `named` goes when an index matches and
    when none does, alpha active as each call starts (and `switch` once it has
    taken its case)."""
    real = srv.audit.resolve

    def resolve(*a, **kw):
        r = real(*a, **kw)
        if switch:
            activate(switch)
        return r

    monkeypatch.setattr(srv.audit, "resolve", resolve)
    got, index = [], INDEX[named]
    for cluster, extra in ((Cluster(OK, total=1, indices=[index]), {}),
                           (Cluster(NONE, indices=[index]), {"index": index})):  # fmt: skip
        activate("alpha")
        reply = ask(monkeypatch, tool, cluster=cluster, case_id=named, **extra)
        assert ("nothing was searched" in reply.get("error", "")) == bool(extra), reply
        got.append(where(root, reply))
    return got


@pytest.mark.parametrize(
    "case_dir, named, want",
    [("", "bravo", ("alpha", "alpha", "bravo")), ("bravo", "alpha", ("bravo", "bravo", "alpha"))],
    ids=["the-active-case", "VHIR_CASE_DIR-not-the-pointer"],
)
@pytest.mark.parametrize("tool", ["idx_count", *CALLS])
def test_a_query_matching_no_index_records_its_case_as_a_matched_one(
    cases, monkeypatch, tool, case_dir, named, want
):
    root, activate = cases
    if case_dir:
        monkeypatch.setenv("VHIR_CASE_DIR", str(root / case_dir))
    matched, unmatched = _matched_and_not(root, activate, monkeypatch, tool, named)
    assert matched == [want]
    assert unmatched == matched


@pytest.mark.parametrize("tool", ["idx_count", *CALLS])
def test_with_an_audit_dir_set_both_answers_record_the_same(cases, monkeypatch, tool):
    root, activate = cases
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(root / "run" / "audit"))
    matched, unmatched = _matched_and_not(
        root, activate, monkeypatch, tool, "bravo", where=_copies
    )
    # "run" holds no CASE.yaml: its name is no case's id, and no case was asked for
    assert matched == [("run", "bravo", False, False)]
    assert unmatched == matched


@pytest.mark.parametrize(
    "named, want",
    [("bravo", ("alpha", "alpha", "bravo")), ("alpha", ("alpha", "alpha", ""))],
    ids=["another-case-named", "the-active-case-named"],
)
@pytest.mark.parametrize("tool", ["idx_count", "idx_search"])
def test_a_case_switch_mid_call_leaves_the_entry_in_the_case_it_began_in(
    cases, monkeypatch, tool, named, want
):
    """Alpha is active as the call begins and bravo once it has taken its case: the
    entry is alpha's, with alpha's case_id, and queried_case names the case the
    query named when it is another, exactly as a matched query's entry."""
    root, activate = cases
    matched, unmatched = _matched_and_not(root, activate, monkeypatch, tool, named, switch="bravo")
    assert matched == [want]
    assert unmatched == matched
