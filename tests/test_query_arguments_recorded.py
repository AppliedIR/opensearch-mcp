# ruff: noqa: F811 - `cases` is the fixture imported below
"""A query's audit entry carries every argument that shapes its answer, with the value
used, on the result path and on the no-index path.

The audit writer is real; OpenSearch is the stand-in from test_partial_shard_answers.
"""

from __future__ import annotations

import pytest
from test_partial_shard_answers import Cluster
from test_query_record_and_errors import BRAVO, OK, ask, cases, entries  # noqa: F401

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
    "offset-over-the-window": ("idx_search", {"query": "event.code:4624", "offset": 12000, **WIN},
                               {"query": "event.code:4624", "offset": 10000, **WIN}),
    "time-field-not-the-default": ("idx_timeline", {"query": "event.code:4624", "interval": "1d",
                                                    "time_field": "event.created", **WIN},
                                   {"query": "event.code:4624", "interval": "1d",
                                    "time_field": "event.created", **WIN}),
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
