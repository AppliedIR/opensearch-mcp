"""Each suspicious value names the artifacts of up to three of the indices holding it; when more
hold it, a fifth number counts the others, and the advice says what it is. Stub client; values
are synthetic."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from opensearchpy.exceptions import ConnectionTimeout
from test_case_summary_advice_no_syntax import SYNTAX

from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote

PREFIX = "case-0123456789ab-"
TRIAGE, RULES = PREFIX + "*", PREFIX + "hayabusa-*"
VALUE = "C:\\Temp\\x.exe"
COUNT = {"cardinality": {"field": "_index"}}


class _Stub:
    """Answers the triage counts with one host and one value held in `held` indices, three of
    them named and the count of all beside, whether asked per host (terms) or for the values
    chosen (filters keyed by host); every other search empty."""

    def __init__(self, held):
        self.held, self.asked = held, None

    def search(self, index=None, body=None, **kw):
        aggs = body["aggs"]
        top = aggs.get("p") or aggs.get("h")
        if index != TRIAGE or not top:
            return {"_shards": {}, "aggregations": {}}
        self.asked = top["aggs"]["v"].get("aggs") or self.asked
        named = [{"key": f"{PREFIX}a{i}-0", "doc_count": 1} for i in range(min(self.held, 3))]
        why = {"hits": {"hits": [{"_source": {"triage.reason": "why"}}]}}
        counts = {k: {"value": self.held} for k, v in (self.asked or {}).items() if v == COUNT}
        value = {"key": VALUE, "doc_count": self.held, "a": {"buckets": named}, "r": why, **counts}
        host = {"doc_count": self.held, "v": {"buckets": [value]}}
        if "p" in aggs:
            return {"_shards": {}, "aggregations": {"p": {"buckets": {"H1": host}}}}
        return {"_shards": {}, "aggregations": {"h": {"buckets": [{"key": "H1", **host}]}}}


class _SecondPassFails(_Stub):
    """The first pass answers with a count of its own (9); the second raises, or answers from
    one shard of two with its own count (5): the other unavailable, or failed in one index."""

    def __init__(self, how):
        super().__init__(5)
        self.how = how

    def search(self, index=None, body=None, **kw):
        got = super().search(index, body, **kw)
        if "h" in body["aggs"] and got["aggregations"]:
            got["aggregations"]["h"]["buckets"][0]["v"]["buckets"][0]["doc_count"] = 9
        if "p" not in body["aggs"]:
            return got
        if self.how == "raises":
            raise ConnectionTimeout("TIMEOUT", "Read timed out", None)
        if self.how == "failed":
            lost = [{"index": f"{PREFIX}a1-0", "reason": {"reason": "shard failure"}}]
            return {**got, "_shards": {"total": 2, "successful": 1, "failed": 1, "failures": lost}}
        return {**got, "_shards": {"total": 2, "successful": 1, "failed": 0}}


@pytest.fixture
def leads(monkeypatch):
    monkeypatch.setattr(srv, "_hayabusa_index", lambda case_id="", client=None: RULES)
    monkeypatch.setattr(triage_remote, "_index", lambda *a, **k: TRIAGE)
    scope = SimpleNamespace(prefix=PREFIX, legacy_prefix="case-acme-")
    names = [f"{PREFIX}a{i}-0" for i in range(5)]
    return lambda client: srv._case_leads(client, "acme", scope, names)


@pytest.mark.parametrize("held, more", [(5, [2]), (4, [1]), (3, []), (1, [])])
def test_a_value_in_more_than_three_indices_counts_the_rest(leads, held, more):
    client = _Stub(held)
    [row] = leads(client)["hosts"]["H1"]["suspicious"]
    assert COUNT in client.asked.values(), client.asked  # every index holding it is counted
    assert row == [VALUE, [f"a{i}" for i in range(min(held, 3))], held, "why", *more], row


ALL = [f"a{i}" for i in range(5)]


@pytest.mark.parametrize("how, named", [("raises", ALL), ("partial", ALL), ("failed", ["a1"])])
def test_a_second_pass_that_fails_names_the_artifacts_and_writes_no_row(leads, how, named):
    """A second pass from only some shards counts a lower bound (5 of the records here), not
    the whole: no row is written, neither its count nor the first pass's (9)."""
    out = leads(_SecondPassFails(how))
    [note] = out.get("not_counted", [{}])
    assert note.get("artifacts") == named, note  # the indices it read, else the one that failed
    assert all("suspicious" not in h for h in out.get("hosts", {}).values()), out
    # with no row above it, the note still reads right: missing, never "no suspicious leads"
    text, start = note.get("advice", ""), "The leads in these artifacts' indices could not be "
    assert text.startswith(start + "counted, so "), text
    assert "not absent" in text and "hosts above" not in text, text
    assert not SYNTAX.search(text), text


def test_the_advice_says_up_to_three_indices_and_what_the_fifth_number_counts():
    text = srv._LEADS_ADVICE["suspicious"]
    assert "up to three of the indices holding each" in text, text
    assert "a fifth number counts the other indices holding it" in text, text
    assert not SYNTAX.search(text), text
