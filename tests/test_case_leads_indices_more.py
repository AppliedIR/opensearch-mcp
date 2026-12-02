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
    one shard of two with its own count (5): the other unavailable, or failed in one index. In
    "split" it reads X whole from a0 alone, and a1 (where Y is) fails, named."""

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
        if self.how == "partial":
            return {**got, "_shards": {"total": 2, "successful": 1, "failed": 0}}
        lost = [{"index": f"{PREFIX}a1-0", "reason": {"reason": "shard failure"}}]
        if self.how == "split":
            v = got["aggregations"]["p"]["buckets"]["H1"]["v"]["buckets"]
            a0 = {"buckets": [{"key": f"{PREFIX}a0-0", "doc_count": 1}]}
            v[:] = [{**v[0], "key": "X", "doc_count": 1, "a": a0, "m": {"value": 1}}]
        return {**got, "_shards": {"total": 2, "successful": 1, "failed": 1, "failures": lost}}


class _OnlyNotes(_Stub):
    """No value has a count, so no host has a row: only the unvalued stamps in a0 answer, or
    the Hayabusa count raises."""

    def __init__(self, which):
        super().__init__(1)
        self.which = which

    def search(self, index=None, body=None, **kw):
        if self.which == "detections" and index == RULES:
            raise ConnectionTimeout("TIMEOUT", "Read timed out", None)
        if self.which == "unvalued" and "a" in body["aggs"]:
            stamped = {"buckets": [{"key": f"{PREFIX}a0-0", "doc_count": 1}]}
            return {"_shards": {}, "aggregations": {"a": stamped}}
        return {"_shards": {}, "aggregations": {}}


class _KnownUnread(_Stub):
    """The triage counts can't read a4 (a text triage.value, say) and name it, in either pass,
    unless the search leaves a4 out; H1's value is in a0. Records what the second pass asked."""

    def __init__(self):
        super().__init__(1)
        self.second = ""

    def search(self, index=None, body=None, **kw):
        first, *rest = (index or "").split(",")
        if "p" in body["aggs"]:
            self.second = index
        got = super().search(first, body, **kw)
        lost = f"{PREFIX}a4-0"
        if first != TRIAGE or not {"h", "p"} & set(body["aggs"]) or f"-{lost}" in rest:
            return got
        failed = [{"index": lost, "reason": {"reason": "text field"}}]
        return {**got, "_shards": {"total": 5, "successful": 4, "failed": 1, "failures": failed}}


class _UnnamedPartial(_Stub):
    """The first pass answers from only some shards and names no index (it timed out, or a
    shard was unavailable), so every index it asked is unread. A search that leaves out every
    index reads none: it answers whole and empty. Records what the second pass asked."""

    def __init__(self, how):
        super().__init__(1)
        self.how, self.second = how, ""

    def search(self, index=None, body=None, **kw):
        first, *rest = (index or "").split(",")
        if "p" in body["aggs"]:
            self.second = index
            if {f"-{PREFIX}a{i}-0" for i in range(5)} <= set(rest):
                none = {"total": 0, "successful": 0, "failed": 0}
                return {"_shards": none, "aggregations": {"p": {"buckets": {}}}}
        got = super().search(first, body, **kw)
        if first != TRIAGE or "h" not in body["aggs"]:
            return got
        if self.how == "timed_out":
            return {**got, "timed_out": True}
        return {**got, "_shards": {"total": 5, "successful": 4, "failed": 0}}


@pytest.fixture
def leads(monkeypatch):
    monkeypatch.setattr(srv, "_hayabusa_index", lambda case_id="", client=None: RULES)
    monkeypatch.setattr(triage_remote, "_index", lambda *a, **k: TRIAGE)
    scope = SimpleNamespace(prefix=PREFIX, legacy_prefix="case-acme-")
    names = [f"{PREFIX}a{i}-0" for i in range(5)]
    return lambda client, more=(): srv._case_leads(client, "acme", scope, names + list(more))


@pytest.mark.parametrize("held, more", [(5, [2]), (4, [1]), (3, []), (1, [])])
def test_a_value_in_more_than_three_indices_counts_the_rest(leads, held, more):
    client = _Stub(held)
    [row] = leads(client)["hosts"]["H1"]["suspicious"]
    assert COUNT in client.asked.values(), client.asked  # every index holding it is counted
    assert row == [VALUE, [f"a{i}" for i in range(min(held, 3))], held, "why", *more], row


ALL = [f"a{i}" for i in range(5)]


@pytest.mark.parametrize("how", ["raises", "partial", "failed", "split"])
def test_a_second_pass_that_fails_names_the_artifacts_and_writes_no_row(leads, how):
    """A second pass from only some shards counts a lower bound (5 of the records here), not
    the whole: no row is written, neither its count nor the first pass's (9). Every row is
    dropped, so the note names every index the pass asked, the ones that answered too."""
    out = leads(_SecondPassFails(how))
    [note] = out.get("not_counted", [{}])
    assert note.get("artifacts") == ALL, note  # in "split": a0 (X, read whole) and a1 (failed)
    assert all("suspicious" not in h for h in out.get("hosts", {}).values()), out
    # with no row above it, the note still reads right: missing, never "no suspicious leads"
    text, start = note.get("advice", ""), "The leads in these artifacts' indices could not be "
    assert text.startswith(start + "counted, so "), text
    assert "not absent" in text and "hosts above" not in text, text
    assert not SYNTAX.search(text), text


def test_a_second_pass_never_asks_again_an_index_the_first_could_not_read(leads):
    """The first pass names a4 unread and still picks H1's value from the rest. a4 is named
    already, so the second pass leaves it out: H1 keeps its row and the note names a4 alone.
    Only a failure the second pass meets anew drops every row (the row above)."""
    client = _KnownUnread()
    out = leads(client)
    rows = out.get("hosts", {}).get("H1", {}).get("suspicious")
    assert rows == [[VALUE, ["a0"], 1, "why"]], out
    assert [n.get("artifacts") for n in out.get("not_counted", [])] == [["a4"]], out
    assert f"-{PREFIX}a4-0" in client.second.split(","), client.second


@pytest.mark.parametrize("how", ["timed_out", "unavailable"])
def test_a_first_pass_that_names_no_index_leaves_all_of_them_unread(leads, how):
    """The first pass answers from only some shards and names none, so all five are unread.
    The second pass leaves every one out and so reads nothing and fails in nothing: no row,
    and the one note names all five, reading right with no row above it."""
    client = _UnnamedPartial(how)
    out = leads(client)
    assert all("suspicious" not in h for h in out.get("hosts", {}).values()), out
    left_out = {f"-{PREFIX}a{i}-0" for i in range(5)}
    assert left_out <= set(client.second.split(",")), client.second
    [note] = out.get("not_counted", [{}])
    assert note.get("artifacts") == ALL, note
    text = note.get("advice", "")
    assert "not absent" in text and "hosts above" not in text, text


@pytest.mark.parametrize(
    "which, advice", [("unvalued", "_UNVALUED_ADVICE"), ("detections", "_DETECTIONS_ADVICE")]
)
def test_a_note_with_no_row_above_it_reads_as_missing_not_as_none(leads, which, advice):
    out = leads(_OnlyNotes(which), [f"{PREFIX}hayabusa-0"])
    assert out.get("hosts") == {}, out  # no host, no row
    [note] = out.get("not_counted", [{}])
    text = note.get("advice", "")
    assert text == getattr(srv, advice) and note.get("artifacts"), note
    assert "not absent" in text and "hosts above" not in text, text


def test_the_advice_says_up_to_three_indices_and_what_the_fifth_number_counts():
    text = srv._LEADS_ADVICE["suspicious"]
    assert "up to three of the indices holding each" in text, text
    assert "a fifth number counts the other indices holding it" in text, text
    assert not SYNTAX.search(text), text
