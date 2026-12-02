"""A count in the leads that fails without naming a shard (a timeout, a 429, a reset connection),
or answers from only some shards without naming the rest, names every artifact it covered, with
the advice for what those indices hold; with no fault there is no note. Stub client; values are
synthetic."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from opensearchpy.exceptions import ConnectionError as OSConnectionError
from opensearchpy.exceptions import ConnectionTimeout, TransportError

from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote

PREFIX = "case-0123456789ab-"
TRIAGE, RULES = PREFIX + "*", PREFIX + "hayabusa-*"
NAMES = [PREFIX + a + "-0" for a in ("hayabusa", "registry", "shimcache")]
FAULTS = {
    "timeout": lambda: ConnectionTimeout("TIMEOUT", "Read timed out", None),
    "429": lambda: TransportError(429, "rejected_execution_exception", {"error": {"type": "x"}}),
    "reset": lambda: OSConnectionError("N/A", "Connection reset by peer", None),
}

SHAPES = {  # a reply from only some shards that names no index
    "timed out": {"timed_out": True, "_shards": {"total": 2, "successful": 2, "failed": 0}},
    "red index": {"_shards": {"total": 2, "successful": 1, "failed": 0}},
    "no index named": {"_shards": {"total": 2, "successful": 1, "failed": 1,
                                   "failures": [{"shard": 0, "reason": {"reason": "x"}}]}},
}  # fmt: skip
REG = {"shard": 0, "index": NAMES[1], "reason": {"reason": "x"}}
NAMELESS = {"shard": 1, "reason": {"reason": "y"}}


def _shards(ok, failed, *failures, **top):
    return {**top, "_shards": {"total": 3, "successful": ok, "failed": failed,
                               "failures": list(failures)}}  # fmt: skip


MIXED = {  # a failure that names one index, beside a gap that names none
    "named and timed out": _shards(2, 1, REG, timed_out=True),
    "named and red index": _shards(1, 1, REG),
    "named and no index named": _shards(1, 2, REG, NAMELESS),
}
RAISED = {  # a search that raises: its failed shards name no index, or one beside one that doesn't
    "no index named": [NAMELESS],
    "named and no index named": [REG, NAMELESS],
}
RULE = {"buckets": [{"key": "R1", "doc_count": 5}]}
HOST = {"h": {"buckets": [{"key": "hostA", "doc_count": 5, "v": RULE}]}}


class _Faulty:
    """Raises `fault` on every search of the index expression `on`; answers the others empty."""

    def __init__(self, on="", fault=None):
        self.on, self.fault = on, fault

    def search(self, index=None, body=None, **kw):
        if index == self.on:
            raise self.fault()
        return {"_shards": {}, "aggregations": {}}


class _Partial(_Faulty):
    """Answers `on` with the shape `fault` and its aggregations, the others empty."""

    def search(self, index=None, body=None, **kw):
        if index == self.on:
            return {**self.fault[0], "aggregations": self.fault[1]}
        return {"_shards": {}, "aggregations": {}}


@pytest.fixture
def leads(monkeypatch):
    monkeypatch.setattr(srv, "_hayabusa_index", lambda case_id="", client=None: RULES)
    monkeypatch.setattr(triage_remote, "_index", lambda *a, **k: TRIAGE)
    scope = SimpleNamespace(prefix=PREFIX, legacy_prefix="case-acme-")
    return lambda client: srv._case_leads(client, "acme", scope, NAMES)


@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_a_triage_count_that_fails_names_every_artifact_it_covered(leads, fault):
    [note] = leads(_Faulty(TRIAGE, FAULTS[fault])).get("not_counted", [{}])
    assert note.get("artifacts") == ["registry", "shimcache"], note  # not the Hayabusa index
    assert "idx_search" in note["advice"] and "not absent" in note["advice"], note


@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_a_rules_count_that_fails_names_the_hayabusa_index_with_its_advice(leads, fault):
    [note] = leads(_Faulty(RULES, FAULTS[fault])).get("not_counted", [{}])
    assert note.get("artifacts") == ["hayabusa"], note
    route = "idx_search over the case's Hayabusa indices finds the alerts of level high and above"
    assert route in note["advice"] and "not absent" in note["advice"], note


def test_with_no_fault_the_leads_carry_no_note(leads):
    assert "not_counted" not in leads(_Faulty()), "a count that answered is not named"


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_triage_count_from_only_some_shards_names_every_artifact_it_covered(leads, shape):
    [note] = leads(_Partial(TRIAGE, (SHAPES[shape], {}))).get("not_counted", [{}])
    assert note.get("artifacts") == ["registry", "shimcache"], note


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_rules_count_from_only_some_shards_keeps_its_hosts_and_names_hayabusa(leads, shape):
    out = leads(_Partial(RULES, (SHAPES[shape], HOST)))
    assert list(out.get("hosts", {})) == ["hostA"], out
    [note] = out.get("not_counted", [{}])
    assert note.get("artifacts") == ["hayabusa"], note


@pytest.mark.parametrize("shape", sorted(MIXED))
def test_a_triage_count_naming_one_index_beside_an_unnamed_gap_names_every_artifact(leads, shape):
    [note] = leads(_Partial(TRIAGE, (MIXED[shape], {}))).get("not_counted", [{}])
    assert note.get("artifacts") == ["registry", "shimcache"], note  # not the named index alone


def _raises(failed):
    return lambda: TransportError(500, "search_phase_execution_exception",
                                  {"error": {"failed_shards": failed}})  # fmt: skip


@pytest.mark.parametrize("failed", sorted(RAISED))
def test_a_triage_count_that_raises_with_an_unnamed_shard_names_every_artifact(leads, failed):
    [note] = leads(_Faulty(TRIAGE, _raises(RAISED[failed]))).get("not_counted", [{}])
    assert note.get("artifacts") == ["registry", "shimcache"], note  # as the success path's "?"


@pytest.mark.parametrize("failed", sorted(RAISED))
def test_a_rules_count_that_raises_with_an_unnamed_shard_names_hayabusa(leads, failed):
    [note] = leads(_Faulty(RULES, _raises(RAISED[failed]))).get("not_counted", [{}])
    assert note.get("artifacts") == ["hayabusa"], note
