"""A count in the leads that fails without naming a shard (a timeout, a 429, a reset connection)
names every artifact it covered, with the advice for what those indices hold; with no fault there
is no note. Stub client; values are synthetic."""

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


class _Faulty:
    """Raises `fault` on every search of the index expression `on`; answers the others empty."""

    def __init__(self, on="", fault=None):
        self.on, self.fault = on, fault

    def search(self, index=None, body=None, **kw):
        if index == self.on:
            raise self.fault()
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
    assert "idx_list_detections" in note["advice"] and "not absent" in note["advice"], note


def test_with_no_fault_the_leads_carry_no_note(leads):
    assert "not_counted" not in leads(_Faulty()), "a count that answered is not named"
