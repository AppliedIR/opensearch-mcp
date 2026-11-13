"""The leads order hosts by their alert count, high and above, not by the rules they show: a host
with more than three rules can have more alerts than its top three hold. Stub client; values are
synthetic."""

from __future__ import annotations

import json

import pytest

from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote

TITLE = "A rule title long enough to need the room of a real one, number {}"


class _Rules:
    """Answers the rules count per host with the given buckets, every other count with none."""

    def __init__(self, hosts):
        self.hosts = hosts  # {host: (alerts, [rule counts])}

    def search(self, index=None, body=None, **kw):
        aggs = body["aggs"]
        if "h" not in aggs or aggs["h"]["aggs"]["v"]["terms"]["field"] != "RuleTitle":
            return {"_shards": {}, "aggregations": {}}
        buckets = [
            {"key": h, "doc_count": n,
             "v": {"buckets": [{"key": TITLE.format(i), "doc_count": c}
                               for i, c in enumerate(rules[:3])]}}
            for h, (n, rules) in self.hosts.items()
        ]  # fmt: skip
        return {"_shards": {}, "aggregations": {"h": {"buckets": buckets}}}


@pytest.fixture
def leads(monkeypatch):
    monkeypatch.setattr(srv, "_hayabusa_index", lambda case_id="", client=None: "c-hayabusa")
    monkeypatch.setattr(triage_remote, "_index", lambda *a, **k: "c-*")
    return lambda hosts: srv._case_leads(_Rules(hosts), "acme", None)


def test_a_host_with_more_alerts_than_its_top_rules_hold_comes_first(leads):
    # B: 5 rules of 6 alerts, 30 in all, 18 in the top three; A: 1 rule of 20
    got = leads({"A": (20, [20]), "B": (30, [6] * 5)})
    assert list(got["hosts"]) == ["B", "A"], got["hosts"]


def test_hosts_left_out_are_those_with_the_fewest_alerts_not_the_fewest_shown(leads):
    many = {f"H{h:03}": (30, [6] * 5) if h < 200 else (20, [20]) for h in range(400)}
    got = leads(many)
    assert len(json.dumps(got)) * 4 <= srv.REPLY_BYTES
    kept = list(got["hosts"])
    assert got["hosts_left_out"] == 400 - len(kept) > 0
    assert kept == [f"H{h:03}" for h in range(len(kept))], kept[:5]  # the 30-alert hosts first
