"""The leads' note on stamps with no value, beside a case of many hosts: the note keeps to its
share of the first page and every page still fits. The cluster is test_reply_fits's mock, which
answers the note's count with real buckets: every index holds such a stamp."""

from __future__ import annotations

import json

import pytest
from test_case_leads_cluster import SYNTAX
from test_partial_shard_answers import run  # noqa: F401 (a fixture)
from test_reply_fits import _HostsCluster, _many_hosts, _walk

import opensearch_mcp.server as srv

LONG = [f"delim-a-file-name-as-long-as-a-real-export-{i:03}" for i in range(150)]


class _Unvalued(_HostsCluster):
    """Every index of the case holds a SUSPICIOUS stamp that records no value."""

    def search(self, index=None, body=None, **kw):
        reply = super().search(index, body, **kw)
        if "a" in reply["aggregations"]:
            reply["aggregations"]["a"]["buckets"] = [
                {"key": r["index"], "doc_count": 1} for r in self.rows
            ]
        return reply


@pytest.mark.parametrize("n, kept", [(80, True), (240, False)])
def test_the_note_on_many_artifacts_beside_many_hosts_keeps_every_page_whole(
    run,  # noqa: F811
    monkeypatch,
    n,
    kept,
):
    big = _Unvalued(_many_hosts(monkeypatch, n), LONG)
    pages = _walk(lambda at: run(big, "idx_case_summary", case="acme", offset=at))
    assert [t for p in pages for t in p["artifacts"]] == LONG  # each type once, in name order
    leads = pages[0]["leads"]
    assert len(json.dumps(leads)) * 4 <= srv.REPLY_BYTES
    [note] = leads["not_counted"]
    shown = note["artifacts"]
    assert shown == LONG[: len(shown)] and note["artifacts_left_out"] == 150 - len(shown) > 0
    assert "idx_enrich_triage" in note["advice"] and "not absent" in note["advice"]
    assert not SYNTAX.search(note["advice"]), note["advice"]
    assert all(("hosts" in p and len(p["hosts"]) == n) == kept for p in pages)
    assert not any("leads" in p for p in pages[1:])
