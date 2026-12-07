"""A listing of a case's indices that the tool call's time limit cut is a stop,
not a match, even when it ends just before the deadline.

A listing waits at most LISTING_LIMIT seconds of what is left. Sent with a
little more than that left, a silent cluster lets it time out at its own
limit, under a second before the deadline: the client marks that timeout as
the time limit's cut, and the listing ends the step there, sending nothing
more. The case is the test's own, with no pre-0.6.4 indices, so its scope is
one listing; the cluster is a local host that never answers."""

# ruff: noqa: F811 (the fixtures are imported, then named as test arguments)

from __future__ import annotations

import time

import pytest
from test_request_time_limit import STEP, sent, silent_cluster  # noqa: F401

import opensearch_mcp.server as srv
from opensearch_mcp import case_scope, triage_remote, write_context

LISTING_LIMIT = 10  # the most a listing waits, in seconds (case_scope._listing)
LEFT = LISTING_LIMIT + 0.5  # what is left of the tool call's time limit when it starts
CASE = "listing-cut-case"


@pytest.fixture
def own_case():
    """A case with an identity and no pre-0.6.4 indices to read."""
    (write_context.case_dir_for(CASE) / "CASE.yaml").write_text(
        f"case_id: {CASE}\ncase_uuid: 5eed0123456789abcdef0123456789ab\n"
        "naming_version: 1\nlegacy_alias: none\n"
    )
    return CASE


@pytest.mark.timeout(2 * LEFT + STEP + 20)
def test_a_listing_the_time_limit_cut_is_a_stop_not_a_match(silent_cluster, sent, own_case):
    client = srv.get_client()
    start = time.monotonic()
    with pytest.raises(case_scope.ScopeTimeLimit):
        case_scope.case_read_scope(own_case, client, "evtx", deadline=start + LEFT)
    assert time.monotonic() - start <= LEFT + STEP, time.monotonic() - start
    assert len(sent) == 1, sent  # the one listing


@pytest.mark.timeout(3 * LEFT + STEP + 20)
def test_a_run_whose_first_listing_the_time_limit_cut_stops_there(
    silent_cluster, sent, own_case, monkeypatch
):
    """The run's first listing, of the whole case, cut just before the deadline:
    the run ends there and says so, and no refresh or search follows."""
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    start = time.monotonic()
    res = triage_remote.enrich_remote(srv.get_client(), own_case, deadline=start + LEFT)
    assert time.monotonic() - start <= LEFT + STEP, time.monotonic() - start
    assert len(sent) == 1, sent  # the one listing: no refresh, no search
    stopped = res.get("_stopped") or {}
    assert stopped.get("status") == "failed", res
    assert "while listing the case's indices" in stopped.get("reason", ""), res
