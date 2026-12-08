"""A page of a triage read that the tool call's time limit cut is a stop, not an
error, even when it ends just before the deadline.

A page waits at most the request limit of what is left. Sent with a little
more than that left, a silent cluster lets it time out at its own limit, under
a second before the deadline: the client marks that timeout as the time limit's
cut, and the read ends stopped (_ReadStopped). So does a later page the client
marked so. The request limit is scaled down so the page times out in seconds;
the cluster is a local host that never answers."""

# ruff: noqa: F811 (the fixture is imported, then named as a test argument)

from __future__ import annotations

import time
from unittest.mock import MagicMock

import pytest
from opensearchpy.exceptions import ConnectionTimeout
from test_request_time_limit import STEP, silent_cluster  # noqa: F401

import opensearch_mcp.server as srv
from opensearch_mcp import triage_remote

PAGE_LIMIT = 3  # the request limit, scaled down (triage_remote.REQUEST_TIMEOUT)
LEFT = PAGE_LIMIT + 0.5  # what is left of the tool call's time limit when the read starts
QUERY = {"match_all": {}}


@pytest.mark.timeout(LEFT + STEP + 20)
def test_a_first_page_the_time_limit_cut_is_a_stop_not_an_error(silent_cluster, monkeypatch):
    monkeypatch.setattr(triage_remote, "REQUEST_TIMEOUT", PAGE_LIMIT)
    start = time.monotonic()
    hits = triage_remote._all_hits(srv.get_client(), "case-x-evtx-*", QUERY, start + LEFT)
    with pytest.raises(triage_remote._ReadStopped):
        list(hits)
    assert time.monotonic() - start <= LEFT + STEP, time.monotonic() - start


def test_a_later_page_the_client_marked_as_the_cut_is_a_stop_not_a_partial_read():
    cut = ConnectionTimeout("TIMEOUT", "timed out", None)
    cut.time_limit_cut = True  # as the client marks a page the deadline ended
    client = MagicMock()
    client.search.return_value = {"_scroll_id": "s1", "hits": {"hits": [{"_id": "1"}]}}
    client.scroll.side_effect = cut
    hits = triage_remote._all_hits(client, "case-x-evtx-*", QUERY, time.monotonic() + 60)
    with pytest.raises(triage_remote._ReadStopped):
        list(hits)
