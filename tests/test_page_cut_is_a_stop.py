"""A page of distinct values that the tool call's time limit cut is a stop, not
an error, even when it ends just before the deadline.

A page waits at most the request limit of what is left. Sent with a little
more than that left, a silent cluster lets it time out at its own limit, under
a second before the deadline: the client marks that timeout as the time limit's
cut, and the read ends stopped, with no error. The request limit is scaled down
so the page times out in seconds; the cluster is a local host that never
answers."""

# ruff: noqa: F811 (the fixture is imported, then named as a test argument)

from __future__ import annotations

import time

import pytest
from test_request_time_limit import STEP, silent_cluster  # noqa: F401

import opensearch_mcp.server as srv
from opensearch_mcp import case_scope

PAGE_LIMIT = 3  # the request limit, scaled down (case_scope.REQUEST_TIMEOUT)
LEFT = PAGE_LIMIT + 0.5  # what is left of the tool call's time limit when the page starts


@pytest.mark.timeout(LEFT + STEP + 20)
def test_a_page_the_time_limit_cut_is_a_stop_not_an_error(silent_cluster, monkeypatch):
    monkeypatch.setattr(case_scope, "REQUEST_TIMEOUT", PAGE_LIMIT)
    sources = [{"v": {"terms": {"field": "process.executable"}}}]
    start = time.monotonic()
    pages = case_scope.Distinct(srv.get_client(), "case-x-evtx-*", sources, deadline=start + LEFT)
    assert list(pages) == []
    assert time.monotonic() - start <= LEFT + STEP, time.monotonic() - start
    assert pages.error is None, repr(pages.error)
    assert pages.stopped is True
