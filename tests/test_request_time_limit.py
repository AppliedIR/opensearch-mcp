"""One owned request time limit, and what passing it means.

The client's limit is one constant, and the reply that reports a timeout reads
the same one. A search that runs past it keeps the client (the cluster
answered) and says so in its own words; a lost connection still resets it.
Neither text carries command syntax.
"""

from unittest.mock import MagicMock

import pytest
from opensearchpy.exceptions import ConnectionError as OSConnectionError
from opensearchpy.exceptions import ConnectionTimeout

import opensearch_mcp.client as client_mod
import opensearch_mcp.server as srv
from opensearch_mcp import triage_remote


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(srv, "_client", None)
    monkeypatch.setattr(srv, "_client_verified", False)
    monkeypatch.setattr(srv, "_get_active_case", lambda: "testcase")


ROUTES = {
    "search": lambda: srv.idx_search(query="*"),
    "count": lambda: srv.idx_count(query="*"),
    "aggregate": lambda: srv.idx_aggregate(field="host.name"),
    "timeline": lambda: srv.idx_timeline(query="*"),
    "field_values": lambda: srv.idx_field_values(field="host.name"),
    "get_event": lambda: srv.idx_get_event(event_id="e1", index="case-testcase-evtx-a"),
}
FAILURES = {
    "timeout": lambda: ConnectionTimeout("TIMEOUT", "read timed out", None),
    "connection": lambda: OSConnectionError("N/A", "connection refused", None),
}


def _cluster(monkeypatch, failure):
    """A client whose every read raises the failure, served as the cached one."""
    client = MagicMock()
    client.cluster.health.return_value = {"status": "green"}
    for method in (client.search, client.count, client.get, client.msearch):
        method.side_effect = failure()
    for method in (client.indices.get_mapping, client.field_caps):
        method.side_effect = failure()
    monkeypatch.setattr(srv, "get_client", lambda: client)
    return client


def _reply(route) -> str:
    """The text the AI gets: a raised error's, or the error a reply carries."""
    try:
        out = route()
    except RuntimeError as e:
        return str(e)
    return str(out.get("error", out)) if isinstance(out, dict) else str(out)


def test_the_client_takes_its_limit_from_the_one_owner(tmp_path):
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text("host: https://127.0.0.1:1\nuser: u\npassword: p\n")
    os_client = client_mod.get_client(cfg)
    assert client_mod.REQUEST_TIMEOUT == 120
    timeouts = {c.timeout for c in os_client.transport.connection_pool.connections}
    assert timeouts == {client_mod.REQUEST_TIMEOUT}


@pytest.mark.parametrize("failure", FAILURES)
@pytest.mark.parametrize("route", ROUTES)
def test_a_timeout_and_a_lost_connection_say_different_things(monkeypatch, route, failure):
    client = _cluster(monkeypatch, FAILURES[failure])
    text = _reply(ROUTES[route])
    if failure == "timeout":
        assert srv._client is client  # the cluster answered: the client is kept
        assert f"ran past the {client_mod.REQUEST_TIMEOUT} s limit" in text
        assert "may run on the cluster for a few seconds more" in text
        assert "Narrow the query or the time range" in text
        assert "idx_case_summary" in text  # one location to narrow by
        assert "connection temporarily lost" not in text
    else:
        assert srv._client is None and srv._client_verified is False
        assert text.startswith("OpenSearch connection temporarily lost — client reset.")
        assert "stop and tell the examiner" in text and "Retry" not in text  # AGENTS.md
    assert "docker" not in text and "|" not in text  # no command syntax


def test_a_by_query_task_runs_under_the_owned_limit():
    """The per-call 60 s copies are gone: each request runs under the client's."""
    client = MagicMock()
    client.update_by_query.return_value = {"task": "n:1"}
    client.tasks.get.return_value = {"completed": True, "response": {"updated": 3}}
    assert triage_remote._ubq_to_completion(client, index="case-x-evtx", body={}) == 3
    for call in (client.update_by_query, client.tasks.get):
        assert "request_timeout" not in call.call_args.kwargs
