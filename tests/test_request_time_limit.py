"""One owned request time limit, and what passing it means.

The long limit is one constant, for the requests that do the work; every other
request keeps opensearch-py's 10 s, and the reply that reports a timeout names
the limit in force. A search that runs past it keeps the client (the cluster
answered) and says so in its own words; a lost connection still resets it.
Neither text carries command syntax. Short probes keep their own short
limit, so a cluster that accepts the connection and never answers fails every
query tool at the health probe, not at the query limit.
"""

import contextlib
import re
import socket
import threading
import time
from unittest.mock import MagicMock

import pytest
import urllib3
from opensearchpy import Transport, TransportError
from opensearchpy.exceptions import ConnectionError as OSConnectionError
from opensearchpy.exceptions import ConnectionTimeout
from urllib3.exceptions import ConnectTimeoutError

import opensearch_mcp.client as client_mod
import opensearch_mcp.server as srv
from opensearch_mcp import case_scope, triage_remote, write_context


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


@pytest.mark.parametrize("failure", FAILURES)
@pytest.mark.parametrize("route", ROUTES)
def test_a_timeout_and_a_lost_connection_say_different_things(monkeypatch, route, failure):
    client = _cluster(monkeypatch, FAILURES[failure])
    text = _reply(ROUTES[route])
    if failure == "timeout":
        assert srv._client is client  # the cluster answered: the client is kept
        assert f"this request ran past its {client_mod.REQUEST_TIMEOUT} s limit" in text
        assert "may still be running it: idx_status shows whether it is answering" in text
        assert "If it was a search, narrow the query or the time range" in text
        assert "idx_case_summary" not in text  # the caller may be idx_case_summary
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


def test_a_timeout_outside_a_search_names_no_search(monkeypatch):
    """idx_status reads no query or time range: its reply says what to do instead."""
    client = MagicMock()
    client.cluster.health.return_value = {"status": "green"}
    client.cat.indices.side_effect = FAILURES["timeout"]()
    monkeypatch.setattr(srv, "get_client", lambda: client)
    text = _reply(srv.idx_status)
    assert srv._client is client
    assert f"this request ran past its {PROBE_LIMIT} s limit" in text  # the one in force
    assert f"{client_mod.REQUEST_TIMEOUT} s" not in text
    assert "If it was a search" in text
    assert "If not, the cluster is answering slowly: tell the examiner" in text
    assert "this search" not in text and "idx_case_summary" not in text


def test_idx_status_s_own_late_reply_names_no_idx_status(monkeypatch):
    """When it is idx_status that got no reply in time, idx_status can't show whether
    the cluster is answering: its reply leaves that hint out and keeps the rest."""
    client = MagicMock()
    client.cluster.health.return_value = {"status": "green"}
    client.cat.indices.side_effect = FAILURES["timeout"]()
    monkeypatch.setattr(srv, "get_client", lambda: client)
    text = _reply(srv.idx_status)
    assert f"gave no reply before this request ran past its {PROBE_LIMIT} s limit" in text
    assert "The cluster may still be running it. If it was a search" in text
    assert "idx_status" not in text


PROBE_LIMIT = 10  # the health and status probes' own limit, in seconds
STEP = 2  # one step of slack past it
QUERY_TOOLS = {
    **ROUTES,
    "status": srv.idx_status,
    "shard_status": srv.idx_shard_status,
    "case_summary": srv.idx_case_summary,
    "enrich_intel": srv.idx_enrich_intel,
    "enrich_triage": srv.idx_enrich_triage,
    "list_detections": srv.idx_list_detections,
}


@pytest.fixture
def silent_cluster(tmp_path, monkeypatch):
    """The configured host accepts the connection and never answers."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)  # the kernel completes each handshake; nothing reads
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text(f"host: http://127.0.0.1:{listener.getsockname()[1]}\nuser: u\npassword: p\n")
    monkeypatch.setattr(srv, "get_client", lambda: client_mod.get_client(cfg))
    yield
    listener.close()


@pytest.mark.timeout(PROBE_LIMIT + STEP + 10)
@pytest.mark.parametrize("tool", QUERY_TOOLS)
def test_a_silent_cluster_fails_each_query_tool_at_the_probe_limit(silent_cluster, tool):
    """The health probe fails first, so no tool waits the query limit."""
    start = time.monotonic()
    text = _reply(QUERY_TOOLS[tool])
    elapsed = time.monotonic() - start
    assert PROBE_LIMIT - STEP <= elapsed <= PROBE_LIMIT + STEP  # waited the probe, no more
    assert "OpenSearch is not answering: " in text and srv._ASK_STATUS in text


def test_the_status_probes_keep_their_own_limit(monkeypatch):
    client = MagicMock()
    client.cluster.health.return_value = {"status": "green", "number_of_nodes": 1}
    client.cat.indices.return_value = []
    monkeypatch.setattr(srv, "get_client", lambda: client)
    srv.idx_status()
    calls = client.cluster.health.call_args_list + client.cat.indices.call_args_list
    assert len(calls) == 3  # the verify probe, then idx_status's two reads
    assert all(c.kwargs.get("request_timeout") == PROBE_LIMIT for c in calls)


@pytest.fixture
def sent(monkeypatch):
    """The path of each request the client sends: a request a run doesn't send isn't here."""
    paths, send = [], Transport.perform_request

    def spy(self, method, url, *a, **kw):
        paths.append(url)
        return send(self, method, url, *a, **kw)

    monkeypatch.setattr(Transport, "perform_request", spy)
    return paths


def _not_started(res, *names):
    for name in names:
        assert res[name] == {"status": "failed", "reason": "not started: cluster not answering"}


@pytest.mark.timeout(PROBE_LIMIT + STEP + 10)
def test_no_write_follows_once_the_cluster_stopped_answering(silent_cluster, sent):
    """A step's page keeps its local checks, but no stamp write it makes after the
    cluster left a request unanswered is sent: each raises NotSent before it is sent."""
    client = srv.get_client()
    stamp = [{"update": {"_index": "case-c1-x", "_id": "1"}}, {"doc": {"triage": {"v": 1}}}]
    with client_mod.watch_run() as run:
        with pytest.raises(ConnectionTimeout):
            client.indices.refresh(index="case-c1-*", request_timeout=PROBE_LIMIT)
        with pytest.raises(client_mod.NotSent):
            client.bulk(body=stamp)
        with pytest.raises(client_mod.NotSent):
            client.update_by_query(index="case-c1-x", body={"query": {"match_all": {}}})
    assert run.unanswered is not None
    assert len(sent) == 1 and sent[0].endswith("/_refresh"), sent  # the writes never left


@pytest.mark.timeout(PROBE_LIMIT + STEP + 10)
def test_a_silent_cluster_ends_the_run_at_the_refresh(silent_cluster, sent, monkeypatch):
    """The best-effort refresh before an enrichment run waits its own limit, no more.
    The cluster didn't answer it, so the run ends there: the clear (the real one) and
    every later step are named not started, and nothing more is sent."""
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(
        triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*"
    )  # names only
    start = time.monotonic()
    res = triage_remote.enrich_remote(srv.get_client(), "c1")
    assert PROBE_LIMIT - STEP <= time.monotonic() - start <= PROBE_LIMIT + STEP
    assert len(sent) == 1 and sent[0].endswith("/_refresh"), sent  # the refresh, no more
    _not_started(res, "_cleared", "registry_persistence")
    assert [m["error"] for m in res["_mapped"]] == ["not started: cluster not answering"]
    reason = res["_not_answering"]["reason"]
    assert res["_not_answering"]["status"] == "failed"
    assert reason.startswith(
        "stopped at the index refresh before the checks: OpenSearch did not answer within 10 s"
    ), reason  # the step, and the limit it waited
    assert "sent nothing more" in reason and "incomplete, not clean" in reason
    assert "That step's result may be partial" in reason  # the step in hand
    assert "Tell the examiner" in reason
    assert "re-run the enrichment once the cluster answers" in reason
    assert "idx_" not in reason and "--" not in reason  # no tool names, no syntax
    assert res["_refresh"] == {  # the refresh records no result of its own: named failed
        "status": "failed",
        "reason": "OpenSearch did not answer within 10 s; the run ended at this step",
    }


@pytest.mark.timeout(PROBE_LIMIT + STEP + 10)
def test_a_step_the_cluster_does_not_answer_ends_the_run_there(silent_cluster, sent, monkeypatch):
    """The mapping's index listing waits its own 10 s and gets no answer: the run ends
    after the mapping, so registry persistence (its probe and rules) is not started."""
    client = srv.get_client()
    client.indices.refresh = lambda **kw: {}
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    monkeypatch.setattr(triage_remote, "_clear_stamps", lambda *a: {"status": "complete"})
    start = time.monotonic()
    res = triage_remote.enrich_remote(client, "c1")
    assert PROBE_LIMIT - STEP <= time.monotonic() - start <= PROBE_LIMIT + STEP
    assert len(sent) == 1 and "/_cat/indices" in sent[0], sent  # the listing, no more
    assert res["_mapped"] and res["_mapped"][0]["error"] != "not started: cluster not answering"
    _not_started(res, "registry_persistence")
    assert res["_not_answering"]["status"] == "failed"
    reason = res["_not_answering"]["reason"]
    assert reason.startswith(
        "stopped at mapping the checked-value field: OpenSearch did not answer within 10 s"
    ), reason
    assert "That step's result may be partial" in reason
    assert "re-run the enrichment once the cluster answers" in reason
    assert "_refresh" not in res  # answered (stubbed): only the step that went unanswered


@pytest.mark.timeout(PROBE_LIMIT + STEP + 10)
def test_an_unanswered_index_listing_is_named_as_that_step(silent_cluster, sent, monkeypatch):
    """Reading the case's index names (case_scope's indices.get, its errors swallowed there)
    comes between the refresh and the clear: when the cluster leaves it unanswered, the
    reason names that step, not the clear, and the clear is not started."""
    client = srv.get_client()
    client.indices.refresh = lambda **kw: {}  # answered
    calls = []

    def index(ix, at="", deadline=None):
        calls.append(ix)
        if len(calls) == 2 and not isinstance(ix, str):  # the case's names, after the refresh
            case_scope._any_index(ix.client, "case-c1-*")  # its indices.get, as case_read_scope
        return f"case-c1-{at}*"

    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(triage_remote, "_index", index)
    start = time.monotonic()
    res = triage_remote.enrich_remote(client, "c1")
    assert PROBE_LIMIT - STEP <= time.monotonic() - start <= PROBE_LIMIT + STEP
    assert len(sent) == 1 and "/case-c1-" in sent[0] and "_refresh" not in sent[0], sent
    reason = res["_not_answering"]["reason"]
    assert reason.startswith(
        "stopped at reading the case's index names: OpenSearch did not answer within 10 s"
    ), reason
    _not_started(res, "_cleared", "registry_persistence")
    assert "_refresh" not in res  # the refresh was answered


@pytest.fixture
def refused_cluster(tmp_path, monkeypatch):
    """The configured host refuses the connection: nothing listens on its port."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # bound and closed, never listening: a connect to it is refused
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text(f"host: http://127.0.0.1:{port}\nuser: u\npassword: p\n")
    monkeypatch.setattr(srv, "get_client", lambda: client_mod.get_client(cfg))


def test_a_refused_connection_ends_the_run_and_says_so(refused_cluster, sent, monkeypatch):
    """A lost or refused connection has no seconds to name: the reason and the refresh's
    entry say the connection failed, with the error, and the run ends there."""
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    start = time.monotonic()
    res = triage_remote.enrich_remote(srv.get_client(), "c1")
    assert time.monotonic() - start < PROBE_LIMIT - STEP  # refused at once: no limit waited
    assert len(sent) == 1 and sent[0].endswith("/_refresh"), sent  # the refresh, no more
    reason = res["_not_answering"]["reason"]
    assert reason.startswith(
        "stopped at the index refresh before the checks: the connection to OpenSearch failed ("
    ), reason
    assert "did not answer within" not in reason and "may be partial" in reason
    assert "re-run the enrichment once the cluster answers" in reason
    refresh = res["_refresh"]
    assert refresh["status"] == "failed", refresh
    assert refresh["reason"].startswith("the connection to OpenSearch failed ("), refresh
    assert refresh["reason"].endswith("); the run ended at this step"), refresh
    _not_started(res, "_cleared", "registry_persistence")


@pytest.mark.timeout(PROBE_LIMIT + STEP + 10)
def test_a_tool_call_the_cluster_stopped_answering_is_incomplete(silent_cluster, monkeypatch):
    """On the tool route too: the refresh's 10 s is not the tool call's time limit, so
    the run ends there, and the reply says incomplete, never complete."""
    client = srv.get_client()
    monkeypatch.setattr(srv, "_get_os", lambda by=None: client)
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    start = time.monotonic()
    resp = srv.idx_enrich_triage(case_id="c1")
    assert PROBE_LIMIT - STEP <= time.monotonic() - start <= PROBE_LIMIT + STEP
    assert resp["status"] == "incomplete", resp
    failed = set(resp["failed_artifacts"])
    assert {"_refresh", "_not_answering", "_cleared", "registry_persistence"} <= failed, resp
    _not_started(resp["details"], "_cleared", "registry_persistence")
    reason = resp["details"]["_not_answering"]["reason"]
    assert "stopped at the index refresh before the checks" in reason, reason
    assert "did not answer within 10 s" in reason and "once the cluster answers" in reason
    assert "may be partial" in reason


@pytest.mark.timeout(PROBE_LIMIT + STEP + 10)
def test_a_silent_cluster_ends_the_persistence_probe_at_the_probe_limit(silent_cluster):
    """Registry persistence first asks whether the case has registry data: a probe."""
    start = time.monotonic()
    res = triage_remote._enrich_registry_persistence(srv.get_client(), "c1")
    assert PROBE_LIMIT - STEP <= time.monotonic() - start <= PROBE_LIMIT + STEP
    assert res["status"] == "failed", res


DEFAULT_LIMIT = 10  # opensearch-py's own, which a read that does no work keeps
METADATA_READS = {  # a sample of the listing, mapping and stats reads
    "index listing": lambda c: triage_remote._index(
        triage_remote._CaseIndices("c1", c), "registry"
    ),
    "index names": lambda c: case_scope._index_names(c, "case-c1-*"),
    "mapping": lambda c: case_scope._v1_pairs(c, "case-c1-registry"),
    "stats": lambda c: write_context.shard_headroom(c, "case-c1-registry-0"),
}


@pytest.mark.timeout(DEFAULT_LIMIT + STEP + 10)
@pytest.mark.parametrize("read", METADATA_READS)
def test_a_silent_cluster_ends_each_metadata_read_at_the_default_limit(
    silent_cluster, monkeypatch, read
):
    """Only the requests that do the work take the long limit; the rest keep 10 s."""
    scope = case_scope.CaseScope(case_id="c1", case_dir=None, c12="c1", naming_version=2)
    monkeypatch.setattr(case_scope, "scope_of", lambda case_id="": scope)
    start = time.monotonic()
    with contextlib.suppress(Exception):
        METADATA_READS[read](srv.get_client())
    assert DEFAULT_LIMIT - STEP <= time.monotonic() - start <= DEFAULT_LIMIT + STEP


TOOL_LIMIT = 15  # the tool call's time limit, scaled down from 240 s


@pytest.mark.timeout(TOOL_LIMIT + STEP + 10)
def test_a_silent_cluster_ends_persistence_at_the_tool_limit(silent_cluster, monkeypatch):
    """The persistence rules' writes start only inside the tool call's limit: the
    tool returns at it, and says what wasn't applied."""
    client = srv.get_client()
    client.indices.refresh = lambda **kw: {}
    client.search = lambda **kw: {"hits": {"total": {"value": 1}, "hits": []}}  # the probe
    monkeypatch.setattr(srv, "_get_os", lambda by=None: client)
    monkeypatch.setattr(srv, "_ENRICH_DEADLINE", TOOL_LIMIT)
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    monkeypatch.setattr(triage_remote, "_clear_stamps", lambda *a: {"status": "complete"})
    start = time.monotonic()
    res = srv.idx_enrich_triage(case_id="c1")["details"]["registry_persistence"]
    assert time.monotonic() - start <= TOOL_LIMIT + STEP
    assert res["status"] == "failed", res
    assert "time limit" in res["reason"] and "Tell the examiner" in res["reason"], res
    assert "idx_" not in res["reason"]  # what to do, no tool names or syntax
    # the background run has no overall deadline, but each request keeps its own limit
    assert "no overall deadline" in res["reason"] and "no time limit" not in res["reason"]


WORK = {  # the requests that do the work, by the client call that sends each
    "search": lambda c: c.search(index="i", body={}),
    "count": lambda c: c.count(index="i"),
    "get": lambda c: c.get(index="i", id="1"),
    "mget": lambda c: c.mget(index="i", body={"ids": ["1"]}),
    "bulk": lambda c: c.bulk(body=[{"index": {"_index": "i"}}, {}]),
    "update_by_query": lambda c: c.update_by_query(index="i", body={}),
    "task poll": lambda c: c.tasks.get(task_id="n:1"),
    "field_caps": lambda c: c.field_caps(index="i", fields="*"),
    "scroll": lambda c: c.scroll(scroll_id="s", scroll="1m"),
}
METADATA = {
    "mapping": lambda c: c.indices.get_mapping(index="i"),
    "listing": lambda c: c.cat.indices(format="json"),
    "indices": lambda c: c.indices.get(index="i"),
    "stats": lambda c: c.indices.stats(index="i"),
    "health": lambda c: c.cluster.health(),
}


def _params(monkeypatch) -> list:
    """The params of each request the client hands the base transport, which sends none."""
    sent: list = []

    def keep(self, method, url, **kw):
        sent.append(kw["params"])
        return {}

    monkeypatch.setattr(Transport, "perform_request", keep)
    return sent


@pytest.mark.parametrize("call", {**WORK, **METADATA})
def test_only_the_requests_that_do_the_work_take_the_long_limit(tmp_path, monkeypatch, call):
    sent = _params(monkeypatch)
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text("host: https://127.0.0.1:1\nuser: u\npassword: p\n")
    {**WORK, **METADATA}[call](client_mod.get_client(cfg))
    want = client_mod.REQUEST_TIMEOUT if call in WORK else DEFAULT_LIMIT
    assert sent[-1]["request_timeout"] == want


def test_a_call_naming_its_own_limit_keeps_it(tmp_path, monkeypatch):
    sent = _params(monkeypatch)
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text("host: https://127.0.0.1:1\nuser: u\npassword: p\n")
    os_client = client_mod.get_client(cfg)
    os_client.search(index="i", body={}, request_timeout=7)
    os_client.cluster.health(request_timeout=60)
    assert [p["request_timeout"] for p in sent] == [7, 60]


@pytest.fixture
def wire(tmp_path, monkeypatch):
    """A client whose connection answers every request "{}" at once, keeping the timeout
    each was given (`timeouts`, by path), and what the base transport was handed besides
    the method and path, positionally (`extra`): the limit goes in as the client's public
    request_timeout parameter, never as a positional transport argument."""
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text("host: https://127.0.0.1:1\nuser: u\npassword: p\n")
    os_client = client_mod.get_client(cfg)
    timeouts, extra, base = [], [], Transport.perform_request

    def answer(self, method, url, params=None, body=None, timeout=None, **kw):
        timeouts.append((url, timeout))
        return 200, {}, "{}"

    def handed(self, method, url, *a, **kw):
        extra.append(a)
        return base(self, method, url, *a, **kw)

    monkeypatch.setattr(os_client.transport.connection_class, "perform_request", answer)
    monkeypatch.setattr(Transport, "perform_request", handed)
    return os_client, timeouts, extra


TIME_LEFT = {  # each kind of request a TimeLeft limit is given to
    "search": lambda c, t: c.search(index="i", body={}, request_timeout=t),
    "update_by_query": lambda c, t: c.update_by_query(index="i", body={}, request_timeout=t),
    "task poll": lambda c, t: c.tasks.get(task_id="n:1", request_timeout=t),
    "listing": lambda c, t: c.cat.indices(index="i", format="json", request_timeout=t),
    "put_mapping": lambda c, t: c.indices.put_mapping(index="i", body={}, request_timeout=t),
}


@pytest.mark.parametrize("call", TIME_LEFT)
def test_a_time_left_limit_reaches_the_connection_clipped(wire, call):
    os_client, timeouts, extra = wire
    TIME_LEFT[call](os_client, client_mod.TimeLeft(5, time.monotonic() + 5))
    assert len(timeouts) == 1 and 4 <= timeouts[0][1] <= 5, timeouts
    assert extra == [()], extra  # nothing positional past the method and the path


def test_the_persistence_probe_and_rules_reach_the_connection_within_the_deadline(
    wire, monkeypatch
):
    os_client, timeouts, extra = wire
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    triage_remote._enrich_registry_persistence(os_client, "c1", deadline=time.monotonic() + 5)
    assert "/_search" in timeouts[0][0] and timeouts[0][1] <= 5, timeouts  # the probe, not 10
    assert len(timeouts) > 1 and all(t is not None and t <= 5 for _, t in timeouts), timeouts
    assert all(a == () for a in extra), extra


@pytest.mark.timeout(DEFAULT_LIMIT + STEP + 10)
def test_the_timeout_reply_names_the_limit_in_force(silent_cluster):
    """A mapping read names no limit: it stops at the 10 s default, and says so."""
    client = srv.get_client()
    start = time.monotonic()
    with pytest.raises(RuntimeError) as e:
        srv._os_call(client.indices.get_mapping, index="case-c1-registry")
    assert DEFAULT_LIMIT - STEP <= time.monotonic() - start <= DEFAULT_LIMIT + STEP
    assert f"this request ran past its {DEFAULT_LIMIT} s limit" in str(e.value)


def _read_request(conn) -> bytes:
    """One whole request, so closing the connection after it resets nothing."""
    data = b""
    while b"\r\n\r\n" not in data:
        if not (got := conn.recv(65536)):
            return data
        data += got
    head, _, body = data.partition(b"\r\n\r\n")
    size = re.search(rb"(?i)content-length: *(\d+)", head)
    while size and len(body) < int(size.group(1)) and (got := conn.recv(65536)):
        body += got
    return head


CLOSE = b"Content-Length: 0\r\nConnection: close\r\n\r\n"  # each attempt a new connection


@pytest.fixture
def unavailable(tmp_path):
    """A node that answers 503 after each of the given waits, then stalls."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    held, seen = [], []

    def serve(waits):
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            seen.append(_read_request(conn))
            if not waits:
                held.append(conn)  # never answered
                continue
            time.sleep(waits.pop(0))
            conn.sendall(b"HTTP/1.1 503 Service Unavailable\r\n" + CLOSE)
            conn.close()

    def start(*waits):
        threading.Thread(target=serve, args=(list(waits),), daemon=True).start()
        cfg = tmp_path / "opensearch.yaml"
        cfg.write_text(
            f"host: http://127.0.0.1:{listener.getsockname()[1]}\nuser: u\npassword: p\n"
        )
        return client_mod.get_client(cfg), seen

    yield start
    listener.shutdown(socket.SHUT_RDWR)
    listener.close()
    for conn in held:
        conn.close()


LEFT = 6  # what is left of the tool call's time limit, scaled down
LATE = 4  # the node answers 503 this long into it, then stalls


@pytest.mark.timeout(LEFT + LATE + STEP + 10)
def test_a_page_retried_after_a_late_503_ends_at_the_time_limit(unavailable):
    """The retry waits only what is left of the page's limit, not all of it again."""
    client, seen = unavailable(LATE)
    start = time.monotonic()
    pages = case_scope.Distinct(client, "case-c1-evtx", [{"h": {"terms": {"field": "h"}}}],
                                deadline=start + LEFT)  # fmt: skip
    assert list(pages) == []
    assert LEFT - STEP <= time.monotonic() - start <= LEFT + STEP
    assert len(seen) == 2  # the 503, then the retry the time limit cut off
    assert pages.stopped and pages.error is None  # a stop at the time limit, not an error


@pytest.mark.timeout(LEFT + STEP + 10)
def test_no_retry_starts_with_under_a_second_left(unavailable):
    client, seen = unavailable(LEFT - 0.5)
    pages = case_scope.Distinct(client, "case-c1-evtx", [{"h": {"terms": {"field": "h"}}}],
                                deadline=time.monotonic() + LEFT)  # fmt: skip
    assert list(pages) == []
    assert len(seen) == 1  # the 503 is the answer, with half a second left
    assert isinstance(pages.error, TransportError) and pages.error.status_code == 503


@pytest.mark.timeout(LEFT + LATE + STEP + 10)
def test_a_stamp_retried_after_a_late_503_ends_at_the_time_limit(unavailable):
    client, seen = unavailable(LATE)
    unwritten, cut = {}, []
    start = time.monotonic()
    done = triage_remote._stamp_by_hash(
        client, "case-c1-evtx", "p.keyword", "h.keyword", {"a.exe": {"": {"verdict": "EXPECTED"}}},
        unwritten=unwritten, by=start + LEFT, cut=cut,
    )  # fmt: skip
    assert LEFT - STEP <= time.monotonic() - start <= LEFT + STEP
    assert len(seen) == 2
    assert done == (0, 1) and unwritten == {"EXPECTED": 1}
    assert cut == [f"values 1-1 of 1 by hash, {triage_remote._CUT_OFF}"]


@pytest.mark.timeout(LEFT + LATE + STEP + 10)
def test_a_persistence_rule_retried_after_a_late_503_ends_at_the_time_limit(
    unavailable, monkeypatch
):
    client, seen = unavailable(LATE)
    client.search = lambda **kw: {"hits": {"total": {"value": 1}, "hits": []}}  # the probe
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    start = time.monotonic()
    res = triage_remote._enrich_registry_persistence(client, "c1", deadline=start + LEFT)
    assert LEFT - STEP <= time.monotonic() - start <= LEFT + STEP
    assert len(seen) == 2 and res["status"] == "failed", res


@pytest.mark.parametrize("retries", [3, 0])
@pytest.mark.timeout(LEFT + STEP + 10)
def test_time_left_adds_no_attempts_past_the_client_retries(unavailable, retries):
    """A node that keeps answering 503 fast gets the client's attempts, not one
    after another until the time limit."""
    client, seen = unavailable(*[0] * 10)
    client.transport.max_retries = retries
    start = time.monotonic()
    pages = case_scope.Distinct(client, "case-c1-evtx", [{"h": {"terms": {"field": "h"}}}],
                                deadline=start + LEFT)  # fmt: skip
    assert list(pages) == []
    assert len(seen) == retries + 1
    assert isinstance(pages.error, TransportError) and pages.error.status_code == 503
    assert time.monotonic() - start < STEP


def test_a_request_with_no_deadline_keeps_the_client_retries(unavailable):
    """Ingest and every other call with no tool time limit: opensearch-py's own."""
    client, seen = unavailable(0, 0, 0, 0, 0)
    with pytest.raises(TransportError) as e:
        client.search(index="case-c1-evtx", body={})
    assert e.value.status_code == 503
    assert len(seen) == 4  # the request and its three retries


OK = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
OK += b"Connection: close\r\n\r\n{}"


@pytest.fixture
def lost_once(tmp_path, monkeypatch):
    """A node that reads the first request whole and closes with no answer (the answer
    is lost), then answers every later one at once. Yields each request it read, as the
    node counts them: a retry inside the client is here too."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    seen = []

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            seen.append(_read_request(conn).split(b"\r\n")[0])  # the request line
            if len(seen) > 1:
                conn.sendall(OK)
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text(f"host: http://127.0.0.1:{listener.getsockname()[1]}\nuser: u\npassword: p\n")
    monkeypatch.setattr(srv, "get_client", lambda: client_mod.get_client(cfg))
    yield seen
    listener.shutdown(socket.SHUT_RDWR)
    listener.close()


@pytest.mark.timeout(PROBE_LIMIT + STEP + 10)
def test_a_connection_lost_once_ends_the_run_though_a_retry_would_be_answered(
    lost_once, monkeypatch
):
    """A lost connection is unanswered even when the node would answer a retry: the
    refresh is sent once, the run ends there, and nothing more is sent."""
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    res = triage_remote.enrich_remote(srv.get_client(), "c1")
    assert len(lost_once) == 1 and b"/_refresh" in lost_once[0], lost_once  # sent once
    reason = res["_not_answering"]["reason"]
    assert reason.startswith(
        "stopped at the index refresh before the checks: the connection to OpenSearch failed ("
    ), reason
    _not_started(res, "_cleared", "registry_persistence")


STAMP = [{"update": {"_index": "case-c1-x", "_id": "1"}}, {"doc": {"triage": {"v": 1}}}]


@pytest.mark.timeout(LEFT + STEP + 10)
@pytest.mark.parametrize("limit", [None, LEFT], ids=["own limit", "time left"])
def test_a_write_whose_answer_was_lost_is_never_sent_again(lost_once, limit):
    """The node read the write and its answer never came, so it may have been applied:
    the run never sends it a second time, and sends nothing after it."""
    client = srv.get_client()
    kw = {} if limit is None else {"request_timeout": client_mod.TimeLeft(limit)}
    with client_mod.watch_run() as run:
        with pytest.raises(OSConnectionError) as lost:
            client.bulk(body=STAMP, **kw)
        with pytest.raises(client_mod.NotSent):
            client.bulk(body=STAMP, **kw)
    assert not isinstance(lost.value, client_mod.NotSent) and run.unanswered is lost.value
    assert len(lost_once) == 1 and b" /_bulk" in lost_once[0], lost_once  # one write, once


@pytest.mark.timeout(PROBE_LIMIT + STEP + 10)
def test_a_metadata_timeout_between_the_deadlines_ends_the_run(silent_cluster, sent, monkeypatch):
    """The refresh keeps its own 10 s, a limit not cut to either deadline: its timeout is
    the cluster's, though it comes after the read deadline and before the write deadline."""
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    start = time.monotonic()
    res = triage_remote.enrich_remote(
        srv.get_client(), "c1", deadline=start + LEFT, write_deadline=start + 60
    )
    assert PROBE_LIMIT - STEP <= time.monotonic() - start <= PROBE_LIMIT + STEP
    assert len(sent) == 1 and sent[0].endswith("/_refresh"), sent  # the refresh, no more
    reason = res["_not_answering"]["reason"]
    assert reason.startswith(
        "stopped at the index refresh before the checks: OpenSearch did not answer within 10 s"
    ), reason
    _not_started(res, "_cleared", "registry_persistence")


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_timeout_cut_to_the_deadline_is_the_time_limit(silent_cluster, sent, monkeypatch):
    """The clear's limit is cut to the tool call's deadline, so its timeout there is the
    time limit's, not the cluster's: the run doesn't end as unanswered, the clear names it."""
    client = srv.get_client()
    client.indices.refresh = lambda **kw: {}  # answered
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    start = time.monotonic()
    res = triage_remote.enrich_remote(client, "c1", deadline=start + LEFT)
    assert LEFT - STEP <= time.monotonic() - start <= LEFT + STEP
    assert len(sent) == 1 and sent[0].endswith("/_update_by_query"), sent  # the clear, no more
    assert "_not_answering" not in res, res
    assert res["_cleared"]["reason"].startswith(
        "stopped at the tool call's time limit while clearing retired stamps"
    ), res


@pytest.fixture
def answering(tmp_path, monkeypatch):
    """A client from get_client whose node answers every request "{}" at once, and the
    limit urllib3's pool was handed for each request, seen at its public urlopen."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            _read_request(conn)
            conn.sendall(OK)
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    limits, urlopen = [], urllib3.HTTPConnectionPool.urlopen

    def seen(self, method, url, *a, **kw):
        limits.append(kw.get("timeout"))
        return urlopen(self, method, url, *a, **kw)

    monkeypatch.setattr(urllib3.HTTPConnectionPool, "urlopen", seen)
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text(f"host: http://127.0.0.1:{listener.getsockname()[1]}\nuser: u\npassword: p\n")
    yield client_mod.get_client(cfg), limits
    listener.shutdown(socket.SHUT_RDWR)
    listener.close()


CONNECT = {  # each kind of request, and the (connect, read) limits urllib3 is handed
    "work": (lambda c: c.search(index="i", body={}), (10, client_mod.REQUEST_TIMEOUT)),
    "metadata": (lambda c: c.indices.get_mapping(index="i"), (10, DEFAULT_LIMIT)),
    "own limit": (lambda c: c.search(index="i", body={}, request_timeout=7), (7, 7)),
    "own limit past 10 s": (lambda c: c.cluster.health(request_timeout=60), (10, 60)),
}


@pytest.mark.timeout(STEP + 10)
@pytest.mark.parametrize("call", CONNECT)
def test_a_connection_opens_within_10_s_inside_the_request_limit(answering, call):
    """Opening the connection may take 10 s at most, and never more than the request's
    limit; the wait for the answer keeps that limit."""
    os_client, limits = answering
    send, (connect, read) = CONNECT[call]
    send(os_client)
    assert len(limits) == 1 and isinstance(limits[0], urllib3.Timeout), limits
    assert (limits[0].connect_timeout, limits[0].read_timeout) == (connect, read), limits


@pytest.mark.timeout(STEP + 10)
def test_time_left_bounds_both_the_connection_and_the_answer(answering):
    os_client, limits = answering
    left = client_mod.TimeLeft(5, time.monotonic() + 5)
    os_client.search(index="i", body={}, request_timeout=left)
    assert len(limits) == 1 and isinstance(limits[0], urllib3.Timeout), limits
    assert 4 <= limits[0].connect_timeout <= 5 and 4 <= limits[0].read_timeout <= 5, limits


def _spent(limit, monkeypatch) -> float:
    """The most an attempt under urllib3's `limit` can take: a connection that takes its
    whole connect limit, then the wait for the answer urllib3 leaves after it."""
    clock = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    attempt = limit.clone()  # urllib3 times each attempt on its own copy
    attempt.start_connect()
    clock[0] += attempt.connect_timeout
    return attempt.connect_timeout + attempt.read_timeout


@pytest.mark.timeout(STEP + 10)
@pytest.mark.parametrize("call", CONNECT)
def test_the_connection_s_time_comes_out_of_the_request_limit(answering, call, monkeypatch):
    """Opening the connection takes its time from the request's limit, not beside it:
    the connection and the answer together end within that limit."""
    os_client, limits = answering
    send, (_, limit) = CONNECT[call]
    send(os_client)
    assert len(limits) == 1 and isinstance(limits[0], urllib3.Timeout), limits
    assert _spent(limits[0], monkeypatch) <= limit, limits


@pytest.mark.timeout(STEP + 10)
def test_time_left_s_connection_and_answer_end_by_the_deadline(answering, monkeypatch):
    os_client, limits = answering
    left = client_mod.TimeLeft(5, time.monotonic() + 5)
    os_client.search(index="i", body={}, request_timeout=left)
    assert len(limits) == 1 and isinstance(limits[0], urllib3.Timeout), limits
    assert _spent(limits[0], monkeypatch) <= 5, limits  # never past what was left


def test_the_client_get_client_makes_sends_through_the_connect_limit(tmp_path):
    """Not the connection class tested alone: the one the client really sends through."""
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text("host: https://127.0.0.1:1\nuser: u\npassword: p\n")
    connection = client_mod.get_client(cfg).transport.get_connection()
    assert isinstance(connection, getattr(client_mod, "_Connection", ())), type(connection)


def test_a_connection_not_opened_in_time_ends_a_watched_run_as_not_answering(
    tmp_path, monkeypatch
):
    """urllib3 raises ConnectTimeoutError when a connection isn't opened within its
    connect limit (opensearch-py hands it no retries). It reaches the run as a lost
    connection, not a late answer: the run ends there and sends nothing more."""
    tried = []

    def urlopen(self, method, url, *a, **kw):
        tried.append(url)
        raise ConnectTimeoutError(self, "connect timed out")

    monkeypatch.setattr(urllib3.HTTPConnectionPool, "urlopen", urlopen)
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text("host: http://127.0.0.1:1\nuser: u\npassword: p\n")
    client = client_mod.get_client(cfg)
    with client_mod.watch_run() as run:
        with pytest.raises(OSConnectionError) as lost:
            client.search(index="i", body={})
        with pytest.raises(client_mod.NotSent):
            client.search(index="i", body={})
    assert not isinstance(lost.value, (ConnectionTimeout, client_mod.NotSent)), lost.value
    assert run.unanswered is lost.value and len(tried) == 1, tried  # sent once, no retry
