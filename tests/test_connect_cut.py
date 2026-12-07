"""A connection the request's own deadline kept from opening is the time limit's cut.

The node here never takes the connection: its accept queue is full, so the connect waits
until urllib3's connect limit, which for a request cut to a deadline is what is left of it.
With under a second of that deadline left, the failure is the time limit's: named a cut and
marked to be tried again. A connection that fails with time left is a lost connection, and a
connection refused is never a cut.
"""

import socket
import time

import pytest
import urllib3
from opensearchpy import Transport
from opensearchpy.exceptions import ConnectionError as OSConnectionError
from opensearchpy.exceptions import ConnectionTimeout
from urllib3.exceptions import NewConnectionError

import opensearch_mcp.client as client_mod
from opensearch_mcp import mappings, triage_remote

LEFT = 3  # what is left of the tool call's time limit, scaled down
STEP = 1.5


@pytest.fixture
def unopened(tmp_path):
    """A client from get_client whose node never opens a connection: its accept queue
    is full, so each new connect waits out its limit."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(0)
    queued = []
    for _ in range(8):
        c = socket.socket()
        c.setblocking(False)
        try:
            c.connect(listener.getsockname())
        except BlockingIOError:
            pass
        queued.append(c)
    time.sleep(0.2)
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text(f"host: http://127.0.0.1:{listener.getsockname()[1]}\nuser: u\npassword: p\n")
    yield client_mod.get_client(cfg)
    for c in queued:
        c.close()
    listener.close()


def _search(client, left: float):
    """A search cut to a deadline `left` seconds away: the error it raised, and that
    deadline."""
    by = time.monotonic() + left
    with pytest.raises(OSConnectionError) as failed:
        client.search(index="i", body={}, request_timeout=client_mod.TimeLeft(left, by))
    return failed.value, by


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_stamp_write_whose_connection_the_deadline_stopped_is_cut(unopened):
    unwritten, cut = {}, []
    start = time.monotonic()
    done = triage_remote._stamp_by_hash(
        unopened, "case-c1-evtx", "p.keyword", "h.keyword",
        {"a.exe": {"": {"verdict": "EXPECTED"}}},
        unwritten=unwritten, by=start + LEFT, cut=cut,
    )  # fmt: skip
    assert LEFT - STEP <= time.monotonic() - start <= LEFT + STEP
    assert done == (0, 1) and unwritten == {"EXPECTED": 1}
    assert cut == [f"values 1-1 of 1 by hash, {triage_remote._CUT_OFF}"]


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_mapping_whose_connection_the_deadline_stopped_is_cut_and_tried_again(unopened):
    by = time.monotonic() + LEFT
    res = mappings.put_stamp_fields(
        unopened, None, "case-c1-*", limit=lambda: triage_remote._write_limit(by), mark_cut=True
    )
    assert res["patched"] == [] and len(res["failed"]) == 1, res
    entry = res["failed"][0]
    assert entry.get("again") is True, entry
    assert entry.get("cut") == triage_remote._CUT_OFF, entry


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_connection_the_deadline_stopped_is_the_time_limit_s_cut(unopened):
    e, by = _search(unopened, LEFT)
    assert not isinstance(e, ConnectionTimeout), e  # opensearch-py's lost connection
    assert getattr(e, "time_limit_cut", False) is True, e
    assert triage_remote._cut(by, e) == triage_remote._CUT_OFF


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_watched_run_whose_connection_the_deadline_stopped_ends_at_the_time_limit(
    unopened, monkeypatch
):
    """An enrichment run is watched: a lost connection ends it as the cluster not answering.
    The clear's connection, stopped by the tool call's own deadline, is that limit instead:
    the run isn't ended as not answering, and its later steps take the time limit's path."""
    sent, send = [], Transport.perform_request

    def spy(self, method, url, *a, **kw):
        sent.append(url)
        return send(self, method, url, *a, **kw)

    monkeypatch.setattr(Transport, "perform_request", spy)
    unopened.indices.refresh = lambda **kw: {}  # answered
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="": f"case-c1-{at}*")
    start = time.monotonic()
    res = triage_remote.enrich_remote(unopened, "c1", deadline=start + LEFT)
    assert LEFT - STEP <= time.monotonic() - start <= LEFT + STEP
    assert len(sent) == 1 and sent[0].endswith("/_update_by_query"), sent  # the clear, no more
    assert "_not_answering" not in res, res
    assert res["_cleared"]["reason"].startswith(
        "stopped at the tool call's time limit while clearing retired stamps"
    ), res
    assert res["_mapped"] == [{"index": "case-c1-*", "error": triage_remote._NOT_STARTED}], res


@pytest.mark.timeout(20)
def test_a_connection_not_opened_with_time_left_is_a_lost_connection(unopened, monkeypatch):
    """The connect limit, not the deadline, stopped it: the cluster isn't answering."""
    monkeypatch.setattr(client_mod, "CONNECT_TIMEOUT", 1)
    unopened.transport._max_retries = 0  # one attempt: its own 1 s connect limit
    e, by = _search(unopened, 8)
    assert by - time.monotonic() > 5  # it failed with most of the deadline left
    assert not getattr(e, "time_limit_cut", False), e
    assert triage_remote._cut(by, e) is None
    entry = mappings._Limited(dict).failed("case-c1-x", e, True)
    assert "again" not in entry and "cut" not in entry, entry


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_connection_refused_in_the_last_second_is_never_cut(tmp_path, monkeypatch):
    """A refusal is the host's answer, though it comes with under a second left."""
    by = time.monotonic() + LEFT

    def urlopen(self, method, url, *a, **kw):
        time.sleep(max(0.0, by - time.monotonic() - 0.5))
        raise NewConnectionError(self, "connection refused")

    monkeypatch.setattr(urllib3.HTTPConnectionPool, "urlopen", urlopen)
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text("host: http://127.0.0.1:1\nuser: u\npassword: p\n")
    client = client_mod.get_client(cfg)
    with pytest.raises(OSConnectionError) as refused:
        client.search(index="i", body={}, request_timeout=client_mod.TimeLeft(LEFT, by))
    assert by - time.monotonic() < 1  # it came in the last second
    assert not getattr(refused.value, "time_limit_cut", False), refused.value
    assert triage_remote._cut(by, refused.value) is None
