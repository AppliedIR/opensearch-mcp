"""How a request keeps to its time limit, by what a local stand-in host sees.

Each stand-in listens on loopback only: a host that reads a body late, one that
takes a TCP connection and never speaks TLS, one whose listen queue is full, and
one that answers an HTTP error after a wait. Times are scaled down; STEP is the
slack allowed past each bound.
"""

from __future__ import annotations

import ast
import contextlib
import inspect
import re
import socket
import threading
import time

import pytest
import urllib3
from opensearchpy import Transport, TransportError
from opensearchpy.exceptions import ConnectionError as OSConnectionError
from opensearchpy.exceptions import ConnectionTimeout
from test_request_time_limit import (  # noqa: F401 (fixtures)
    CLOSE,
    LATE,
    LEFT,
    PROBE_LIMIT,
    STEP,
    _fresh,
    _read_request,
    silent_cluster,
    unavailable,
)

import opensearch_mcp.client as client_mod
import opensearch_mcp.server as srv
from opensearch_mcp import mappings, triage_remote

CONNECT_LIMIT = 10  # the connection's own limit, in seconds


def _client_at(tmp_path, port, scheme="http"):
    cfg = tmp_path / f"at-{port}.yaml"
    cfg.write_text(f"host: {scheme}://127.0.0.1:{port}\nuser: u\npassword: p\n")
    return client_mod.get_client(cfg)


def _refused_port():
    """A port nothing listens on: a connect to it is refused at once."""
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    return port


@pytest.fixture
def stalled():
    """The port of a host that never completes a connection: its listen queue is
    full and nothing accepts, so the kernel drops each new handshake."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(0)
    port = listener.getsockname()[1]
    fillers = []
    for _ in range(4):
        s = socket.socket()
        s.setblocking(False)
        s.connect_ex(("127.0.0.1", port))
        fillers.append(s)
    yield port
    for s in fillers:
        s.close()
    listener.close()


@pytest.fixture
def no_tls(tmp_path, monkeypatch):
    """A host that takes each TCP connection and never says a word, so no TLS
    handshake with it ends. Yields the connections it took."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    held = []

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            held.append(conn)

    threading.Thread(target=serve, daemon=True).start()
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text(f"host: https://127.0.0.1:{listener.getsockname()[1]}\nuser: u\npassword: p\n")
    monkeypatch.setattr(srv, "get_client", lambda: client_mod.get_client(cfg))
    yield held
    with contextlib.suppress(OSError):
        listener.shutdown(socket.SHUT_RDWR)
    listener.close()
    for conn in held:
        conn.close()


@pytest.fixture
def answering(tmp_path):
    """A node that answers the given HTTP status after each of the given waits,
    then holds each later request unanswered. Yields start(*waits, status=...)
    returning (client, requests seen)."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    held, seen = [], []

    def serve(waits, status):
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            seen.append(_read_request(conn))
            if not waits:
                held.append(conn)
                continue
            time.sleep(waits.pop(0))
            conn.sendall(b"HTTP/1.1 " + status + b"\r\n" + CLOSE)
            conn.close()

    def start(*waits, status=b"503 Service Unavailable"):
        threading.Thread(target=serve, args=(list(waits), status), daemon=True).start()
        return _client_at(tmp_path, listener.getsockname()[1]), seen

    yield start
    with contextlib.suppress(OSError):
        listener.shutdown(socket.SHUT_RDWR)
    listener.close()
    for conn in held:
        conn.close()


# -- no request outlives its limit


@pytest.fixture
def slow_reader(tmp_path):
    """A host that takes a request's headers, reads nothing of its body for the
    given stall, then reads it all and answers."""
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    conns = []

    def serve(stall):
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        conns.append(conn)
        data = b""
        while b"\r\n\r\n" not in data and (got := conn.recv(4096)):
            data += got
        head, _, body = data.partition(b"\r\n\r\n")
        size = int(re.search(rb"(?i)content-length: *(\d+)", head).group(1))
        body = bytearray(body)  # bytes would be copied whole at each of ~4,000 reads
        time.sleep(stall)  # nothing more is read: the sender blocks
        while len(body) < size and (got := conn.recv(1 << 20)):
            body += got
        reply = b'{"took": 1, "errors": false, "items": []}'
        with contextlib.suppress(OSError):
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                         b"Content-Length: %d\r\nConnection: close\r\n\r\n%s"
                         % (len(reply), reply))  # fmt: skip
        conn.close()

    def start(stall):
        threading.Thread(target=serve, args=(stall,), daemon=True).start()
        return _client_at(tmp_path, listener.getsockname()[1])

    yield start
    listener.close()
    for conn in conns:
        conn.close()


BULK = 16 << 20  # bytes: past what the two sockets' buffers hold, so the send blocks


@pytest.mark.timeout(CONNECT_LIMIT + 2 * STEP + 30)
def test_a_body_the_host_reads_late_is_sent_within_the_request_limit(slow_reader):
    """Once connected, sending the body has the request's whole limit, not the
    connection's: a bulk whose host reads none of it for longer than the connect
    limit is still sent, and answered."""
    client = slow_reader(CONNECT_LIMIT + STEP)
    client.transport.max_retries = 0
    line = '{"index": {}}\n{"x": "' + "a" * 1000 + '"}\n'
    resp = client.bulk(body=line * (BULK // len(line)), index="case-c1-evtx")
    assert resp == {"took": 1, "errors": False, "items": []}


@pytest.mark.timeout(4 * (CONNECT_LIMIT + STEP) + 10)
def test_a_tls_handshake_that_never_ends_is_unreachable_not_a_late_reply(no_tls):
    """No request was sent: a handshake not done within the connect limit is a
    connection not made. It is retried as one, and said as unreachable, never as
    a request that ran past its limit."""
    client = srv.get_client()
    start = time.monotonic()
    with pytest.raises(RuntimeError) as e:
        srv._os_call(client.search, index="case-c1-evtx", body={})
    elapsed = time.monotonic() - start
    text = str(e.value)
    assert "ran past" not in text, text
    assert "not answering at the host set in ~/.vhir/opensearch.yaml" in text, text
    assert srv._client is None
    assert len(no_tls) == 4, len(no_tls)  # the request and its three retries
    assert 4 * CONNECT_LIMIT - STEP <= elapsed <= 4 * (CONNECT_LIMIT + STEP), elapsed


SLOW_TCP = 6  # seconds a TCP connect takes, under the connect limit


def _unreachable_within_the_limit(search):
    start = time.monotonic()
    with pytest.raises(OSConnectionError) as e:
        search()
    elapsed = time.monotonic() - start
    assert CONNECT_LIMIT - STEP <= elapsed <= CONNECT_LIMIT + STEP, elapsed
    assert not isinstance(e.value, ConnectionTimeout), repr(e.value)


@pytest.mark.timeout(SLOW_TCP + CONNECT_LIMIT + 2 * STEP + 10)
def test_a_slow_connect_leaves_the_tls_handshake_only_what_is_left(no_tls, monkeypatch):
    """A TCP connect that takes 6 s leaves the handshake what is left of the
    connect limit, not all of it again: a host that then never speaks TLS is
    unreachable within the connect limit."""
    client = srv.get_client()
    client.transport.max_retries = 0
    connect = socket.socket.connect

    def slow(sock, address):
        time.sleep(SLOW_TCP)
        return connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", slow)
    _unreachable_within_the_limit(lambda: client.search(index="case-c1-evtx", body={}))
    assert len(no_tls) == 1


ONE_HOST = "one-name.test"  # a name that resolves only here


def _first_lookup_fails(monkeypatch, then):
    """ONE_HOST's first lookup fails for now (EAI_AGAIN); any later one finds
    `then`. Returns the lookups of ONE_HOST made."""
    real = socket.getaddrinfo
    lookups = []

    def getaddrinfo(host, port, *a, **k):
        if host != ONE_HOST:
            return real(host, port, *a, **k)
        lookups.append(host)
        if len(lookups) == 1 or then is None:
            raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", then)]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return lookups


def _one_try(tmp_path, url):
    cfg = tmp_path / "one-try.yaml"
    cfg.write_text(f"host: {url}\nuser: u\npassword: p\n")
    client = client_mod.get_client(cfg)
    client.transport.max_retries = 0
    return client


@pytest.mark.timeout(CONNECT_LIMIT + STEP + 10)
def test_a_name_whose_lookup_fails_is_looked_up_once_and_is_unreachable(tmp_path, monkeypatch):
    """A failed lookup ends the connection: the name isn't looked up again, and
    nothing connects."""
    port = _refused_port()
    lookups = _first_lookup_fails(monkeypatch, ("127.0.0.1", port))
    connects = []
    connect = socket.socket.connect

    def watch(sock, address):
        connects.append(address)
        return connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", watch)
    client = _one_try(tmp_path, f"http://{ONE_HOST}:{port}")
    start = time.monotonic()
    with pytest.raises(OSConnectionError) as e:
        client.search(index="case-c1-evtx", body={})
    assert time.monotonic() - start <= CONNECT_LIMIT + STEP
    assert not isinstance(e.value, ConnectionTimeout), repr(e.value)
    assert lookups == [ONE_HOST], lookups
    assert connects == [], connects
    assert isinstance(e.value.info.__cause__, socket.gaierror), repr(e.value.info)


@pytest.mark.timeout(CONNECT_LIMIT + STEP + 10)
def test_a_name_whose_lookup_fails_raises_what_urllib3_raises(tmp_path, monkeypatch):
    """The control: urllib3's own connection, given the same lookup, raises the
    same error, with the same words after the connection's name."""
    _first_lookup_fails(monkeypatch, None)
    port = _refused_port()
    with pytest.raises(urllib3.exceptions.HTTPError) as theirs:
        urllib3.connection.HTTPConnection(ONE_HOST, port, timeout=CONNECT_LIMIT).connect()
    client = _one_try(tmp_path, f"http://{ONE_HOST}:{port}")
    with pytest.raises(OSConnectionError) as e:
        client.search(index="case-c1-evtx", body={})
    ours = e.value.info
    assert type(ours) is type(theirs.value), (ours, theirs.value)
    assert str(ours).split(": ", 1)[1] == str(theirs.value).split(": ", 1)[1]


# -- the checked-value mapping under the probe limit


def _before_the_clear(monkeypatch):
    """The run up to its clear and persistence steps, which answer at once."""
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: False)
    monkeypatch.setattr(triage_remote, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    monkeypatch.setattr(triage_remote, "_clear_stamps", lambda *a, **k: {"status": "complete"})
    monkeypatch.setattr(
        triage_remote, "_enrich_registry_persistence", lambda *a, **k: {"status": "complete"}
    )


@pytest.mark.timeout(PROBE_LIMIT + STEP + 10)
def test_a_refresh_at_the_probe_limit_starts_no_mapping_read(silent_cluster, monkeypatch):  # noqa: F811
    """Once the refresh has used the probe limit, the mapping isn't started, and
    the run names it so."""
    _before_the_clear(monkeypatch)
    start = time.monotonic()
    res = triage_remote.enrich_remote(srv.get_client(), "c1")
    assert PROBE_LIMIT - STEP <= time.monotonic() - start <= PROBE_LIMIT + STEP
    (mapped,) = res["_mapped"]
    assert mapped["index"] == "case-c1-*", mapped
    assert mapped["error"].startswith("not started:"), mapped


SLOW_REFRESH = 5  # a refresh that answers this long into the probe limit


@pytest.mark.timeout(PROBE_LIMIT + SLOW_REFRESH + STEP + 10)
def test_a_silent_mapping_read_ends_within_what_the_refresh_left(
    silent_cluster,  # noqa: F811
    monkeypatch,
):
    """The mapping read after a slow refresh waits only what the refresh left
    of the probe limit."""
    _before_the_clear(monkeypatch)
    client = srv.get_client()
    client.indices.refresh = lambda **kw: time.sleep(SLOW_REFRESH) or {}
    start = time.monotonic()
    res = triage_remote.enrich_remote(client, "c1")
    elapsed = time.monotonic() - start
    assert PROBE_LIMIT - STEP <= elapsed <= PROBE_LIMIT + STEP, elapsed
    assert [m["index"] for m in res["_mapped"]] == ["case-c1-*"], res["_mapped"]


# -- a request the time limit stopped is a cut; an HTTP answer never is

CUT_LEFT = 3  # what is left of the time limit: less than the connect limit
CONNECT_SCALED = 2  # the connect limit, scaled down
LAST_LEFT = 1.5  # what the last attempt gets: under the scaled connect limit
ATTEMPTS = {"last of two": 1, "the only one": 0}  # the client's retries
STAMP = {"a.exe": {"": {"verdict": "EXPECTED"}}}
STAMP_CUT = [f"values 1-1 of 1 by hash, {triage_remote._CUT_OFF}"]


def _limit(by):
    return lambda: triage_remote._write_limit(by)


def _put_fields(client, by):
    return mappings.put_stamp_fields(client, None, "case-c1-*", limit=_limit(by), mark_cut=True)


def _stamp(client, by):
    unwritten, cut = {}, []
    done = triage_remote._stamp_by_hash(
        client, "case-c1-evtx", "p.keyword", "h.keyword", STAMP,
        unwritten=unwritten, by=by, cut=cut,
    )  # fmt: skip
    return done, unwritten, cut


def _connects(monkeypatch):
    """The connects made, in order; each still goes through."""
    made = []
    connect = socket.socket.connect

    def watch(sock, address):
        made.append(address)
        return connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", watch)
    return made


@pytest.mark.timeout(CUT_LEFT + STEP + 10)
def test_a_connect_the_time_limit_stopped_is_a_cut(stalled, tmp_path):
    start = time.monotonic()
    res = _put_fields(_client_at(tmp_path, stalled), start + CUT_LEFT)
    assert time.monotonic() - start <= CUT_LEFT + STEP
    (failed,) = res["failed"]
    assert failed["index"] == "case-c1-*" and failed.get("cut"), failed


@pytest.mark.timeout(CUT_LEFT + STEP + 10)
def test_a_template_field_read_the_time_limit_stopped_is_a_cut(stalled, tmp_path):
    start = time.monotonic()
    res = mappings.patch_case_indices(
        _client_at(tmp_path, stalled), None, {"vhir-csv": {}},
        limit=_limit(start + CUT_LEFT), mark_cut=True,
    )  # fmt: skip
    assert time.monotonic() - start <= CUT_LEFT + STEP
    (failed,) = res["failed"]
    assert failed.get("cut"), failed


@pytest.mark.parametrize("attempt", ATTEMPTS)
@pytest.mark.timeout(CONNECT_SCALED + LAST_LEFT + STEP + 10)
def test_a_last_connect_the_time_limit_stopped_is_a_cut(stalled, tmp_path, monkeypatch, attempt):
    """The last attempt, or the only one, gets what is left, under the connect
    limit: the limit stopped it, not the host."""
    monkeypatch.setattr(client_mod, "CONNECT_TIMEOUT", CONNECT_SCALED)
    retries = ATTEMPTS[attempt]
    client = _client_at(tmp_path, stalled)
    client.transport.max_retries = retries
    made = _connects(monkeypatch)
    limit = retries * CONNECT_SCALED + LAST_LEFT
    start = time.monotonic()
    res = _put_fields(client, start + limit)
    assert time.monotonic() - start <= limit + STEP
    assert len(made) == retries + 1, made
    (failed,) = res["failed"]
    assert failed.get("cut"), failed


@pytest.mark.parametrize("attempt", ATTEMPTS)
@pytest.mark.timeout(CONNECT_SCALED + LAST_LEFT + STEP + 10)
def test_a_last_tls_handshake_the_time_limit_stopped_is_a_cut(no_tls, monkeypatch, attempt):
    """A host that takes each TCP connection and never speaks TLS: the last
    attempt's handshake, or the only one's, gets what is left, and the limit
    stopped it."""
    monkeypatch.setattr(client_mod, "CONNECT_TIMEOUT", CONNECT_SCALED)
    retries = ATTEMPTS[attempt]
    client = srv.get_client()
    client.transport.max_retries = retries
    limit = retries * CONNECT_SCALED + LAST_LEFT
    start = time.monotonic()
    res = _put_fields(client, start + limit)
    elapsed = time.monotonic() - start
    assert len(no_tls) == retries + 1, (len(no_tls), elapsed)  # each attempt connected
    assert elapsed <= limit + STEP, elapsed
    (failed,) = res["failed"]
    assert failed.get("cut"), failed


@pytest.mark.timeout(CUT_LEFT + STEP + 10)
def test_a_stamp_connect_the_time_limit_stopped_is_named_as_cut(stalled, tmp_path):
    start = time.monotonic()
    done, unwritten, cut = _stamp(_client_at(tmp_path, stalled), start + CUT_LEFT)
    assert time.monotonic() - start <= CUT_LEFT + STEP
    assert done == (0, 1) and unwritten == {"EXPECTED": 1}, (done, unwritten)
    assert cut == STAMP_CUT, cut


STAMP_CONNECT = 4  # a stamp write starts only with over 2 s left, so its scale is larger
STAMP_LAST_LEFT = 3  # what the last attempt gets: enough to start, under the connect limit


@pytest.mark.parametrize("attempt", ATTEMPTS)
@pytest.mark.timeout(STAMP_CONNECT + STAMP_LAST_LEFT + STEP + 10)
def test_a_last_stamp_connect_the_time_limit_stopped_is_named_as_cut(
    stalled, tmp_path, monkeypatch, attempt
):
    monkeypatch.setattr(client_mod, "CONNECT_TIMEOUT", STAMP_CONNECT)
    retries = ATTEMPTS[attempt]
    client = _client_at(tmp_path, stalled)
    client.transport.max_retries = retries
    made = _connects(monkeypatch)
    limit = retries * STAMP_CONNECT + STAMP_LAST_LEFT
    start = time.monotonic()
    done, unwritten, cut = _stamp(client, start + limit)
    assert time.monotonic() - start <= limit + STEP
    assert len(made) == retries + 1, made
    assert done == (0, 1) and unwritten == {"EXPECTED": 1}, (done, unwritten)
    assert cut == STAMP_CUT, cut


REFUSED = b"400 Bad Request"


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_400_in_the_last_second_is_not_a_cut(answering):
    client, seen = answering(LEFT - 0.5, status=REFUSED)
    res = _put_fields(client, time.monotonic() + LEFT)
    assert len(seen) == 1, len(seen)
    (failed,) = res["failed"]
    assert "cut" not in failed, failed


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_stamp_400_in_the_last_second_is_not_named_as_cut(answering):
    client, seen = answering(LEFT - 0.5, status=REFUSED)
    done, unwritten, cut = _stamp(client, time.monotonic() + LEFT)
    assert len(seen) == 1, len(seen)
    assert done == (0, 1) and unwritten == {"EXPECTED": 1}, (done, unwritten)
    assert cut == [], cut


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_503_in_the_last_second_with_no_retry_left_is_not_a_cut(answering):
    """The node answered: an HTTP answer ends the request, not the limit, even
    with under a second of it left for a retry."""
    client, seen = answering(LEFT - 0.5)
    res = _put_fields(client, time.monotonic() + LEFT)
    assert len(seen) == 1, len(seen)
    (failed,) = res["failed"]
    assert "cut" not in failed, failed


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_stamp_503_in_the_last_second_with_no_retry_left_is_not_named_as_cut(answering):
    client, seen = answering(LEFT - 0.5)
    done, unwritten, cut = _stamp(client, time.monotonic() + LEFT)
    assert len(seen) == 1, len(seen)
    assert done == (0, 1) and unwritten == {"EXPECTED": 1}, (done, unwritten)
    assert cut == [], cut


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_503_after_every_retry_is_not_a_cut(answering):
    client, seen = answering(0, 0, 0, 0)
    res = _put_fields(client, time.monotonic() + LEFT)
    assert len(seen) == 4, len(seen)
    (failed,) = res["failed"]
    assert "cut" not in failed, failed


@pytest.mark.timeout(LEFT + STEP + 10)
def test_a_503_past_every_retry_in_the_last_second_is_not_a_cut(answering):
    client, seen = answering(0, 0, 0, LEFT - 0.5)
    res = _put_fields(client, time.monotonic() + LEFT)
    assert len(seen) == 4, len(seen)
    (failed,) = res["failed"]
    assert "cut" not in failed, failed


@pytest.mark.timeout(STEP + 10)
def test_a_refused_connect_in_the_last_second_is_not_a_cut(tmp_path):
    client = _client_at(tmp_path, _refused_port())
    client.transport.max_retries = 0
    by = time.monotonic() + 0.5
    with pytest.raises(OSConnectionError) as e:
        client.search(index="case-c1-evtx", body={}, request_timeout=client_mod.TimeLeft(0.5, by))
    assert not isinstance(e.value, ConnectionTimeout), repr(e.value)
    assert triage_remote._cut(by, e.value) is None


# -- only the tool call's client is bounded


def _limits(monkeypatch):
    """The request limit each request is sent with, in order."""
    sent = []

    def spy(self, method, url, *a, **kw):
        params = kw["params"] if "params" in kw else (a[0] if a else None)
        sent.append((params or {}).get("request_timeout"))
        return {}

    monkeypatch.setattr(Transport, "perform_request", spy)
    return sent


def _tool_call_client(monkeypatch, client):
    """The client a tool call gets: made and cached as for every tool."""
    monkeypatch.setattr(srv, "get_client", lambda: client)
    monkeypatch.setattr(srv, "_client_verified", True)  # no health probe
    monkeypatch.setattr(srv, "_install_settled", True)  # nor a template install
    return srv._get_os()


def test_a_tool_call_s_client_bounds_only_its_work_requests(tmp_path, monkeypatch):
    """A work request given no limit of its own keeps one its retries share;
    every other request keeps its own as before."""
    client = _tool_call_client(monkeypatch, _client_at(tmp_path, 1, "https"))
    sent = _limits(monkeypatch)
    client.search(index="i", body={})
    client.search(index="i", body={}, request_timeout=7)
    client.cluster.health()
    client.cluster.health(request_timeout=60)
    work, own, probe, named = sent
    assert isinstance(work, client_mod.TimeLeft), repr(work)
    assert isinstance(own, client_mod.TimeLeft), repr(own)
    assert client_mod.REQUEST_TIMEOUT - 1 < work <= client_mod.REQUEST_TIMEOUT
    assert 6 < own <= 7
    assert (probe, named) == (10, 60)
    assert not any(isinstance(t, client_mod.TimeLeft) for t in (probe, named))


def test_a_client_made_for_anything_else_is_unchanged(tmp_path, monkeypatch):
    sent = _limits(monkeypatch)
    _client_at(tmp_path, 1, "https").search(index="i", body={})
    (limit,) = sent
    assert limit == client_mod.REQUEST_TIMEOUT
    assert not isinstance(limit, client_mod.TimeLeft)


@pytest.mark.timeout(LEFT + LATE + STEP + 10)
def test_a_tool_call_s_search_retried_after_a_late_503_ends_at_its_limit(answering, monkeypatch):
    """A search a tool call waits on, given no limit of its own: the retry
    after a late 503 waits only what is left of the one limit."""
    monkeypatch.setattr(client_mod, "REQUEST_TIMEOUT", LEFT)
    client, seen = answering(LATE)
    client = _tool_call_client(monkeypatch, client)
    start = time.monotonic()
    with pytest.raises(TransportError):
        client.search(index="case-c1-evtx", body={})
    elapsed = time.monotonic() - start
    assert LEFT - STEP <= elapsed <= LEFT + STEP, elapsed
    assert len(seen) == 2, len(seen)


@pytest.mark.timeout(LATE + LEFT + STEP + 10)
def test_a_bulk_retried_after_a_late_503_keeps_its_whole_limit(answering, monkeypatch):
    """The guard: a client made for an ingest is unchanged. A 503 late in a bulk
    is retried with the whole limit again."""
    monkeypatch.setattr(client_mod, "REQUEST_TIMEOUT", LEFT)
    client, seen = answering(LATE)
    client.transport.max_retries = 1
    start = time.monotonic()
    with pytest.raises(ConnectionTimeout):
        client.bulk(body=[{"index": {"_index": "case-c1-evtx"}}, {}])
    assert time.monotonic() - start >= LATE + LEFT - STEP
    assert len(seen) == 2, len(seen)


def test_every_client_the_server_makes_comes_from_one_route():
    """A client made in the server by any other route would send its work
    requests unbounded by the tool call's limit: every get_client or
    OpenSearch call in it lies in one function."""
    made = []
    for top in ast.parse(inspect.getsource(srv)).body:
        for node in ast.walk(top):
            if isinstance(node, ast.Call):
                f = node.func
                name = f.id if isinstance(f, ast.Name) else getattr(f, "attr", "")
                if name in ("get_client", "OpenSearch"):
                    made.append((name, getattr(top, "name", "<module>")))
    assert len({where for _, where in made}) == 1, made
