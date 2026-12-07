"""A request's body is sent within what is left of its limit, on every path.

Once connected, sending the body has what is left of the request's limit,
not the connection's own: the client gives the connection that for each
attempt it sends. These pin it where it could slip: a request sent from a
worker thread (the ingest's bulk helper run in a thread pool), a kept-alive
connection that is used again and so isn't connected again, and a request
sent straight to urllib3's pool, past the client, which keeps urllib3's own
bound, right after a client request that failed. Each host listens on
loopback only and reads no body; the connect limit is scaled down.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
import urllib3
from opensearchpy import TransportError, helpers
from test_request_time_limit import STEP

import opensearch_mcp.client as client_mod

CONNECT_SCALED = 2  # the connect limit, scaled down
LIMIT = 8  # the request's limit: well past the connect limit
BULK = 16 << 20  # bytes: past what the two sockets' buffers hold, so the send blocks
KEPT = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"


def _headers(conn) -> None:
    data = b""
    while b"\r\n\r\n" not in data and (got := conn.recv(4096)):
        data += got


@pytest.fixture
def body_stall(tmp_path, monkeypatch):
    """A host that answers the first `answered` requests on a connection and keeps
    it open, then takes the next request's headers and reads none of its body.
    Yields start(answered) -> (client, connections taken)."""
    monkeypatch.setattr(client_mod, "CONNECT_TIMEOUT", CONNECT_SCALED)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # its window fills soon
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    taken = []

    def serve(answered):
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            taken.append(conn)
            with contextlib.suppress(OSError):
                for _ in range(answered):
                    _headers(conn)  # a request with no body
                    conn.sendall(KEPT)
                _headers(conn)  # then nothing more is read

    def start(answered=0):
        threading.Thread(target=serve, args=(answered,), daemon=True).start()
        cfg = tmp_path / "opensearch.yaml"
        cfg.write_text(
            f"host: http://127.0.0.1:{listener.getsockname()[1]}\nuser: u\npassword: p\n"
        )
        client = client_mod.get_client(cfg)
        client.transport.max_retries = 0  # one attempt: a send that failed isn't sent again
        return client, taken

    yield start
    listener.close()
    for conn in taken:
        conn.close()


def _actions():
    doc = {"x": "a" * 1000}
    return [{"_index": "case-c1-evtx", "_source": doc} for _ in range(BULK // 1000)]


@pytest.mark.timeout(LIMIT + STEP + 20)
def test_a_bulk_sent_from_a_worker_thread_is_sent_within_its_limit(body_stall):
    """The ingest's bulk helper, run in a thread pool: its body has what is left
    of the request's limit, set and read on that thread, and no more."""
    client, taken = body_stall()

    def send():
        helpers.bulk(client, _actions(), chunk_size=BULK, max_chunk_bytes=2 * BULK,
                     request_timeout=LIMIT)  # fmt: skip

    start = time.monotonic()
    with ThreadPoolExecutor(1) as pool, pytest.raises(TransportError):
        pool.submit(send).result()
    elapsed = time.monotonic() - start
    assert LIMIT - STEP <= elapsed <= LIMIT + STEP, elapsed
    assert len(taken) == 1


@pytest.mark.timeout(LIMIT + STEP + 20)
def test_a_kept_alive_connection_used_again_sends_within_the_requests_limit(body_stall):
    """A connection used again isn't connected again: its body still has what is
    left of the request's limit, not the connect limit and not unbounded."""
    client, taken = body_stall(answered=1)
    assert client.info() == {}
    start = time.monotonic()
    with pytest.raises(TransportError):
        client.bulk(body=b"x" * BULK, index="case-c1-evtx", request_timeout=LIMIT)
    elapsed = time.monotonic() - start
    assert LIMIT - STEP <= elapsed <= LIMIT + STEP, elapsed
    assert len(taken) == 1  # the same connection, used again


def _refused_port():
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    return port


@pytest.mark.timeout(CONNECT_SCALED + STEP + 10)
def test_a_send_past_the_client_keeps_urllib3s_bound_after_a_failed_request(body_stall, tmp_path):
    """A request sent straight to urllib3's pool, past the client, right after a
    client request on this thread that failed: nothing of that request's limit
    is left over, and the send keeps urllib3's own bound, the Timeout's connect
    value. Never unbounded."""
    cfg = tmp_path / "refused.yaml"
    cfg.write_text(f"host: http://127.0.0.1:{_refused_port()}\nuser: u\npassword: p\n")
    refused = client_mod.get_client(cfg)
    refused.transport.max_retries = 0
    with pytest.raises(TransportError):
        refused.search(index="i", body={}, request_timeout=600)
    client, taken = body_stall()
    pool = client.transport.get_connection().pool
    start = time.monotonic()
    with pytest.raises((urllib3.exceptions.HTTPError, OSError)):
        pool.urlopen("POST", "/_bulk", body=b"x" * BULK, retries=False,
                     timeout=urllib3.Timeout(connect=CONNECT_SCALED, read=LIMIT))  # fmt: skip
    elapsed = time.monotonic() - start
    assert elapsed <= CONNECT_SCALED + STEP, elapsed
    assert len(taken) == 1
