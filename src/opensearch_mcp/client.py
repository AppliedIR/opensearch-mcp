"""Centralized OpenSearch client factory."""

import contextlib
import contextvars
import http.client
import socket
import sys
import time
from pathlib import Path

import yaml
from opensearchpy import ConnectionError as Unreachable
from opensearchpy import (
    ConnectionTimeout,
    OpenSearch,
    Transport,
    TransportError,
    Urllib3HttpConnection,
)
from urllib3 import HTTPSConnectionPool, Timeout
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.exceptions import ConnectTimeoutError, LocationParseError, NewConnectionError
from urllib3.util.connection import allowed_gai_family

try:  # urllib3 2 says a failed lookup as its own error; 1.26 as NewConnectionError
    from urllib3.exceptions import NameResolutionError
except ImportError:
    NameResolutionError = None

from opensearch_mcp.paths import vhir_dir

# OpenSearch sends one response header per scroll batch of a by-query request.
# Python refuses a response with more than 100 headers, and opensearch-py then
# silently sends the whole request again: an update_by_query over about 100,000
# documents ran up to four times and reported the last run's counts. Raised for
# every process that talks to OpenSearch, since they all get their client here.
http.client._MAXHEADERS = max(http.client._MAXHEADERS, 100_000)

# Seconds a request that does the work (a search, count, get, write, by-query
# request or task poll) may run; below the gateway's 300 s tool limit. Every
# other request keeps opensearch-py's 10 s, as a call naming its own keeps that.
REQUEST_TIMEOUT = 120
_WORK = "/_search /_count /_doc/ /_mget /_bulk _by_query /_tasks/ /_field_caps".split()

# Seconds opening a connection to the cluster may take, within the request's own limit:
# one limit for every address of the host's name and the TLS handshake together.
CONNECT_TIMEOUT = 10


class TimeLeft(float):
    """A request limit that is what is left of a tool call's time limit, `by` that limit
    (a time.monotonic() value). Its retries share it: none starts past it, and each waits
    only what is left. Any other limit keeps opensearch-py's retries, each with the whole
    limit."""

    def __new__(cls, seconds, by=None):
        left = super().__new__(cls, seconds)
        left.by = by  # the deadline this request was cut to: its timeout near it is the run's
        return left


_one_attempt = contextvars.ContextVar("one_attempt", default=False)

NOT_SENT = "not sent: OpenSearch did not answer an earlier request in this run"


class NotSent(Unreachable):
    """A request a watched run did not send: the cluster left an earlier one unanswered."""

    def __str__(self) -> str:
        return NOT_SENT


class RunWatch:
    """A run that sends nothing more once the cluster leaves a request unanswered: a lost
    or refused connection, or a timeout that isn't the run's own time limit. A timeout is
    that limit only when its own request was cut to it (a TimeLeft `by` it) and came within
    a second of it; so is a connection that deadline kept from opening (time_limit_cut). A
    connection not opened with time left is the cluster not answering. The first is kept in
    `unanswered`."""

    def __init__(self):
        self.unanswered: Exception | None = None

    def saw(self, e: Exception) -> None:
        if cut_by_time_limit(e):
            return  # the request's own deadline stopped it: the run's time limit
        by = getattr(getattr(e, "limit", None), "by", None)  # the deadline it was cut to
        if isinstance(e, ConnectionTimeout) and by is not None and time.monotonic() >= by - 1:
            return  # the run's own time limit, not a cluster that didn't answer
        self.unanswered = self.unanswered or e


_watch: contextvars.ContextVar = contextvars.ContextVar("run_watch", default=None)


@contextlib.contextmanager
def watch_run():
    """The requests sent in this block, on any client, as one RunWatch. Each is sent once,
    never retried: a lost connection is unanswered even when a retry would be answered, and
    a request whose answer was lost, a write above all, is never sent again."""
    run = RunWatch()
    token = _watch.set(run)
    try:
        yield run
    finally:
        _watch.reset(token)


def _stopped(e) -> bool:
    """A timeout, or a connection not opened in the time it was given: what a time limit
    can end. A connection refused or a name not found (urllib3's NewConnectionError, which
    subclasses ConnectTimeoutError) is the host's answer."""
    if isinstance(e, ConnectionTimeout):
        return True
    info = e.args[2] if isinstance(e, Unreachable) and len(e.args) > 2 else None
    return isinstance(info, ConnectTimeoutError) and not isinstance(info, NewConnectionError)


def cut_by_time_limit(e: BaseException) -> bool:
    """A request error the client marked as the time limit's cut: the deadline the request
    was cut to (a TimeLeft's `by`) ended it, as a timeout or as a connection not opened in
    the time left. It can be tried again on the next call."""
    return getattr(e, "time_limit_cut", False) is True


def stopped_by_time_limit(e: BaseException, deadline: float | None) -> bool:
    """Whether a failed request that kept to `deadline` (a time.monotonic() value) was
    the time limit's stop rather than an error: the client marked it as the deadline's
    cut, or it failed once the deadline had passed. No deadline: never. The listing and
    page reads decide a failure this way; writes, by-query rules, the mappings install
    and the probes keep the cluster's status answer: only the client's mark is a cut."""
    return deadline is not None and (cut_by_time_limit(e) or time.monotonic() >= deadline)


def _retries(transport) -> int:
    """The retries a request may make: none in a watched run (watch_run), else the client's."""
    return 0 if _watch.get() is not None else transport._max_retries


class _Transport(Transport):
    max_retries = property(  # none inside a TimeLeft request (it retries itself) or a run
        lambda self: 0 if _one_attempt.get() else _retries(self),
        lambda self, n: setattr(self, "_max_retries", n),
    )

    # A tool call's client (the server's): a work request it sends is given its
    # limit as a TimeLeft, so its retries share it and end inside the tool
    # call's. Any other client's (an ingest's) each keep the whole limit.
    tool_call = False

    def perform_request(self, method, url, params=None, body=None, timeout=None, **kw):
        run = _watch.get()
        if run is not None and run.unanswered is not None:
            raise NotSent("N/A", NOT_SENT, run.unanswered)  # nothing more to a silent cluster
        params = dict(params or {})
        if timeout:  # handed on as the public request_timeout, never as a positional
            params["request_timeout"] = timeout
        work = any(w in url for w in _WORK)
        if not params.get("request_timeout"):
            params["request_timeout"] = REQUEST_TIMEOUT if work else 10
        limit = params["request_timeout"]
        try:
            if self.tool_call and work and not isinstance(limit, TimeLeft):
                return self._within(TimeLeft(limit), method, url, params, body, **kw)
            if isinstance(limit, TimeLeft):
                return self._within(limit, method, url, params, body, **kw)
            return super().perform_request(method, url, params=params, body=body, **kw)
        except ConnectionTimeout as e:
            e.limit = limit  # the one in force, for the timeout reply
            if run is not None:
                run.saw(e)
            raise
        except Unreachable as e:  # a lost or refused connection
            if run is not None:
                run.saw(e)
            raise

    def _within(self, limit, method, url, params, body, **kw):
        """One attempt at a time, each with what is left of `limit`, retried as
        opensearch-py retries, as many times (none in a watched run), while a second of it
        is left. Each attempt's limit goes in params as request_timeout, the client's public
        parameter, not as a positional transport argument (not public, not in every release).
        With under a second of the deadline it was cut to (its `by`) left, a timeout or a
        connection not opened in time is marked time_limit_cut, on any attempt, the last
        too: the deadline ended it, so it can be tried again. Its own limit ending with the
        deadline further off is not that. A refusal or a status error is never marked.
        Marking changes no retry."""
        params.pop("request_timeout", None)
        end = time.monotonic() + limit
        by = getattr(limit, "by", None)  # the deadline it was cut to: what a mark keys on
        token = _one_attempt.set(True)
        try:
            for tries_left in range(_retries(self), -1, -1):
                left = end - time.monotonic()
                try:
                    attempt = {**params, "request_timeout": TimeLeft(left, by)}
                    return super().perform_request(method, url, params=attempt, body=body, **kw)
                except TransportError as e:
                    if isinstance(e, ConnectionTimeout):
                        retry = self.retry_on_timeout
                    else:
                        retry = isinstance(e, Unreachable) or e.status_code in self.retry_on_status
                    short = end - time.monotonic() < 1  # under a second of the limit left
                    if by is not None and by - time.monotonic() < 1 and _stopped(e):
                        e.time_limit_cut = True
                    if not retry or not tries_left or short:
                        raise
        finally:
            _one_attempt.reset(token)


# The monotonic time the request attempt being sent on this thread must end by: set by
# _Connection.perform_request around its one urllib3 call, None outside it.
_attempt_end: contextvars.ContextVar = contextvars.ContextVar("attempt_end", default=None)

# A socket timeout of 0 makes the socket non-blocking: with nothing left, this one ends a step.
_NOTHING_LEFT = 0.001


def _attempt_left() -> float | None:
    """What is left of the request attempt being sent on this thread; None outside one."""
    end = _attempt_end.get()
    return None if end is None else max(end - time.monotonic(), _NOTHING_LEFT)


class _ConnectsWithin:
    """Inside a request attempt (_attempt_end), CONNECT_TIMEOUT limits only establishing
    the connection: the TCP connect and, for HTTPS, the TLS handshake. It is one limit,
    within the attempt's, from the first address tried to the end of the handshake: each
    address, and the handshake, gets only what is left of it. Once established, sending
    the body has what is left of the attempt's limit, on a new connection or one used
    again; urllib3 then gives the reply what is left (its Timeout total). A connection not
    established in time, TCP or TLS, is a host that is unreachable: urllib3's
    ConnectTimeoutError, which opensearch-py raises as its ConnectionError and retries,
    never a reply that came late, since no request was sent. Outside an attempt (urllib3
    called directly) the connection is urllib3's own, with the Timeout it is given."""

    def connect(self):
        left = _attempt_left()
        if left is None:
            return super().connect()
        whole = self.timeout
        self.timeout = min(CONNECT_TIMEOUT, left)  # read now: the limit in force
        try:
            super().connect()
        except socket.timeout as e:  # the TLS handshake: a TCP connect raises its own
            raise ConnectTimeoutError(
                self, f"Connection to {self.host} timed out. (connect timeout={self.timeout})"
            ) from e
        finally:
            self.timeout = whole
        self.sock.settimeout(_attempt_left())  # a send started in http.client has this

    def request(self, *args, **kw):
        left = _attempt_left()
        if left is not None:
            self.timeout = left  # urllib3 gives the socket this for the send
        return super().request(*args, **kw)

    def _new_conn(self):
        """Each address in turn, tried as urllib3's create_connection tries it,
        but given only what is left of the one limit; the socket returned keeps
        what is then left, for the TLS handshake. Past the limit, no address is
        tried: the host is unreachable. The name is looked up once: a lookup
        that fails raises what urllib3 raises for it, and is never retried."""
        if _attempt_end.get() is None:
            return super()._new_conn()
        limit = self.timeout
        host = self._dns_host
        if host.startswith("["):
            host = host.strip("[]")
        try:
            host.encode("idna")
        except UnicodeError:
            raise LocationParseError(f"'{host}', label empty or too long") from None
        try:
            found = socket.getaddrinfo(host, self.port, allowed_gai_family(), socket.SOCK_STREAM)
        except socket.gaierror as e:
            if NameResolutionError is not None:
                raise NameResolutionError(self.host, self, e) from e
            raise NewConnectionError(self, f"Failed to establish a new connection: {e}") from e
        except OSError as e:
            raise NewConnectionError(self, f"Failed to establish a new connection: {e}") from e
        end = time.monotonic() + limit
        failed = None
        for family, kind, proto, _, address in found:
            left = end - time.monotonic()
            if left <= 0:
                failed = None
                break
            sock = None
            try:
                sock = socket.socket(family, kind, proto)
                for option in self.socket_options or ():
                    sock.setsockopt(*option)
                sock.settimeout(left)
                if self.source_address:
                    sock.bind(self.source_address)
                sock.connect(address)
                left = end - time.monotonic()
                if left <= 0:
                    raise socket.timeout("connected after the limit")
            except OSError as e:
                if sock is not None:
                    sock.close()
                failed = e
                continue
            sock.settimeout(left)  # the TLS handshake has what is left
            sys.audit("http.client.connect", self, self.host, self.port)
            return sock
        if found and (failed is None or isinstance(failed, socket.timeout)):
            raise ConnectTimeoutError(
                self, f"Connection to {self.host} timed out. (connect timeout={limit})"
            ) from failed
        raise NewConnectionError(
            self, f"Failed to establish a new connection: {failed or 'no address found'}"
        ) from failed


class _HTTP(_ConnectsWithin, HTTPConnection):
    pass


class _HTTPS(_ConnectsWithin, HTTPSConnection):
    pass


class _Connection(Urllib3HttpConnection):
    """The connection the client sends through. A request's limit is the whole of each
    attempt, handed to urllib3 as its public Timeout `total`, and kept for the attempt
    (_attempt_end) on this thread while urllib3 sends it: opening the connection may take
    CONNECT_TIMEOUT of it at most, sending the body and waiting for the answer get what is
    left, so none runs past the limit (a TimeLeft's deadline). A connection not opened in
    time, TCP or TLS, is a lost connection: the cluster isn't answering (RunWatch). Each
    pool opensearch-py makes, at the start or after a close, connects through
    _ConnectsWithin."""

    @property
    def pool(self):
        return self.__dict__.get("_connects_within_pool")

    @pool.setter
    def pool(self, pool):
        if pool is not None:
            pool.ConnectionCls = _HTTPS if isinstance(pool, HTTPSConnectionPool) else _HTTP
        self.__dict__["_connects_within_pool"] = pool

    def perform_request(self, method, url, params=None, body=None, timeout=None, **kw):
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool):
            return super().perform_request(
                method, url, params=params, body=body, timeout=timeout, **kw
            )
        connect = min(CONNECT_TIMEOUT, timeout)
        token = _attempt_end.set(time.monotonic() + timeout)
        try:
            return super().perform_request(
                method,
                url,
                params=params,
                body=body,
                timeout=Timeout(total=timeout, connect=connect, read=timeout),
                **kw,
            )
        finally:
            _attempt_end.reset(token)


def get_client(config_path: Path | None = None) -> OpenSearch:
    """Create OpenSearch client from ~/.vhir/opensearch.yaml."""
    path = config_path or (vhir_dir() / "opensearch.yaml")
    if not path.exists():
        raise FileNotFoundError(
            f"OpenSearch config not found: {path}\n"
            "Run scripts/setup-opensearch.sh (in opensearch-mcp) first."
        )
    config = yaml.safe_load(path.read_text()) or {}
    host_url = config.get("host", "https://localhost:9200")
    user = config.get("user")
    password = config.get("password")
    if not user or not password:
        raise ValueError(
            f"OpenSearch config missing 'user' or 'password': {path}\n"
            "Re-run scripts/setup-opensearch.sh (in opensearch-mcp) to regenerate it."
        )
    return OpenSearch(
        hosts=[host_url],
        http_auth=(user, password),
        use_ssl=host_url.startswith("https"),
        verify_certs=config.get("verify_certs", False),
        ssl_assert_hostname=False,
        ssl_show_warn=False,
        transport_class=_Transport,
        connection_class=_Connection,
    )
