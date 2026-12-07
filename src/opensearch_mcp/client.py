"""Centralized OpenSearch client factory."""

import contextlib
import contextvars
import http.client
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
from urllib3 import Timeout
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError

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

# Seconds opening a connection to the cluster may take, within the request's own limit.
# Named limit: a host name with several addresses may take up to 10 s per address.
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


def _retries(transport) -> int:
    """The retries a request may make: none in a watched run (watch_run), else the client's."""
    return 0 if _watch.get() is not None else transport._max_retries


class _Transport(Transport):
    max_retries = property(  # none inside a TimeLeft request (it retries itself) or a run
        lambda self: 0 if _one_attempt.get() else _retries(self),
        lambda self, n: setattr(self, "_max_retries", n),
    )

    def perform_request(self, method, url, params=None, body=None, timeout=None, **kw):
        run = _watch.get()
        if run is not None and run.unanswered is not None:
            raise NotSent("N/A", NOT_SENT, run.unanswered)  # nothing more to a silent cluster
        params = dict(params or {})
        if timeout:  # handed on as the public request_timeout, never as a positional
            params["request_timeout"] = timeout
        if not params.get("request_timeout"):
            params["request_timeout"] = REQUEST_TIMEOUT if any(w in url for w in _WORK) else 10
        limit = params["request_timeout"]
        try:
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
                    attempt = {**params, "request_timeout": left}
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


class _Connection(Urllib3HttpConnection):
    """The connection the client sends through. A request's limit is the whole of each
    attempt, handed to urllib3 as its public Timeout `total`: opening the connection may
    take CONNECT_TIMEOUT of it at most, and the wait for the answer gets what is left, so
    neither runs past the limit (a TimeLeft's deadline). A connection not opened in time
    is a lost connection: the cluster isn't answering (RunWatch)."""

    def perform_request(self, method, url, params=None, body=None, timeout=None, **kw):
        if isinstance(timeout, (int, float)) and not isinstance(timeout, bool):
            # Named limit: a stalled TLS handshake ends as a late reply, not a lost connection.
            connect = min(CONNECT_TIMEOUT, timeout)
            timeout = Timeout(total=timeout, connect=connect, read=timeout)
        return super().perform_request(
            method, url, params=params, body=body, timeout=timeout, **kw
        )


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
