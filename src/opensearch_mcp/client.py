"""Centralized OpenSearch client factory."""

import http.client
from pathlib import Path

import yaml
from opensearchpy import ConnectionTimeout, OpenSearch, Transport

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


class _Transport(Transport):
    def perform_request(self, method, url, params=None, body=None, timeout=None, **kw):
        params = dict(params or {})
        if not (timeout or params.get("request_timeout")):
            params["request_timeout"] = REQUEST_TIMEOUT if any(w in url for w in _WORK) else 10
        limit = timeout or params["request_timeout"]
        try:
            return super().perform_request(method, url, params, body, timeout, **kw)
        except ConnectionTimeout as e:
            e.limit = limit  # the one in force, for the timeout reply
            raise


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
    )
