"""Centralized OpenSearch client factory."""

import http.client
from pathlib import Path

import yaml
from opensearchpy import OpenSearch

from opensearch_mcp.paths import vhir_dir

# OpenSearch sends one response header per scroll batch of a by-query request.
# Python refuses a response with more than 100 headers, and opensearch-py then
# silently sends the whole request again: an update_by_query over about 100,000
# documents ran up to four times and reported the last run's counts. Raised for
# every process that talks to OpenSearch, since they all get their client here.
http.client._MAXHEADERS = max(http.client._MAXHEADERS, 100_000)

# Seconds any one request may run before the client gives up on it: the only
# owner, read by the timeout reply too. Below the gateway's 300 s tool limit.
REQUEST_TIMEOUT = 120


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
        timeout=REQUEST_TIMEOUT,
    )
