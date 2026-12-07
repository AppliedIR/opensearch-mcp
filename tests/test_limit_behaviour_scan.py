"""What a scan with triage says when the checked-value field's index listing
got no answer."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from opensearchpy.exceptions import ConnectionTimeout, NotFoundError
from test_hayabusa_outcomes import scan  # noqa: F401 (a fixture)

from opensearch_mcp import triage_remote


@pytest.fixture
def no_gateway_calls(monkeypatch):
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: True)
    monkeypatch.setattr(triage_remote, "call_tool", lambda *a, **k: {"verdict": "EXPECTED"})


def test_a_scan_whose_index_listing_timed_out_says_the_field_was_not_mapped(
    no_gateway_calls,
    scan,  # noqa: F811
    capsys,
):
    """Every artifact's index is absent, so only the mapping step went wrong:
    its listing timed out, and the scan names that step as incomplete."""
    client = MagicMock()
    for op in ("search", "count", "update_by_query"):
        getattr(client, op).side_effect = NotFoundError(
            404, "index_not_found_exception", "no such index"
        )
    client.cat.indices.side_effect = ConnectionTimeout("TIMEOUT", "timed out", None)
    status = scan(triage=True, client=client)
    out = capsys.readouterr().out
    assert "Triage enrichment incomplete" in out, out
    (warning,) = [w for w in status.get("warnings", []) if w.startswith("triage:")]
    assert warning.startswith("triage: enrichment incomplete:"), warning
    assert "_mapped (the checked-value field was not mapped on " in warning, warning
