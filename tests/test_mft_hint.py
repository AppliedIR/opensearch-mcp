"""The MFT hint says where its patterns are and carries no query clause.

Its clauses once used field forms one MFT ingest path lacked, so they matched
nothing there; the patterns now come from suggest_tools, which the hint names.
A text guard.
"""

import re

from opensearch_mcp import server


def mft_hint(monkeypatch) -> str:
    monkeypatch.setattr(server, "_hints_delivered", set())
    resp: dict = {}
    server._add_investigation_hints(resp, {"mft": {}}, "case")
    return next(h for h in resp["investigation_hints"] if h.startswith("MFT indexed"))


def flag_clauses(hint: str) -> list[str]:
    return re.findall(r"\S+:(?:True|False)", hint)


def test_the_mft_hint_carries_no_query_clause(monkeypatch):
    hint = mft_hint(monkeypatch)
    assert ".keyword" not in hint and flag_clauses(hint) == []


def test_the_mft_hint_names_where_its_patterns_and_fields_are(monkeypatch):
    assert mft_hint(monkeypatch) == (
        "MFT indexed: timestomped, deleted and alternate-stream files. suggest_tools for "
        "mft gives its patterns; idx_case_summary with include_fields, its fields."
    )
