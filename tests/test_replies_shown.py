"""opensearch-mcp replies, and a query's saved response, holding a name whose
bytes aren't UTF-8.

idx_ingest_status and idx_search failed to send a reply naming such a file,
and a query's response.json was written as UTF-8, which can't hold it, so the
query raised after its search ran. Now each reply goes out with the name shown
as the text \\udcxx, the form the evtx parser already stores, with one line
saying what that means, and response.json holds the reply as it was shown.
"""

from __future__ import annotations

import asyncio
import json
import os
from unittest.mock import MagicMock

import pytest

import opensearch_mcp.server as srv
from opensearch_mcp import ingest_status

BYTE = "a\udcff.db"  # a\xff.db as Python reads it from disk
SHOWN = "a\\udcff.db"
NOTE = (
    "A name shown with \\udcxx holds bytes that aren't UTF-8. Tools can't take it"
    " back as a name: work on its folder, or ask the examiner for a working copy"
    " under a readable name."
)
INDEX = "case-0123abcdef01-evtx-0"


def _reply(name: str, **args) -> list[str]:
    r = asyncio.run(srv.server.call_tool(name, args))
    return [getattr(c, "text", "") for c in (r[0] if isinstance(r, tuple) else r)]


def _leaves(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _leaves(v)
    elif isinstance(value, list):
        for v in value:
            yield from _leaves(v)


def _strings(texts: list[str]) -> list[str]:
    out = list(texts)
    for t in texts:
        try:
            out.extend(_leaves(json.loads(t)))
        except ValueError:
            pass
    return out


def _noted(texts: list[str]) -> int:
    return sum(t.count(NOTE) for t in texts) or sum(s.count(NOTE) for s in _strings(texts))


@pytest.mark.parametrize("name, shown", [("a.log", "a.log"), ("a\udcff.log", "a\\udcff.log")],
                         ids=["ascii", "byte"])  # fmt: skip
def test_ingest_status_naming_a_byte_is_sent(monkeypatch, name, shown):
    run = {"case_id": "c1", "status": "running", "run_id": "r1",
           "log_file": "/logs/" + name, "totals": {}}  # fmt: skip
    monkeypatch.setattr(ingest_status, "read_active_ingests", lambda: [run])
    texts = _reply("idx_ingest_status", case_id="c1")
    assert any(("/logs/" + shown) in s for s in _strings(texts))
    assert _noted(texts) == (name != "a.log")


@pytest.mark.parametrize(
    "name",
    [os.fsdecode(b"a\xff.db"), json.loads('"a\\udcff.db"')],
    ids=["from-a-name", "from-stored-json"],
)
def test_a_saved_response_is_the_reply_as_shown(tmp_path, monkeypatch, name):
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(tmp_path / "audit"))
    entry = {"tool": "idx_search", "params": {"query": "x"}, "result_summary": {}}
    out = srv._logged_query({"hits": [{"name": name}]}, srv.audit.resolve(), **entry)
    (saved,) = (tmp_path / "extractions").glob("*/response.json")
    data = json.loads(saved.read_bytes().decode("utf-8"))  # strict: what the AI was given
    assert data["hits"] == [{"name": SHOWN}]
    assert data["audit_id"] == out["audit_id"]


def test_a_search_hit_naming_a_byte_is_sent(monkeypatch):
    c = MagicMock()
    c.cat.indices.return_value = [{"index": INDEX, "status": "open"}]
    hit = {"_id": "d1", "_index": INDEX, "_source": {"file": {"name": BYTE}}}
    c.search.return_value = {"hits": {"total": {"value": 1}, "hits": [hit]}}
    monkeypatch.setattr(srv, "_get_os", lambda: c)
    monkeypatch.setattr(srv, "_get_active_case", lambda: None)
    monkeypatch.setattr(srv, "_add_field_hint", lambda *a, **k: None)
    monkeypatch.setattr(srv, "_annotate_hosts", lambda *a, **k: None)
    texts = _reply("idx_search", query="*", index=INDEX)
    assert SHOWN in _strings(texts)
    assert _noted(texts) == 1
