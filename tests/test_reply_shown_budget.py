"""A reply is measured as it is sent: in the shown form, NOTE included.

show_tool_replies writes each name byte that isn't UTF-8 as \\udcxx and adds
NOTE when that changed the reply. The reply limit measured the raw reply
instead, which raises on such a name, so a query or ingest status naming one
failed; and a page at the limit went out over it by NOTE's bytes.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import MagicMock

import pytest
from mcp.server.fastmcp import FastMCP
from sift_common import NOTE, REPLY_BYTES, show_tool_replies

import opensearch_mcp.server as srv
from opensearch_mcp import ingest_status

BYTE = "a\udcff.db"  # a\xff.db as Python reads it from disk
PLAIN = "a?.db"  # as long as BYTE, as Python counts it
INDEX = "case-0123abcdef01-evtx-0"


def _texts(server, name: str, **args) -> list[str]:
    r = asyncio.run(server.call_tool(name, args))
    return [getattr(c, "text", "") for c in (r[0] if isinstance(r, tuple) else r)]


def _sent(texts: list[str]) -> int:
    return sum(len(t.encode("utf-8")) for t in texts)


def test_a_query_naming_a_byte_returns_with_its_audit_id(tmp_path, monkeypatch):
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(tmp_path / "audit"))
    out = srv._logged_query({"hits": [{"name": BYTE}]}, srv.audit.resolve(), tool="idx_search",
                            params={"query": "x"}, result_summary={})  # fmt: skip
    assert out["hits"] == [{"name": BYTE}]
    assert out.get("audit_id")


def test_ingest_status_with_a_run_id_naming_a_byte_is_sent(monkeypatch):
    runs = [{"case_id": "c1", "status": "running", "run_id": rid, "log_file": f"/logs/{rid}.log",
             "totals": {}} for rid in ("r1", "r\udcff2")]  # fmt: skip
    monkeypatch.setattr(ingest_status, "read_active_ingests", lambda: runs)
    texts = _texts(srv.server, "idx_ingest_status", case_id="c1")
    ids = [s["run_id"] for s in json.loads(texts[0])["ingests"]]
    assert ids == ["r1", "r\\udcff2"]
    assert texts[1:] == [NOTE]


@pytest.mark.parametrize("name", ["a.db", BYTE], ids=["ascii", "byte"])
def test_the_reply_measure_is_the_reply_as_sent(name):
    reply = {"hits": [{"name": name, "n": i} for i in range(3)], "total": 3}
    one = FastMCP("one")

    @one.tool()
    def answer() -> dict:
        return reply

    show_tool_replies(one)
    assert srv._reply_bytes(reply) == _sent(_texts(one, "answer"))


def _search(monkeypatch, name: str, n: int) -> tuple[dict, list[str]]:
    c = MagicMock()
    c.cat.indices.return_value = [{"index": INDEX, "status": "open"}]
    hits = [
        {"_id": f"d{i}", "_index": INDEX, "_source": {"file": {"name": name}, "pad": "x" * 300}}
        for i in range(n)
    ]
    c.search.return_value = {"hits": {"total": {"value": n}, "hits": hits}}
    monkeypatch.setattr(srv, "_get_os", lambda: c)
    monkeypatch.setattr(srv, "_get_active_case", lambda: None)
    monkeypatch.setattr(srv, "_add_field_hint", lambda *a, **k: None)
    monkeypatch.setattr(srv, "_annotate_hosts", lambda *a, **k: None)
    texts = _texts(srv.server, "idx_search", query="*", index=INDEX, limit=200)
    return json.loads(texts[0]), texts


def test_a_page_that_fits_only_raw_is_paged_to_fit_as_sent(monkeypatch):
    lo, hi = 1, 200  # the most hits whose plain reply is sent whole
    while lo < hi:
        mid = (lo + hi + 1) // 2
        r, _ = _search(monkeypatch, PLAIN, mid)
        lo, hi = (
            (mid, hi) if len(r["results"]) == mid and "next_offset" not in r else (lo, mid - 1)
        )
    plain, texts = _search(monkeypatch, PLAIN, lo)
    assert 1 < lo < 200 and _sent(texts) <= REPLY_BYTES
    shown, texts = _search(monkeypatch, BYTE, lo)
    assert _sent(texts) <= REPLY_BYTES
    assert len(shown["results"]) < lo and shown["next_offset"] == len(shown["results"])
    assert texts[1:] == [NOTE]
    assert shown["results"][0]["file"]["name"] == "a\\udcff.db"
