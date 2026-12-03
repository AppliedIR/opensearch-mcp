"""A template file that can't be read costs a query only its stale-date hint.

A query naming an EZ date field gets a hint for each index of its scope that
maps a date field without the format its own (governing) template declares,
and the template's file is read to know that. The pattern table decides
which template governs an index, so a file that is missing or doesn't parse
refuses its own indices and no others: here it leaves out of the hint only
the indices it governs, and the query's answer, already built, is never lost
to it. The csv template's file, read to know the EZ date fields, gives no
hint at all when it can't be read. The ingest's check says it couldn't check
an index whose template can't be read. The templates are the shipped files,
copied, with one removed or broken.
"""

from __future__ import annotations

import shutil
from unittest.mock import MagicMock

import pytest
from test_ez_date_followons import OLD, QUERIES, STALE

import opensearch_mcp.server as srv
from opensearch_mcp import mappings as mp

TRANSCRIPTS = "case-0650c0ffee02-transcripts-0"
BREAKS = {"missing": lambda f: f.unlink(), "unparsable": lambda f: f.write_text("{")}


@pytest.fixture
def case(monkeypatch, tmp_path):
    """An mft index made before 0.6.5 (its EZ dates mapped without the format)
    and a transcript index beside it, the client answering every query with
    nothing; the templates are read from a copy of the shipped files, which is
    returned for a row to break."""
    files = tmp_path / "mappings"
    shutil.copytree(mp._MAPPINGS_DIR, files, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    monkeypatch.setattr(mp, "_MAPPINGS_DIR", files)
    monkeypatch.setattr(mp, "_EVTX_TEMPLATE_FILE", files / mp._EVTX_TEMPLATE_FILE.name)
    maps = {
        OLD: {"Created0x10": {"type": "date", "ignore_malformed": True}},
        TRANSCRIPTS: {"event.start": {"type": "date"}},
    }
    c = MagicMock()
    c.indices.get_mapping.side_effect = lambda index=None, **k: {
        i: {"mappings": {"properties": p}} for i, p in maps.items()
        if index in (i, "case-*")}  # fmt: skip
    c.search.return_value = {"hits": {"total": {"value": 0}, "hits": []},
                             "aggregations": {"timeline": {"buckets": []}}}  # fmt: skip
    monkeypatch.setattr(srv, "_get_os", lambda: c)
    monkeypatch.setattr(srv.audit, "log", lambda **kw: "aid-1")
    return files


@pytest.mark.parametrize("broken", sorted(BREAKS))
@pytest.mark.parametrize("tool", sorted(QUERIES))
def test_another_index_template_unreadable_keeps_the_answer_and_the_hint(case, tool, broken):
    assert mp.governing_template(TRANSCRIPTS) == "vhir-transcripts"
    BREAKS[broken](case / "transcripts_template.json")
    r = QUERIES[tool]("case-*")
    assert "error" not in r, r
    assert r["hint"].startswith(STALE), r  # the index the broken file doesn't govern
    assert TRANSCRIPTS not in r["hint"]


@pytest.mark.parametrize("broken", sorted(BREAKS))
@pytest.mark.parametrize("tool", sorted(QUERIES))
def test_the_csv_template_unreadable_drops_only_the_hint(case, tool, broken):
    BREAKS[broken](case / "csv_template.json")
    r = QUERIES[tool]("case-*")
    assert "error" not in r, r
    assert "has an older date mapping" not in r.get("hint", "")


@pytest.mark.parametrize("broken", sorted(BREAKS))
def test_the_ingest_check_says_it_couldnt_read_the_template(case, broken):
    BREAKS[broken](case / "transcripts_template.json")
    client = srv._get_os()
    why: list = []
    assert mp.stale_date_fields(client, TRANSCRIPTS, why) is None
    assert why[0].startswith("its template file transcripts_template.json can't be read: ")
    assert mp.stale_date_fields(client, OLD) == ["Created0x10"]  # another index's is read
