"""Where the leads' words send the AI for what they leave out: idx_search, named in words, never a
query to type, and the Hayabusa levels the words name are the levels the leads' rules count. Stub
client; values are synthetic."""

from __future__ import annotations

import re

from test_case_summary_advice_no_syntax import SYNTAX
from test_partial_shard_answers import run  # noqa: F401 (a fixture)
from test_reply_fits import _mixed_cluster

import opensearch_mcp.server as srv

# The words for each set of levels the leads' rules count: changing either alone fails the row
LEVEL_WORDS = {("emer", "crit", "critical", "high"): "high and above"}
HAYABUSA = "idx_search over the case's Hayabusa indices finds the alerts of level {}"
TRIAGE = "idx_search finds the records triage judged SUSPICIOUS"


def test_each_route_names_the_levels_the_leads_count_in_words():
    levels = re.fullmatch(r"Level:\((.+)\)", srv._HAYABUSA_TOP_QUERY)[1].split(" OR ")
    words = HAYABUSA.format(LEVEL_WORDS[tuple(levels)])
    routes = {
        "the rules advice": srv._LEADS_ADVICE["rules"],
        "the uncounted alerts note": srv._DETECTIONS_ADVICE,
        "the left-out note without fields": srv._LEADS_ELSEWHERE[False],
    }
    for name, text in routes.items():
        assert words in text and "idx_list_detections" not in text, (name, text)
        assert not SYNTAX.search(text), (name, text)


def test_the_left_out_note_without_fields_names_both_routes(run, monkeypatch):  # noqa: F811
    from opensearch_mcp import case_scope

    monkeypatch.setattr(case_scope, "case_read_scope", lambda *a, **k: "case-acac00000001-*")
    monkeypatch.setattr(srv, "_case_leads", lambda *a, **k: None)  # some leads, none fit
    reply = run(_mixed_cluster({"type00": "a"}), "idx_case_summary", case="acme")
    note = reply["leads_note"]
    assert "left out" in note and "include_fields" not in note, note
    assert HAYABUSA.format("high and above") in note and TRIAGE in note, note
    assert "idx_list_detections" not in note and not SYNTAX.search(note), note
