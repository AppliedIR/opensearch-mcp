"""The note on values stamped SUSPICIOUS with no searchable value names both causes, each with its
own route, and the length it states is the one every mapping of triage.value ignores above: read
from the source, so the two can't drift. No cluster."""

from __future__ import annotations

import json
import re
from pathlib import Path

from test_case_summary_advice_no_syntax import SYNTAX

from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote as tr

SRC = Path(tr.__file__).parent
PUT = re.compile(r'"triage\.value": \{"type": "keyword", "ignore_above": (\d+)\}')


def stated() -> int | None:
    got = re.findall(r"longer than ([\d,]+) characters", srv._UNVALUED_ADVICE)
    return int(got[0].replace(",", "")) if len(got) == 1 else None


def mapped(node):
    """Each mapping of triage.value in a template's JSON, wherever it sits."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "triage.value" and isinstance(value, dict) and "type" in value:
                yield value
            else:
                yield from mapped(value)
    elif isinstance(node, list):
        for value in node:
            yield from mapped(value)


def test_the_note_names_both_causes_each_with_its_own_route():
    text = srv._UNVALUED_ADVICE
    assert text.count("longer than") == 1, text  # the second cause, once
    unjudged, too_long = text.split("longer than")
    assert "idx_enrich_triage" in unjudged and "idx_get_event" not in unjudged, text
    assert "idx_get_event" in too_long and "idx_enrich_triage" not in too_long, text  # no re-run
    assert "not absent" in text and "idx_search" not in text, text  # not the unread note
    assert not SYNTAX.search(text), text


def test_the_too_long_cause_names_no_step_that_needs_an_id_it_does_not_give():
    """idx_get_event reads a record by its id: the note says a search finds nothing, and how
    the records are found first, so the AI is never sent to a call it can't make."""
    too_long = srv._UNVALUED_ADVICE.partition("longer than")[2]
    assert "a search for it finds nothing" in too_long, too_long
    assert "found another way" in too_long, too_long
    assert all(w in too_long for w in ("host", "time", "a shorter field")), too_long
    assert "in the indices named" in too_long, too_long
    # idx_get_event cuts a value this long unless asked for that field: the note says so
    assert all(w in too_long for w in ("triage.value", "field", "whole")), too_long
    assert not SYNTAX.search(too_long), too_long


def test_the_length_the_note_states_is_the_one_every_mapping_ignores_above():
    put = PUT.findall((SRC / "triage_remote.py").read_text())
    found = {"triage_remote.py": [int(n) for n in put]}
    for path in sorted((SRC / "mappings").glob("*.json")):
        got = [m.get("ignore_above") for m in mapped(json.loads(path.read_text()))]
        if got:
            found[path.name] = got
    wanted = {"triage_remote.py", "csv_template.json", "evtx_ecs_template.json",
              "tasks_template.json", "vol3_template.json"}  # fmt: skip
    assert wanted <= set(found) and all(found.values()), found  # never a vacuous check
    assert {n for ns in found.values() for n in ns} == {stated()}, (found, stated())
