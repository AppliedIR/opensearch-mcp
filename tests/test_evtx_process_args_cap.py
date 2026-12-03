"""An evtx record with a command-line argument too long to index is kept.

OpenSearch refuses a whole record when one keyword value is longer than
32,766 UTF-8 bytes (an immense term), unless the field's ignore_above leaves
that value out of the index. A process-creation record's CommandLine (Security
4688, Sysmon 1) is the evidence's own text, of any length, and process.args
holds each of its arguments as a keyword. These rows send such a record
through the real evtx parser (its reader stubbed) and the real flush into a
stand-in cluster that applies that rule with the template the install puts
(the shipped file with the machine fields added): a field the template maps by
name takes that mapping, any other winlog.event_data field its first string
rule. The record is stored, its argument kept in process.args and not
indexed. An evtx index made before the cap gets it from the evtx catch-up, and
a task's or transcript's process.executable has the same cap, also given to an
index made before it. Values are synthetic.
"""

from __future__ import annotations

import fnmatch
import json
import logging
from unittest.mock import MagicMock, patch

import pytest
from test_case_index_catch_up import LOGGER, _Cluster, _flat, _install, _made_before
from test_process_args_cap import CAP, IMMENSE, LONG, TASKS, TRANSCRIPTS, _deployed

from opensearch_mcp import bulk, mappings, parse_evtx

EVTX = "case-c1-evtx-h"
PROGRAM = "C:\\Tools\\run.exe"
AUD = "Microsoft-Windows-Security-Auditing"
SYSMON = "Microsoft-Windows-Sysmon"
ARGS = ["process.args", "process.parent.args"]
WHEN = "2024-01-15T10:30:00.123456Z"


def _template() -> dict:
    """The mappings of the evtx template the install puts."""
    body = json.loads(mappings._EVTX_TEMPLATE_FILE.read_text())
    return mappings.with_host_key_fields(body)["template"]["mappings"]


def _mapping_of(tmap: dict, field: str) -> dict:
    """The mapping a string field takes: the template's by name, else the
    first string rule whose path_match takes it, as OpenSearch tries them."""
    if field in tmap["properties"]:
        return tmap["properties"][field]
    for entry in tmap["dynamic_templates"]:
        ((_, rule),) = entry.items()
        if rule.get("match_mapping_type") == "string" and fnmatch.fnmatchcase(
            field, rule["path_match"]
        ):
            return rule["mapping"]
    return {}


def _cluster():
    """`helpers.bulk` as the cluster answers it for an evtx index: a record
    with a keyword value over IMMENSE bytes that its field's ignore_above
    doesn't leave out is refused whole (status 400); any other is stored, each
    keyword value within ignore_above indexed."""
    tmap = _template()
    stored: list[dict] = []
    indexed: list[dict] = []

    def answer(client, actions, **k):
        ok, errors = 0, []
        for a in actions:
            terms: dict[str, list[str]] = {}
            immense = ""
            for field, value in _flat(a["_source"]).items():
                m = _mapping_of(tmap, field)
                if m.get("type") != "keyword":
                    continue
                for v in value if isinstance(value, list) else [value]:
                    if len(str(v)) > m.get("ignore_above", 2**31 - 1):
                        continue  # kept in the record, not indexed
                    if len(str(v).encode()) > IMMENSE:
                        immense = immense or field
                    terms.setdefault(field, []).append(str(v))
            if immense:
                why = (
                    f'Document contains at least one immense term in field="{immense}" '
                    f"(whose UTF8 encoding is longer than the max length {IMMENSE})"
                )
                error = {"type": "illegal_argument_exception", "reason": why}
                item = {"_index": a["_index"], "_id": a["_id"], "status": 400}
                errors.append({a.get("_op_type", "index"): {**item, "error": error}})
                continue
            stored.append(a["_source"])
            indexed.append(terms)
            ok += 1
        return ok, errors

    return stored, indexed, answer


def _record(channel, provider, eid, data):
    """One record as the evtx reader yields it."""
    system = {
        "EventID": eid,
        "Channel": channel,
        "Computer": "WS01.example.test",
        "EventRecordID": 4242,
        "TimeCreated": {"#attributes": {"SystemTime": WHEN}},
        "Provider": {"#attributes": {"Name": provider}},
    }
    data = json.dumps({"Event": {"System": system, "EventData": data}})
    return {"data": data, "event_record_id": 4242, "timestamp": WHEN}


RECORDS = {
    "security-4688": lambda line: _record(
        "Security", AUD, 4688, {"NewProcessName": PROGRAM, "CommandLine": line}
    ),
    "sysmon-1": lambda line: _record(
        f"{SYSMON}/Operational", SYSMON, 1, {"Image": PROGRAM, "CommandLine": line}
    ),
}


def _ingest(monkeypatch, record):
    """The real evtx parse and flush of one record: (stored, skipped, failed)."""
    monkeypatch.setattr(
        parse_evtx,
        "PyEvtxParser",
        lambda path: type("R", (), {"records_json": lambda self: [record]})(),
    )
    return parse_evtx.parse_and_index(
        evtx_path="rig.evtx", client=MagicMock(), index_name=EVTX, source_file="rig.evtx"
    )


# --- a process record with a long argument is stored ----------------------------


@pytest.mark.parametrize("arg", list(LONG.values()), ids=list(LONG))
@pytest.mark.parametrize("kind", list(RECORDS))
def test_a_process_record_with_an_argument_too_long_to_index_is_stored(monkeypatch, kind, arg):
    assert len(arg.encode()) > IMMENSE and len(arg) > CAP
    stored, indexed, answer = _cluster()
    bulk.reset_circuit_breaker()
    with patch.object(bulk.helpers, "bulk", side_effect=answer):
        assert _ingest(monkeypatch, RECORDS[kind](f"{PROGRAM} {arg}")) == (1, 0, 0)
    ((doc,), (terms,)) = stored, indexed
    assert arg in doc["process.args"]  # kept in the record
    assert arg not in terms["process.args"]  # and not indexed
    assert terms["process.args"][0] == PROGRAM  # the program is


@pytest.mark.parametrize("field", ARGS)
def test_the_evtx_args_fields_have_the_event_data_cap(field):
    assert _template()["properties"][field] == {"type": "keyword", "ignore_above": CAP}


@pytest.mark.parametrize("index", [TASKS, TRANSCRIPTS])
def test_a_task_or_transcript_process_executable_has_the_cap(index):
    assert _deployed(index)["process.executable"] == {"type": "keyword", "ignore_above": CAP}


# --- an index made before the cap gets it ----------------------------------------

BEFORE = [({"type": "keyword"}, "none"), ({"type": "keyword", "ignore_above": 256}, "256")]
IDS = ["no-cap", "a-lower-cap"]


def _shipped() -> dict:
    """The mappings of the shipped evtx template, as the catch-up reads it."""
    return json.loads(mappings._EVTX_TEMPLATE_FILE.read_text())["template"]["mappings"]


def _template_field(field: str) -> dict:
    return _shipped()["properties"][field]


def _evtx_made_before(field: str, have: dict) -> dict:
    """An evtx index made by the shipped template, but with `field` mapped as
    `have`: every other field, rule and limit as the template gives them."""
    tmap = _shipped()
    props = {**tmap["properties"], field: have}
    nested = mappings._template_props(list(props), props)
    return {"mappings": {"properties": nested, "dynamic_templates": tmap["dynamic_templates"]}}


@pytest.mark.parametrize(("have", "was"), BEFORE, ids=IDS)
@pytest.mark.parametrize("field", ARGS)
def test_an_evtx_index_made_before_the_cap_gets_it(field, have, was, caplog):
    sent = []
    c = MagicMock()
    c.indices.get_mapping.return_value = {EVTX: _evtx_made_before(field, have)}
    c.indices.put_mapping.side_effect = lambda index, body: sent.append((index, body))
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = mappings.patch_evtx_indices(c)
    capped = {field: {"type": "keyword", "ignore_above": CAP}}
    assert sent == [(EVTX, {"properties": mappings._template_props([field], capped)})]
    assert (result["patched"], result["failed"]) == ({EVTX: [field]}, [])
    assert f"updated {EVTX} {field} ignore_above {was}→{CAP}" in caplog.messages


@pytest.mark.parametrize("field", ARGS)
def test_an_evtx_index_mapped_as_the_template_maps_it_is_sent_nothing(field):
    """The control: the same index with the template's own mapping."""
    c = MagicMock()
    c.indices.get_mapping.return_value = {EVTX: _evtx_made_before(field, _template_field(field))}
    result = mappings.patch_evtx_indices(c)
    assert (c.indices.put_mapping.call_args_list, result["unchanged"]) == ([], [EVTX])


@pytest.mark.parametrize(("have", "was"), BEFORE, ids=IDS)
@pytest.mark.parametrize("index", [TASKS, TRANSCRIPTS])
def test_a_task_or_transcript_index_made_before_the_cap_gets_it(index, have, was, caplog):
    cluster = _Cluster({index: _made_before(index, process__executable=have)})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        _install(cluster)
    capped = {"type": "keyword", "ignore_above": CAP}
    assert cluster.at(index, "process.executable") == capped
    assert f"updated {index} process.executable ignore_above {was}→{CAP}" in caplog.messages
