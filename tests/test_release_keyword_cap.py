"""A keyword field this release added has the cap, so a long value keeps its record.

OpenSearch refuses a whole record when one keyword value is longer than
32,766 UTF-8 bytes (an immense term), unless the field's ignore_above leaves
that value out of the index. Every keyword field the templates declare for the
first time in this release is evidence's own text or derived from it, so each
gets the event-data cap: 8,191 characters, at most 4 bytes each, never
immense. A Sysmon registry record whose Details is too long to index goes
through the real evtx parser (its reader stubbed) and the real flush into a
stand-in cluster that applies that rule with the template the install puts:
the record is stored, its registry.data.strings kept and not indexed. Each
field has the cap in its template, and an index made before the cap gets it:
an evtx index from the evtx catch-up, any other from the install's case-index
catch-up. A refused evtx cap put is failed with its fields and never logged as
made, and the catch-up's audit names what it gave. Values are synthetic.
"""

from __future__ import annotations

import json
import logging
from unittest.mock import MagicMock, patch

import pytest
from test_case_index_catch_up import LNK, LOGGER, _Cluster, _install, _made_before
from test_evtx_process_args_cap import (
    BEFORE,
    EVTX,
    IDS,
    PROGRAM,
    SYSMON,
    _cluster,
    _evtx_made_before,
    _ingest,
    _record,
)
from test_process_args_cap import CAP, IMMENSE, LONG, TASKS

from opensearch_mcp import bulk, mappings

CAPPED = {"type": "keyword", "ignore_above": CAP}
EVTX_FILE = "evtx_ecs_template.json"
# the keyword fields each template declares for the first time in this release
NEW = {
    EVTX_FILE: [
        "user.changes.name", "winlog.logon.id", "service.name", "service.type",
        "winlog.logon.failure.status", "winlog.logon.failure.sub_status", "event.module",
        "registry.hive", "registry.key", "network.type", "network.protocol", "related.hosts",
        "network.community_id",
        "sysmon.dns.status", "registry.data.type", "registry.data.strings",
        "process.entity_id", "process.hash.md5", "rule.name", "registry.path", "registry.value",
        "dns.question.name", "process.hash.sha256", "process.pe.imphash", "process.title",
        "powershell.file.script_block_id", "powershell.provider.name",
        "powershell.provider.new_state", "powershell.engine.new_state",
        "powershell.engine.previous_state", "powershell.engine.version",
        "powershell.process.executable_version", "powershell.runspace_id",
        "powershell.pipeline_id",
    ],
    "csv_template.json": [
        "file.path", "file.name", "file.extension", "file.hash.sha1", "registry.key",
        "registry.value",
    ],
    "defender_template.json": [
        "event.action", "event.kind", "event.category", "event.type", "rule.name",
    ],
    "plaso_template.json": ["process.name", "user.id"],
    "prefetch_template.json": ["process.name"],
    "srum_template.json": ["user.id", "user.name"],
    "ssh_template.json": [
        "event.action", "event.category", "event.type", "event.outcome", "process.name",
    ],
    "tasks_template.json": ["user.id", "user.name", "user.domain"],
    "wer_template.json": ["error.code"],
    "w3c_template.json": [
        "http.request.method", "http.request.referrer", "http.version", "url.path", "url.query",
        "url.domain", "user_agent.original", "user.name", "user.domain", "error.code",
        "event.action", "event.category", "event.type", "network.transport",
        "network.direction",
    ],
}  # fmt: skip
# an index each non-evtx template governs
INDEX = {
    "csv_template.json": LNK,
    "defender_template.json": "case-c1-defender-h",
    "plaso_template.json": "case-c1-plaso-h",
    "prefetch_template.json": "case-c1-prefetch-h",
    "srum_template.json": "case-c1-srum-h",
    "ssh_template.json": "case-c1-ssh-h",
    "tasks_template.json": TASKS,
    "wer_template.json": "case-c1-wer-h",
    "w3c_template.json": "case-c1-iis-h",
}
ROWS = [(file, field) for file, fields in NEW.items() for field in fields]
OTHER = [(file, field) for file, field in ROWS if file != EVTX_FILE]


def _id(file: str, field: str) -> str:
    return f"{file.removesuffix('_template.json')}-{field}"


def _props(file: str) -> dict:
    """The properties of the template the install puts from `file`."""
    body = json.loads((mappings._MAPPINGS_DIR / file).read_text())
    return mappings.with_host_key_fields(body)["template"]["mappings"]["properties"]


# --- a Sysmon registry record with data too long to index is stored -------------


@pytest.mark.parametrize("data", list(LONG.values()), ids=list(LONG))
def test_a_registry_record_with_details_too_long_to_index_is_stored(monkeypatch, data):
    details = f"DWORD ({data})"  # a DWORD's details it can't read are kept as they are
    assert len(details.encode()) > IMMENSE and len(details) > CAP
    event = {
        "EventType": "SetValue",
        "Image": PROGRAM,
        "TargetObject": "HKLM\\SOFTWARE\\Rig\\Value",
        "Details": details,
    }
    stored, indexed, answer = _cluster()
    bulk.reset_circuit_breaker()
    with patch.object(bulk.helpers, "bulk", side_effect=answer):
        record = _record(f"{SYSMON}/Operational", SYSMON, 13, event)
        assert _ingest(monkeypatch, record) == (1, 0, 0)
    ((doc,), (terms,)) = stored, indexed
    assert doc["registry.data.strings"] == [details]  # kept in the record
    assert "registry.data.strings" not in terms  # and not indexed
    assert terms["registry.data.type"] == ["REG_DWORD"]  # its type is


# --- each new keyword field has the cap ------------------------------------------


@pytest.mark.parametrize(("file", "field"), ROWS, ids=[_id(*r) for r in ROWS])
def test_a_keyword_field_new_in_this_release_has_the_cap(file, field):
    assert _props(file)[field] == CAPPED


# --- an index made before the cap gets it ----------------------------------------


@pytest.mark.parametrize(("have", "was"), BEFORE, ids=IDS)
@pytest.mark.parametrize("field", NEW[EVTX_FILE])
def test_an_evtx_index_made_before_the_cap_gets_it(field, have, was, caplog):
    sent = []
    c = MagicMock()
    c.indices.get_mapping.return_value = {EVTX: _evtx_made_before(field, have)}
    c.indices.put_mapping.side_effect = lambda index, body: sent.append((index, body))
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = mappings.patch_evtx_indices(c)
    want = mappings._template_props([field], {field: CAPPED})
    assert sent == [(EVTX, {"properties": want})]
    assert (result["patched"], result["failed"]) == ({EVTX: [field]}, [])
    assert f"updated {EVTX} {field} ignore_above {was}→{CAP}" in caplog.messages


STRINGS = "registry.data.strings"


def _evtx_lacking_one_cap() -> MagicMock:
    c = MagicMock()
    c.indices.get_mapping.return_value = {EVTX: _evtx_made_before(STRINGS, {"type": "keyword"})}
    return c


def test_a_refused_cap_put_is_failed_with_its_fields_and_never_logged_as_made(caplog):
    c = _evtx_lacking_one_cap()
    c.indices.put_mapping.side_effect = RuntimeError("refused")
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = mappings.patch_evtx_indices(c)
    assert result["patched"] == {}
    assert result["failed"] == [{"index": EVTX, "error": "refused", "fields": [STRINGS]}]
    assert not [m for m in caplog.messages if m.startswith(f"updated {EVTX} ")]


@pytest.mark.parametrize(
    ("refused", "summary"),
    [
        (False, "1 evtx index(es) given the template's keyword limits"),
        (True, "0 evtx index(es) given the template's mapping, 1 failed"),
    ],
    ids=["given", "refused"],
)
def test_the_audit_of_an_evtx_index_given_only_caps_names_keyword_limits(refused, summary):
    c = _evtx_lacking_one_cap()
    if refused:
        c.indices.put_mapping.side_effect = RuntimeError("refused")
    with patch("opensearch_mcp.ops.write") as write:
        mappings.patch_evtx_indices(c, audit=object())
    (call,) = write.call_args_list
    assert call.args[1] == "patch_evtx_indices"
    assert call.kwargs["summary"] == summary


@pytest.mark.parametrize(("have", "was"), BEFORE, ids=IDS)
@pytest.mark.parametrize(("file", "field"), OTHER, ids=[_id(*r) for r in OTHER])
def test_an_index_made_before_the_cap_gets_it_on_install(file, field, have, was, caplog):
    index = INDEX[file]
    assert mappings._governing_file(index).name == file
    cluster = _Cluster({index: _made_before(index, **{field.replace(".", "__"): have})})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = _install(cluster)
    assert cluster.at(index, field) == CAPPED
    assert f"updated {index} {field} ignore_above {was}→{CAP}" in caplog.messages
    assert field not in result["case_indices"]["mismatched"].get(index, {})
