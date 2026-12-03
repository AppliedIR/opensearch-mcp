"""A task or transcript argument too long to index is kept in its record.

OpenSearch refuses a whole record when one keyword value is longer than
32,766 UTF-8 bytes (an immense term), unless the field's ignore_above leaves
that value out of the index. A scheduled task's Arguments and a transcript's
Host Application line are the evidence's own text, of any length, and
process.args holds each argument as a keyword. These rows send such a record
through the real parser and the real flush into a stand-in cluster that
applies that rule with the template the install puts (the shipped file with
the machine fields added): the record is stored, its argument kept in
process.args and not indexed. An index made before the cap gets it from the
install. A transcript index mapped as its template gives gets no stale-date
hint, since a re-ingest wouldn't change its dates. Values are synthetic.
"""

from __future__ import annotations

import json
import logging
from unittest.mock import MagicMock, patch

import pytest
from test_case_index_catch_up import LNK, LOGGER, _Cluster, _install, _made_before
from test_windows_parser_ecs import HOST_APP, TRANSCRIPT, _governing, _task

from opensearch_mcp import bulk, mappings

TASKS = "case-c1-tasks-h"
TRANSCRIPTS = "case-c1-transcripts-h"
IMMENSE = 32766  # Lucene's longest term, in UTF-8 bytes
CAP = 8191  # characters: at most 4 bytes each, so a kept value is never immense
LONG = {"ascii": "A" * 40000, "two-byte": "\u00e9" * 16400}  # 40,000 and 32,800 bytes
PROGRAM = "C:\\Tools\\run.exe"
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def _deployed(index: str) -> dict:
    """The properties of the template the install puts for `index`."""
    name = mappings.governing_template(index)
    file = mappings._MAPPINGS_DIR / dict(mappings._TEMPLATES_REGISTRY)[name]
    body = mappings.with_host_key_fields(json.loads(file.read_text()))
    return body["template"]["mappings"]["properties"]


def _cluster(index: str):
    """`helpers.bulk` as the cluster answers it for `index`: a record with a
    keyword value over IMMENSE bytes that its field's ignore_above doesn't
    leave out is refused whole (status 400); any other is stored, each keyword
    value within ignore_above indexed."""
    props = _deployed(index)
    stored: list[dict] = []
    indexed: list[dict] = []

    def answer(client, actions, **k):
        ok, errors = 0, []
        for a in actions:
            terms: dict[str, list[str]] = {}
            immense = ""
            for field, m in props.items():
                if m.get("type") != "keyword" or field not in a["_source"]:
                    continue
                value = a["_source"][field]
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


def _tasks(tmp_path, arg):
    """A task whose Arguments are one argument `arg`: (stored, failed)."""
    from opensearch_mcp import parse_tasks

    d = tmp_path / "Tasks"
    d.mkdir()
    (d / "Long").write_text(_task("S-1-5-18", PROGRAM, arg), encoding="utf-16")
    count, _skipped, failed = parse_tasks.parse_tasks_dir(
        d, MagicMock(), TASKS, "H1", system_timezone="UTC"
    )
    return count, failed


def _transcripts(tmp_path, arg):
    """A transcript whose Host Application line ends in `arg`: (stored, failed)."""
    from opensearch_mcp import parse_transcripts

    d = tmp_path / "vol" / "Users" / "jdoe" / "Documents" / "20230125"
    d.mkdir(parents=True)
    app = f"{POWERSHELL} -EncodedCommand {arg}"
    text = TRANSCRIPT.replace(HOST_APP, app)
    name = "PowerShell_transcript.HOST1.abc.20230125143000.txt"
    (d / name).write_text(text, encoding="utf-8")
    return parse_transcripts.ingest_transcripts(
        tmp_path / "vol", MagicMock(), TRANSCRIPTS, "H1", system_timezone="UTC"
    )


# --- a record with a long argument is stored ---------------------------------


@pytest.mark.parametrize("arg", list(LONG.values()), ids=list(LONG))
@pytest.mark.parametrize("index", [TASKS, TRANSCRIPTS])
def test_a_record_with_an_argument_too_long_to_index_is_stored(tmp_path, index, arg):
    assert len(arg.encode()) > IMMENSE and len(arg) > CAP
    stored, indexed, answer = _cluster(index)
    bulk.reset_circuit_breaker()
    ingest = _tasks if index == TASKS else _transcripts
    with patch.object(bulk.helpers, "bulk", side_effect=answer):
        assert ingest(tmp_path, arg) == (1, 0)
    ((doc,), (terms,)) = stored, indexed
    assert arg in doc["process.args"]  # kept in the record
    assert arg not in terms["process.args"]  # and not indexed
    assert terms["process.args"][0] in (PROGRAM, POWERSHELL)  # the program is


@pytest.mark.parametrize("index", [TASKS, TRANSCRIPTS])
def test_process_args_has_the_event_data_cap(index):
    assert _deployed(index)["process.args"] == {"type": "keyword", "ignore_above": CAP}


# --- an index made before the cap gets it from the install -------------------


@pytest.mark.parametrize(
    ("have", "was"),
    [({"type": "keyword"}, "none"), ({"type": "keyword", "ignore_above": 256}, "256")],
    ids=["no-cap", "a-lower-cap"],
)
@pytest.mark.parametrize("index", [TASKS, TRANSCRIPTS])
def test_an_index_made_before_the_cap_gets_it_on_install(index, have, was, caplog):
    cluster = _Cluster({index: _made_before(index, process__args=have)})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = _install(cluster)
    capped = {"type": "keyword", "ignore_above": CAP}
    assert cluster.at(index, "process.args") == capped
    assert f"updated {index} process.args ignore_above {was}→{CAP}" in caplog.messages
    assert "process.args" not in result["case_indices"]["mismatched"].get(index, {})
    said = f"mismatch {index} process.args"
    assert [m for m in caplog.messages if m.startswith(said)] == []


# --- a transcript index mapped as its template gives gets no stale-date hint ---


RANGES = [f"{f}:[2023-01-01 TO 2023-12-31]" for f in ("event.start", "event.end")]


@pytest.mark.parametrize("query", RANGES, ids=["event.start", "event.end"])
def test_a_transcript_index_mapped_as_its_template_gives_gets_no_hint(query):
    from opensearch_mcp import server

    cluster = _Cluster({TRANSCRIPTS: dict(_governing(TRANSCRIPTS))})
    client = cluster.client()
    assert server._stale_dates_hint(client, "case-c1-*", query) == ""
    assert server._stale_dates_hint(client, TRANSCRIPTS, query) == ""
    assert mappings.stale_date_fields(client, TRANSCRIPTS) == []


def test_beside_it_an_ez_index_made_before_the_format_still_gets_the_hint():
    """The control: event.start a date with no format in an LNK index (its
    template, csv, declares the EZ format) is still named, the transcript
    index beside it never."""
    from opensearch_mcp import server

    cluster = _Cluster(
        {
            TRANSCRIPTS: dict(_governing(TRANSCRIPTS)),
            LNK: _made_before(LNK, event__start={"type": "date"}),
        }
    )
    client = cluster.client()
    hint = server._stale_dates_hint(client, "case-c1-*", RANGES[0])
    assert hint.startswith(f"{LNK} has an older date mapping")
    assert TRANSCRIPTS not in hint
    assert mappings.stale_date_fields(client, LNK) == ["event.start"]
