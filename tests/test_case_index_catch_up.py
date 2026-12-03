"""An index made before its template declared a field catches up on install.

A template applies only when an index is made, and an ingest writes into the
case's existing index: so an index made by an earlier release maps a field the
template now declares by guess (dynamic mapping: a string as text, an ISO date
as a date without ignore_malformed), and a query on the bare name finds
nothing. The install (once per process, before the first write) now maps every
field the governing template declares where an open case index doesn't map it
yet; on a field it maps, it sets ignore_malformed on a date the template
declares so, and raises (never lowers) a .keyword sub-field's ignore_above to
the template's. Any other difference is logged per index and field and left as
it is (OpenSearch refuses a change of type). evtx indices stay with
patch_evtx_indices.

The client is a stand-in. Its put_mapping does what OpenSearch 3.5.0 was
measured to do: a body that changes a field's type is refused whole (status
400, illegal_argument_exception, the reason as measured), and adding
ignore_malformed to a date or raising a sub-field's ignore_above is accepted.
Its writes map an unmapped string as text with a .keyword(256), an ISO date
as a date, and refuse a malformed value for a date without ignore_malformed;
a term query matches a keyword value its field's ignore_above indexed, and a
range query a date its field's format parsed.
"""

from __future__ import annotations

import copy
import fnmatch
import json
import logging
import re
from unittest.mock import MagicMock, patch

import pytest
from opensearchpy.exceptions import RequestError
from test_windows_parser_ecs import DECLARED, _governing

from opensearch_mcp import mappings

KW256 = {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$")
EZ = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d{1,7})?$")
LIMIT = "illegal_argument_exception: Limit of total fields [1000] exceeded"
LOGGER = "opensearch_mcp.mappings"


def _nested(flat: dict) -> dict:
    """Mapping properties for {dotted field: its mapping}."""
    out: dict = {}
    for field, m in flat.items():
        node = out
        *parents, leaf = field.split(".")
        for p in parents:
            node = node.setdefault(p, {}).setdefault("properties", {})
        node[leaf] = copy.deepcopy(m)
    return out


def _leaves(props: dict, prefix: str = "") -> dict:
    """{dotted field: its mapping} for every leaf `props` maps."""
    out = {}
    for name, m in props.items():
        if isinstance(m.get("properties"), dict):
            out.update(_leaves(m["properties"], f"{prefix}{name}."))
        else:
            out[prefix + name] = m
    return out


def _flat(doc: dict, prefix: str = "") -> dict:
    out = {}
    for k, v in doc.items():
        if isinstance(v, dict):
            out.update(_flat(v, f"{prefix}{k}."))
        else:
            out[prefix + k] = v
    return out


def _is_date(value, m: dict) -> bool:
    if not isinstance(value, str):
        return isinstance(value, int)
    return bool(ISO.match(value)) or (
        "yyyy-MM-dd HH:mm:ss" in m.get("format", "") and bool(EZ.match(value))
    )


class _Cluster:
    """Open case indices: their mappings, their records' indexed keyword
    values, and every put_mapping sent."""

    def __init__(self, indices: dict, refuse=()):
        self.state = {
            i: {"mappings": {"properties": _nested(flat)}} for i, flat in indices.items()
        }
        self.terms: dict[str, list[dict]] = {i: [] for i in indices}
        self.refuse = set(refuse)
        self.calls: list[tuple[str, dict]] = []

    def get_mapping(self, index="", filter_path=None, **kw):
        out = {
            k: copy.deepcopy(v)
            for k, v in self.state.items()
            if any(fnmatch.fnmatchcase(k, p) for p in index.split(","))
        }
        if filter_path == "*.mappings.dynamic_templates":
            return {k: {"mappings": {"dynamic_templates": []}} for k in out}
        if filter_path:
            raise NotImplementedError(filter_path)
        return out

    def put_mapping(self, index, body):
        body = json.loads(json.dumps(body))
        self.calls.append((index, body))
        if index in self.refuse:
            err = {"type": "illegal_argument_exception", "reason": LIMIT}
            refusal = {"error": {"root_cause": [err], **err}, "status": 400}
            raise RequestError(400, "illegal_argument_exception", refusal)
        have = _leaves(self.state[index]["mappings"]["properties"])
        new = _leaves(body.get("properties", {}))
        for field, m in new.items():  # the whole body is refused, as measured
            was = have.get(field)
            if was is not None and was.get("type") != m.get("type"):
                reason = (f"mapper [{field}] cannot be changed from type "
                          f"[{was.get('type')}] to [{m.get('type')}]")  # fmt: skip
                err = {"type": "illegal_argument_exception", "reason": reason}
                refusal = {"error": {"root_cause": [err], **err}, "status": 400}
                raise RequestError(400, "illegal_argument_exception", refusal)
        merged = {**have, **{f: {**have.get(f, {}), **m} for f, m in new.items()}}
        self.state[index]["mappings"]["properties"] = _nested(merged)
        return {"acknowledged": True}

    def index_doc(self, index, doc):
        """Write one record as OpenSearch would: map what isn't mapped, refuse
        a malformed date, keep each keyword value its ignore_above indexes."""
        have = _leaves(self.state[index]["mappings"]["properties"])
        terms = {}
        for field, value in _flat(doc).items():
            m = have.get(field)
            if m is None:
                m = {"type": "date"} if isinstance(value, str) and ISO.match(value) else KW256
                have[field] = m
            if m["type"] == "date" and not _is_date(value, m):
                if not m.get("ignore_malformed"):
                    raise RequestError(
                        400, "mapper_parsing_exception", f"failed to parse field [{field}]"
                    )
                continue
            if m["type"] == "date":
                terms[field] = value
            if m["type"] == "keyword" and len(str(value)) <= m.get("ignore_above", 2**31):
                terms[field] = value
            sub = (m.get("fields") or {}).get("keyword")
            if sub and len(str(value)) <= sub.get("ignore_above", 2**31):
                terms[f"{field}.keyword"] = value
        self.state[index]["mappings"]["properties"] = _nested(have)
        self.terms[index].append(terms)

    def term(self, index, field, value) -> int:
        return sum(1 for t in self.terms[index] if t.get(field) == value)

    def ranged(self, index, field) -> int:
        """A range query on a date field spanning every value: the records
        whose value that field indexed."""
        return sum(1 for t in self.terms[index] if field in t)

    def at(self, index, field):
        return _leaves(self.state[index]["mappings"]["properties"]).get(field)

    def puts(self, index):
        return [b for i, b in self.calls if i == index]

    def sent(self, index) -> set:
        """Every field a put_mapping to `index` named."""
        return {f for b in self.puts(index) for f in _leaves(b.get("properties", {}))}

    def client(self):
        c = MagicMock()
        c.indices.get_mapping.side_effect = self.get_mapping
        c.indices.put_mapping.side_effect = self.put_mapping
        c.cat.indices.side_effect = lambda **k: [{"index": n} for n in self.state]
        return c


def _made_before(index: str, **mapped) -> dict:
    """An index's fields as an earlier release's template made it: the
    governing template's, less the ECS copies its rows declare; then `mapped`
    ({dotted field: mapping}, None to leave a field out)."""
    copies = {f for i, f in DECLARED if i == index}
    flat = {f: m for f, m in _governing(index).items() if f not in copies}
    for field, m in mapped.items():
        flat.pop(field.replace("__", "."), None)
        if m is not None:
            flat[field.replace("__", ".")] = m
    return flat


def _install(cluster, audit=None):
    return mappings.install_all_templates(cluster.client(), audit)


TRANSCRIPTS = "case-c1-transcripts-h"
TASKS = "case-c1-tasks-h"
LNK = "case-c1-lnk-h"
EVTX = "case-c1-evtx-h"


# --- every declared field reaches an index made before it ----------------------

BY_INDEX = sorted({i for i, _ in DECLARED})


@pytest.mark.parametrize("index", BY_INDEX)
def test_an_index_made_before_maps_every_copy_as_its_template_declares(index):
    cluster = _Cluster({index: _made_before(index)})
    _install(cluster)
    declared = _governing(index)
    got = {f: cluster.at(index, f) for i, f in DECLARED if i == index}
    assert got == {f: declared[f] for f in got}


def test_a_lacking_field_is_added_and_a_term_on_its_bare_name_finds_it():
    cluster = _Cluster({LNK: _made_before(LNK)})
    result = _install(cluster)
    path = "C:\\Users\\jdoe\\plan.docx"
    cluster.index_doc(LNK, {"file": {"path": path}})
    capped = {"type": "keyword", "ignore_above": 8191}
    assert cluster.at(LNK, "file.path") == _governing(LNK)["file.path"] == capped
    assert cluster.term(LNK, "file.path", path) == 1
    assert "file.path" in result["case_indices"]["patched"][LNK]


# --- (d) a malformed transcript date ------------------------------------------


@pytest.mark.parametrize(
    "start",
    [None, {"type": "date"}],
    ids=["event.start lacking", "event.start a date by dynamic mapping"],
)
def test_after_the_upgrade_a_malformed_transcript_date_is_accepted(start, caplog):
    cluster = _Cluster({TRANSCRIPTS: _made_before(TRANSCRIPTS, event__start=start)})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        _install(cluster)
    cluster.index_doc(TRANSCRIPTS, {"event": {"start": "2023-01-25T14:30:00Z"}})
    cluster.index_doc(TRANSCRIPTS, {"event": {"start": "not a date"}})
    assert len(cluster.terms[TRANSCRIPTS]) == 2
    assert cluster.at(TRANSCRIPTS, "event.start") == {"type": "date", "ignore_malformed": True}
    if start is not None:
        assert f"updated {TRANSCRIPTS} event.start ignore_malformed false→true" in caplog.messages


# --- (c) a long command line ---------------------------------------------------

LONG = "powershell.exe -NoProfile -EncodedCommand " + "A" * 258  # 300 characters


@pytest.mark.parametrize("index", [TRANSCRIPTS, TASKS])
@pytest.mark.parametrize(
    "line",
    [None, KW256],
    ids=["command_line lacking", "command_line text with .keyword(256)"],
)
def test_after_the_upgrade_a_300_character_command_line_is_found_by_a_keyword_term(
    index, line, caplog
):
    assert len(LONG) == 300
    cluster = _Cluster({index: _made_before(index, process__command_line=line)})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        _install(cluster)
    cluster.index_doc(index, {"process": {"command_line": LONG}})
    assert cluster.term(index, "process.command_line.keyword", LONG) == 1
    if line is not None:
        want = f"updated {index} process.command_line.keyword ignore_above 256→2048"
        assert want in caplog.messages


def test_the_install_never_lowers_an_ignore_above_above_the_templates():
    """The control: an index whose .keyword limit is above the template's
    keeps it, and is sent no put for it."""
    high = {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 4096}}}
    cluster = _Cluster({TASKS: _made_before(TASKS, process__command_line=high)})
    result = _install(cluster)
    assert cluster.at(TASKS, "process.command_line") == high
    assert "process.command_line" not in cluster.sent(TASKS)
    assert "process.command_line" in result["case_indices"]["mismatched"][TASKS]


# --- a field mapped otherwise is logged and left as it is ----------------------


def test_a_field_mapped_as_another_type_is_left_as_it_is_and_logged(caplog):
    """file.path text (the template: keyword) and file.created text (the
    template: a date): OpenSearch refuses both changes, so neither is sent;
    the index's other lacking fields are still mapped, and nothing failed."""
    cluster = _Cluster({LNK: _made_before(LNK, file__path=KW256, file__created=KW256)})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = _install(cluster)
    assert cluster.at(LNK, "file.path") == KW256
    assert cluster.at(LNK, "file.created") == KW256
    assert {"file.path", "file.created"}.isdisjoint(cluster.sent(LNK))
    caught = result["case_indices"]
    assert sorted(caught["mismatched"][LNK]) == ["file.created", "file.path"]
    assert caught["failed"] == []
    assert cluster.at(LNK, "file.mtime") == _governing(LNK)["file.mtime"]
    for field in ("file.path", "file.created"):
        assert any(m.startswith(f"mismatch {LNK} {field}") for m in caplog.messages)


FORMAT_DIFFERS = (
    "format differs: values in the new format are kept in the record but not indexed on this field"
)


def test_an_ez_date_written_after_the_upgrade_into_a_detected_date_is_kept_not_indexed(caplog):
    """file.created made a date by dynamic mapping (no format: ISO only); the
    template declares it a date with the EZ format and ignore_malformed. The
    install sets ignore_malformed, but OpenSearch can't change the format: so an
    EZ-format value written after it is kept in the record, its date isn't
    indexed, and a range query on the field misses it. The log says so."""
    cluster = _Cluster({LNK: _made_before(LNK, file__created={"type": "date"})})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = _install(cluster)
    assert cluster.at(LNK, "file.created") == {"type": "date", "ignore_malformed": True}
    assert f"updated {LNK} file.created ignore_malformed false→true" in caplog.messages
    assert "file.created" in result["case_indices"]["mismatched"][LNK]
    cluster.index_doc(LNK, {"file": {"created": "2023-01-25T14:30:00Z"}})
    cluster.index_doc(LNK, {"file": {"created": "2023-01-25 14:30:00"}})
    assert len(cluster.terms[LNK]) == 2
    assert cluster.ranged(LNK, "file.created") == 1
    said = [m for m in caplog.messages if m.startswith(f"mismatch {LNK} file.created")]
    assert len(said) == 1 and FORMAT_DIFFERS in said[0]


FORMAT_REJECTED = (
    "format differs: records with a value in the new format are rejected by this index"
)
EZ_FORMAT = "strict_date_optional_time||yyyy-MM-dd HH:mm:ss||epoch_millis"


@pytest.mark.parametrize(
    ("have", "want", "note"),
    [
        ({"type": "date", "ignore_malformed": True}, {"type": "date", "format": EZ_FORMAT},
         FORMAT_DIFFERS),
        ({"type": "date"}, {"type": "date", "format": EZ_FORMAT}, FORMAT_REJECTED),
        ({"type": "date", "format": "epoch_millis"}, {"type": "date", "format": EZ_FORMAT},
         FORMAT_REJECTED),
        ({"type": "date", "format": EZ_FORMAT}, {"type": "date", "format": EZ_FORMAT}, ""),
        ({"type": "keyword"}, {"type": "date", "format": EZ_FORMAT}, ""),
        (None, {"type": "date", "format": EZ_FORMAT}, ""),
    ],
    ids=["kept-unindexed", "rejected", "rejected-other-format", "same-format", "not-a-date",
         "a-parent-as-a-leaf"],
)  # fmt: skip
def test_the_mismatch_note_says_what_a_value_in_the_templates_format_does(have, want, note):
    """No current template reaches the rejected line from a dynamic mapping
    (every formatted template date declares ignore_malformed, which the
    install adds), so a pair of mappings stands in for an index that does."""
    assert mappings._format_note(have, want) == (f"; {note}" if note else "")


# --- twice, one index's refusal, the audit, evtx -------------------------------


def test_the_install_run_twice_sends_and_logs_nothing_new(caplog):
    cluster = _Cluster(
        {
            TRANSCRIPTS: _made_before(TRANSCRIPTS, event__start={"type": "date"}),
            TASKS: _made_before(TASKS, process__command_line=KW256),
            LNK: _made_before(LNK),
        }
    )
    first = _install(cluster)
    assert set(first["case_indices"]["patched"]) == {TASKS, LNK, TRANSCRIPTS}
    sent = len(cluster.calls)
    caplog.clear()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        second = _install(cluster)
    assert len(cluster.calls) == sent
    assert [m for m in caplog.messages if m.startswith(("updated ", "mismatch "))] == []
    caught = second["case_indices"]
    assert (caught["patched"], caught["updated"], caught["mismatched"]) == ({}, {}, {})
    assert set(caught["unchanged"]) == {TASKS, LNK, TRANSCRIPTS}


def test_one_index_refusing_its_put_never_stops_the_others():
    cluster = _Cluster({LNK: _made_before(LNK), TASKS: _made_before(TASKS)}, refuse=[LNK])
    result = _install(cluster)
    caught = result["case_indices"]
    assert {f["index"] for f in caught["failed"]} == {LNK}
    assert all(LIMIT in f["error"] for f in caught["failed"])
    assert cluster.at(TASKS, "process.command_line") == _governing(TASKS)["process.command_line"]


def test_a_refused_update_is_never_logged_as_made(caplog):
    """file.created a date by dynamic mapping, and the index refuses every
    put: ignore_malformed was never set, so its mismatch line says what the
    index does now (rejects such records), is written after the failed put,
    and no line says "updated"."""
    cluster = _Cluster({LNK: _made_before(LNK, file__created={"type": "date"})}, refuse=[LNK])
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = _install(cluster)
    assert cluster.at(LNK, "file.created") == {"type": "date"}
    caught = result["case_indices"]
    assert LNK not in caught["updated"]
    assert any("file.created" in f.get("fields", []) for f in caught["failed"])
    said = caplog.messages
    assert not [m for m in said if m.startswith(f"updated {LNK} ")]
    failed = [n for n, m in enumerate(said) if m.startswith(f"patch_case_indices: {LNK}'s upd")]
    line = [n for n, m in enumerate(said) if m.startswith(f"mismatch {LNK} file.created")]
    assert len(failed) == 1 and len(line) == 1 and line[0] > failed[0]
    assert FORMAT_REJECTED in said[line[0]] and FORMAT_DIFFERS not in said[line[0]]


def test_an_index_with_only_a_mismatch_is_audited_never_unchanged():
    """The second install finds nothing lacking and nothing to update in the
    index, only file.path text where the template declares keyword."""
    cluster = _Cluster({LNK: _made_before(LNK, file__path=KW256)})
    _install(cluster)
    sent = len(cluster.calls)
    with patch("opensearch_mcp.ops.write") as write:
        result = _install(cluster, audit=object())
    assert len(cluster.calls) == sent
    caught = result["case_indices"]
    assert (caught["patched"], caught["updated"], caught["failed"]) == ({}, {}, [])
    assert LNK not in caught["unchanged"]
    assert list(caught["mismatched"][LNK]) == ["file.path"]
    steps = [c for c in write.call_args_list if c.args[1:2] == ("patch_case_indices",)]
    assert len(steps) == 1
    assert steps[0].kwargs["params"]["mismatched"] == [f"{LNK} file.path"]


def test_the_catch_up_is_one_audited_step():
    cluster = _Cluster(
        {LNK: _made_before(LNK), TASKS: _made_before(TASKS, process__command_line=KW256)}
    )
    with patch("opensearch_mcp.ops.write") as write:
        _install(cluster, audit=object())
    steps = [c for c in write.call_args_list if c.args[1:2] == ("patch_case_indices",)]
    assert len(steps) == 1
    params = steps[0].kwargs["params"]
    assert set(params["patched"]) == {TASKS, LNK}
    assert params["updated"] == {TASKS: ["process.command_line.keyword ignore_above 256→2048"]}


def test_an_evtx_index_is_sent_nothing_by_the_catch_up():
    """The guard: evtx indices stay with patch_evtx_indices (run by
    ensure_winlog_pipeline, its rows unchanged); install_all_templates sends
    an evtx index nothing, whatever it lacks, while it does patch the
    other index beside it (so the guard can't pass with no catch-up at all)."""
    cluster = _Cluster({EVTX: {"event.code": {"type": "integer"}}, LNK: _made_before(LNK)})
    _install(cluster)
    assert cluster.puts(EVTX) == []
    assert cluster.puts(LNK) != []


# --- a dotted date is found nested, as get_mapping returns it ------------------


def _flat_client(index: str, flat: dict):
    """A client whose get_mapping returns `flat` ({dotted field: mapping})
    under one flat key each: the control for the nested form."""
    c = MagicMock()
    c.indices.get_mapping.side_effect = lambda index_=None, **k: {
        index: {"mappings": {"properties": copy.deepcopy(flat)}}
    }
    return c


def _client(form: str, index: str, flat: dict):
    return _Cluster({index: flat}).client() if form == "nested" else _flat_client(index, flat)


RANGE = "file.created:[2023-01-01 TO *]"


@pytest.mark.parametrize("form", ["nested", "flat"])
def test_a_dotted_ez_date_mapped_without_the_format_is_named_by_the_note_and_the_hint(form):
    """file.created a date by dynamic mapping (no format, no ignore_malformed)
    in an index the install hasn't reached. get_mapping returns it nested
    (file -> properties -> created); the flat form is the control. Both give
    the ingest note's fields and the query hint, with the rejected wording."""
    from opensearch_mcp import server

    flat = _made_before(LNK, file__created={"type": "date"})
    client = _client(form, LNK, flat)
    rejecting: list = []
    assert mappings.stale_date_fields(client, LNK, rejecting=rejecting) == ["file.created"]
    assert rejecting == [True]
    by_index: set = set()
    stale = mappings.stale_date_indices(client, "case-c1-*", {"file.created"}, by_index)
    assert (stale, by_index) == ({LNK: ["file.created"]}, {LNK})
    hint = server._stale_dates_hint(client, "case-c1-*", RANGE)
    assert hint.startswith(
        f"{LNK} has an older date mapping; its EZ date fields' {FORMAT_REJECTED}:"
    )


@pytest.mark.parametrize("form", ["nested", "flat"])
def test_a_dotted_date_with_ignore_malformed_is_never_called_rejecting(form):
    flat = {"file.created": {"type": "date", "ignore_malformed": True}}
    got = _nested(flat) if form == "nested" else flat
    assert mappings._rejecting(got, ["file.created"]) is False
    assert mappings._rejecting({**got, "x": {"type": "date"}}, ["file.created", "x"]) is True


def test_after_the_install_logs_the_format_the_hint_names_the_same_field(caplog):
    """The install's log says file.created's format differs (values kept, not
    indexed); a query on that field then gets the hint for the same index and
    field, from the nested mapping the install left, as from its flat form."""
    from opensearch_mcp import server

    cluster = _Cluster({LNK: _made_before(LNK, file__created={"type": "date"})})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        _install(cluster)
    said = [m for m in caplog.messages if m.startswith(f"mismatch {LNK} file.created")]
    assert len(said) == 1 and FORMAT_DIFFERS in said[0]
    after = _leaves(cluster.state[LNK]["mappings"]["properties"])
    want = f"{LNK} has an older date mapping; its EZ date fields aren't read as dates"
    for client in (cluster.client(), _flat_client(LNK, after)):
        rejecting: list = []
        assert mappings.stale_date_fields(client, LNK, rejecting=rejecting) == ["file.created"]
        assert rejecting == []
        assert server._stale_dates_hint(client, "case-c1-*", RANGE).startswith(want)


# --- a failed catch-up makes the install partial -------------------------------


def _ensure(cluster) -> dict:
    """ensure_winlog_pipeline on `cluster`, its evtx checks passing."""
    from test_winlog_pipeline import _simulate_result_for_doc

    c = cluster.client()
    c.indices.simulate_index_template.return_value = {
        "template": {"priority": 0, "settings": {"index": {}}}
    }
    c.ingest.simulate.side_effect = lambda body: {
        "docs": [_simulate_result_for_doc(d["_source"]) for d in body["docs"]]
    }
    return mappings.ensure_winlog_pipeline(c)


@pytest.mark.parametrize("refuse", [[LNK], []], ids=["LNK refuses its put", "control"])
def test_a_refused_catch_up_put_makes_the_install_partial_and_names_the_index(refuse):
    cluster = _Cluster({LNK: _made_before(LNK), TASKS: _made_before(TASKS)}, refuse=refuse)
    result = _ensure(cluster)
    assert result["status"] == ("partial" if refuse else "ok")
    assert result["case_indices_failed"] == refuse
    assert cluster.puts(TASKS) != []
