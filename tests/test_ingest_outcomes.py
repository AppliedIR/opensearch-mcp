"""Each ingest step's outcome (params.outcome), written after its records:
what was sent, what the index stores under the step, and what was lost. A
search that found nothing rules something out only over whole ingests."""

from unittest.mock import MagicMock

import pytest

from opensearch_mcp import bulk, ops, outcomes
from opensearch_mcp import write_context as wc


@pytest.fixture(autouse=True)
def _fresh():
    outcomes._tally.clear()
    yield
    outcomes._tally.clear()


def _client(stored=0):
    c = MagicMock()
    c.count.return_value = {"count": stored}
    return c


def _actions(step, n, index="case-abc-evtx-rd01"):
    return [{"_index": index, "_source": {"vhir.ingest_audit_id": step}} for _ in range(n)]


def test_a_steps_outcome_counts_what_it_sent_and_what_its_index_stores():
    c = _client(stored=4)
    outcomes.written(c, _actions("s-1", 5), failed=0)
    o = outcomes.outcome("s-1")
    assert o == {"v": 1, "sent": 5, "stored": 4, "lost": 0, "bulk_failed": 0, "unreadable": 0,
                 "incomplete": [], "indices": ["case-abc-evtx-rd01"], "failed": ""}  # fmt: skip
    c.indices.refresh.assert_called_once_with(index="case-abc-evtx-rd01")  # before it counts
    query = c.count.call_args.kwargs["body"]["query"]
    assert query == {"term": {"vhir.ingest_audit_id": "s-1"}}
    assert not outcomes.tallied("s-1")  # written once


def test_a_batchs_failures_count_against_every_step_in_it():
    c = _client()
    outcomes.written(c, _actions("s-1", 2) + _actions("s-2", 1), failed=1)
    assert outcomes.outcome("s-1")["bulk_failed"] == 1
    assert outcomes.outcome("s-2")["bulk_failed"] == 1


def test_records_a_parser_couldnt_read_are_lost_to_the_open_step():
    with wc.op("s-1"):
        outcomes.unreadable()
        outcomes.unreadable(2)
    outcomes.unreadable(step="s-2", index="case-abc-tasks-rd01")
    o = outcomes.outcome("s-1")
    assert (o["unreadable"], o["lost"]) == (3, 3)
    assert outcomes.outcome("s-2")["indices"] == ["case-abc-tasks-rd01"]


def test_input_never_read_is_recorded_as_incomplete():
    outcomes.incomplete("truncated: chunk 3", step="s-1", index="case-abc-evtx-rd01")
    o = outcomes.outcome("s-1")
    assert o["incomplete"] == ["truncated: chunk 3"] and o["indices"] == ["case-abc-evtx-rd01"]


def test_a_store_that_couldnt_be_counted_is_unknown_not_zero():
    c = _client()
    c.count.side_effect = RuntimeError("cluster gone")
    outcomes.written(c, _actions("s-1", 3), failed=0)
    assert outcomes.outcome("s-1")["stored"] is None


def test_a_step_that_wrote_nothing_stores_nothing_and_names_its_index():
    o = outcomes.outcome("s-1", "FAILED: bad header", index="case-abc-json-rd01")
    assert (o["sent"], o["stored"], o["failed"]) == (0, 0, "FAILED: bad header")
    assert o["indices"] == ["case-abc-json-rd01"]


def test_a_step_that_failed_before_its_first_record_names_the_index_it_was_for():
    # a search of that index then knows the ingest lost its records
    outcomes.into("s-1", "case-abc-json-rd01")
    assert outcomes.tallied("s-1")
    o = outcomes.outcome("s-1", "FAILED: bad header")
    assert (o["indices"], o["stored"], o["failed"]) == (
        ["case-abc-json-rd01"], 0, "FAILED: bad header")  # fmt: skip


def test_a_step_entry_records_the_index_it_is_for(monkeypatch, tmp_path):
    f = tmp_path / "a.jsonl"
    f.write_text("{}\n")
    monkeypatch.setattr(
        ops, "step_inputs", lambda case_dir, path, sha, by: ([{"path": str(path)}], [], "")
    )
    aid, _ = ops.read_step(_Audit(), "ingest_json", f, case_dir=None,
                           params={"index_name": "case-abc-json-rd01"})  # fmt: skip
    assert outcomes.outcome(aid)["indices"] == ["case-abc-json-rd01"]


def test_flush_bulk_tallies_each_steps_records(monkeypatch):
    from opensearch_mcp import write_context

    monkeypatch.setattr(write_context, "stamp_or_refuse", lambda actions, client=None: None)
    monkeypatch.setattr(write_context, "fill_in", lambda client, actions: actions)
    monkeypatch.setattr(bulk, "_flush_with_retry", lambda client, actions, attempt: (2, 1))
    bulk.flush_bulk(_client(), _actions("s-1", 3))
    o = outcomes.outcome("s-1")
    assert (o["sent"], o["bulk_failed"]) == (3, 1)


class _Audit:
    def __init__(self):
        self.entries = []
        self.n = 0

    def _next_audit_id(self):
        self.n += 1
        return f"a-{self.n}"

    def log(self, **entry):
        self.entries.append(entry)
        return entry


def _recording(monkeypatch, audit):
    monkeypatch.setattr(ops, "read_step", lambda *a, **kw: (f"step-{len(audit.entries)}", ""))
    return ops.recording(audit, "/case", "ingest_iis", {"run_id": "r-1"})


def test_a_step_writes_its_outcome_after_its_records(monkeypatch):
    audit = _Audit()
    with _recording(monkeypatch, audit):
        with ops.step("u_ex1.log") as sid:
            outcomes.written(_client(stored=2), _actions(sid, 2), failed=0)
    (entry,) = audit.entries
    assert entry["extra"]["about"] == sid
    assert entry["params"]["outcome"]["stored"] == 2
    assert entry["params"]["run_id"] == "r-1"


def test_a_step_that_raised_writes_a_failed_outcome(monkeypatch):
    audit = _Audit()
    with pytest.raises(ValueError), _recording(monkeypatch, audit):
        with ops.step("u_ex1.log"):
            raise ValueError("bad header")
    outcome = audit.entries[0]["params"]["outcome"]
    assert outcome["failed"] == "FAILED: bad header"
    assert audit.entries[0]["result_summary"] == "FAILED: bad header"


def test_each_file_markers_step_gets_its_outcome_when_the_recording_ends(monkeypatch):
    audit = _Audit()
    ids = iter(["m-1", "m-2"])
    monkeypatch.setattr(ops, "step_entry", lambda path, **kw: next(ids))
    with pytest.raises(OSError), ops.recording(audit, "/case", "ingest_tasks", {}):
        first = ops.file_marker("a.xml")
        outcomes.written(_client(stored=1), _actions(first[wc.STEP_KEY], 1), failed=0)
        ops.file_marker("b.xml")
        raise OSError("disk")
    about = {e["extra"]["about"]: e["params"]["outcome"] for e in audit.entries}
    assert about["m-1"]["failed"] == "" and about["m-1"]["stored"] == 1
    assert about["m-2"]["failed"] == "FAILED: disk"  # the run stopped in its last file


def test_later_attaches_the_outcome_only_for_a_step_that_wrote_or_failed():
    audit = _Audit()
    outcomes.written(_client(stored=5), _actions("s-1", 5), failed=0)
    ops.later(audit, "s-1", "ingest_evtx", "5 indexed, 0 skipped", {"index": "x"})
    ops.later(audit, "s-2", "ingest_evtx", "FAILED: no header", {"index": "case-abc-evtx-rd01"})
    ops.later(audit, "ref-1", "enrich_intel", "3 matched", {})
    one, two, three = (e["params"] for e in audit.entries)
    assert one["outcome"]["stored"] == 5
    assert two["outcome"]["failed"] == "FAILED: no header"
    assert two["outcome"]["indices"] == ["case-abc-evtx-rd01"]
    assert "outcome" not in three


def test_an_access_log_line_it_cant_read_is_lost_not_skipped(tmp_path, monkeypatch):
    from opensearch_mcp import parse_accesslog

    log = tmp_path / "access.log"
    log.write_text(
        '10.0.0.1 - - [10/Oct/2024:13:55:36 +0000] "GET / HTTP/1.1" 200 12 "-" "curl"\n'
        "\x00\x01 not a request line\n"
    )
    monkeypatch.setattr(parse_accesslog, "flush_bulk", lambda client, actions: (len(actions), 0))
    with wc.op("s-1"):
        parse_accesslog.ingest_accesslog(log, MagicMock(), "case-abc-accesslog-rd01", "web01")
    assert outcomes.outcome("s-1")["unreadable"] == 1
