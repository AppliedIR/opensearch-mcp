"""A task whose Command is too long to index is kept in its record.

OpenSearch refuses a whole record when one keyword value is longer than
32,766 UTF-8 bytes (an immense term), unless the field's ignore_above leaves
that value out of the index. A scheduled task's Command is the evidence's own
text, of any length: the parser copies the program it gives to
process.executable and process.args, which have the event-data cap, and
task.command keeps it as written, so task.command needs the cap too. These
rows send such a task through the real parser and the real flush into the
stand-in cluster that applies that rule with the template the install puts:
the record is stored, its Command kept in task.command and not indexed. An
index made before the cap gets it from the install. Triage reads task.command
by its terms, so a task whose Command has none fails the step, as a Run value
too long to read does: it is counted (`too_long`), and the reason says how to
find it. Values are synthetic.
"""

from __future__ import annotations

import logging
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import test_triage_command_lines as tcl
from opensearchpy import ConnectionTimeout
from test_case_index_catch_up import LOGGER, _Cluster, _install, _made_before
from test_process_args_cap import CAP, IMMENSE, LONG, TASKS, _cluster, _deployed
from test_triage_command_lines import triage  # noqa: F401 (a fixture)
from test_windows_parser_ecs import _task

from opensearch_mcp import bulk, case_scope
from opensearch_mcp import triage_remote as tr
from opensearch_mcp.client import TimeLeft

CAPPED = {"type": "keyword", "ignore_above": CAP}
ARG = "/run"


def _tasks(tmp_path, command):
    """A task whose Command is `command`, with one argument: (stored, failed)."""
    from opensearch_mcp import parse_tasks

    d = tmp_path / "Tasks"
    d.mkdir()
    (d / "Long").write_text(_task("S-1-5-18", command, ARG), encoding="utf-16")
    count, _skipped, failed = parse_tasks.parse_tasks_dir(
        d, MagicMock(), TASKS, "H1", system_timezone="UTC"
    )
    return count, failed


@pytest.mark.parametrize("command", list(LONG.values()), ids=list(LONG))
def test_a_task_whose_command_is_too_long_to_index_is_stored(tmp_path, command):
    assert len(command.encode()) > IMMENSE and len(command) > CAP
    stored, indexed, answer = _cluster(TASKS)
    bulk.reset_circuit_breaker()
    with patch.object(bulk.helpers, "bulk", side_effect=answer):
        assert _tasks(tmp_path, command) == (1, 0)
    ((doc,), (terms,)) = stored, indexed
    assert doc["task.command"] == command  # kept in the record
    assert "task.command" not in terms  # and not indexed
    assert doc["process.executable"] == command and "process.executable" not in terms
    assert terms["process.args"] == [ARG]  # the argument is indexed


def test_task_command_has_the_event_data_cap():
    assert _deployed(TASKS)["task.command"] == CAPPED


@pytest.mark.parametrize(
    ("have", "was"),
    [({"type": "keyword"}, "none"), ({"type": "keyword", "ignore_above": 256}, "256")],
    ids=["no-cap", "a-lower-cap"],
)
def test_a_tasks_index_made_before_the_cap_gets_it_on_install(have, was, caplog):
    cluster = _Cluster({TASKS: _made_before(TASKS, task__command=have)})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = _install(cluster)
    assert cluster.at(TASKS, "task.command") == CAPPED
    assert f"updated {TASKS} task.command ignore_above {was}→{CAP}" in caplog.messages
    assert "task.command" not in result["case_indices"]["mismatched"].get(TASKS, {})


# --- triage: a Command with no task.command term -------------------------------

NINE = "C:\\Users\\Public\\" + "a" * 8_980 + ".exe"  # over the cap, never an immense term
UNREAD = (
    "1 tasks have a Command over 8191 characters, so no task.command term, and were not "
    "checked; find them with exists process.command_line and not exists task.command"
)
ESTIMATE = (
    ": the read's estimate is {n}, which can be low when evidence was ingested during the read"
)


def _untold(why, estimate=2):
    """The reason when the count of the tasks with no term failed (`why`):
    it says so, and gives the read's number as an estimate, never as a count."""
    return (
        "the count of tasks with no task.command term (no Command, or one over 8191 "
        f"characters) failed ({why}), so some may not have been checked"
        + (ESTIMATE.format(n=estimate) if estimate else "")
        + "; find those with a Command with exists process.command_line and not exists "
        "task.command"
    )


STATED = {"bool": {"filter": [{"exists": {"field": "process.command_line"}}],
                   "must_not": [{"exists": {"field": "task.command"}}]}}  # fmt: skip


@pytest.fixture
def capped(monkeypatch):
    """The triage stand-in with task.command's ignore_above: a longer value has no term."""
    field = tcl._field

    def _capped(doc, name):
        v = field(doc, name)
        return None if name == "task.command" and isinstance(v, str) and len(v) > CAP else v

    monkeypatch.setattr(tcl, "_field", _capped)


def _parsed(tmp_path, name, command):
    """The record the parser makes of a task whose Command is `command`."""
    from opensearch_mcp import parse_tasks

    f = tmp_path / name
    f.write_text(_task("S-1-5-18", command), encoding="utf-16")
    return {"_id": name, **parse_tasks.parse_task_xml(f)}


def _docs(tmp_path, short):  # the long one, a task with no Command, and a short one
    docs = [_parsed(tmp_path, "long", NINE), {"_id": "com", "task.name": "Com"}]
    return docs + [_parsed(tmp_path, "short", "C:\\Users\\Public\\short.exe")] * short


@pytest.mark.parametrize("short", [False, True], ids=["alone", "beside a short one"])
def test_a_task_whose_command_has_no_term_is_counted_and_fails_the_step(
    request, capped, tmp_path, short
):
    assert CAP < len(NINE) and len(NINE.encode()) < IMMENSE
    docs = _docs(tmp_path, short)
    results, sent, _ = request.getfixturevalue("triage")({"case-cmdline-tasks-h1": docs}, {})
    task = results["tasks"]
    assert (task["status"], task["checked"], task.get("too_long")) == ("failed", short, 1)
    assert task.get("not_checked", 0) == 0  # those name no executable: none here
    assert task["reason"] == UNREAD and NINE not in sent
    assert [d["_id"] for d in docs if tcl._match(STATED, d)] == ["long"]  # the query it states


def _count_answers(monkeypatch, answer):
    """The count of the tasks with a Command and no term answers `answer`: an
    exception is raised, a dict is the reply; every other search runs."""
    search = tcl.Cluster.search

    def count(self, index=None, body=None, **kw):
        if {"exists": {"field": "task.command"}} in body["query"].get("bool", {}).get(
            "must_not", []
        ):
            if isinstance(answer, Exception):
                raise answer
            return answer
        return search(self, index=index, body=body, **kw)

    monkeypatch.setattr(tcl.Cluster, "search", count)


ZERO = {"hits": {"total": {"value": 0}, "hits": []}}  # a count of 0
ONE = {"hits": {"total": {"value": 1}, "hits": []}}  # a count of 1


@pytest.mark.parametrize(
    "answer, why",
    [
        (ConnectionError("refused"), "refused"),
        ({**ZERO, "timed_out": True, "_shards": {"total": 1, "failed": 0}}, "timed out"),
        ({**ZERO, "timed_out": False, "_shards": {"total": 2, "failed": 1}}, "1 shard(s) failed"),
        ({**ONE, "timed_out": True, "_shards": {"total": 1, "failed": 0}}, "timed out"),
        ({**ONE, "timed_out": False, "_shards": {"total": 2, "failed": 1}}, "1 shard(s) failed"),
    ],
    ids=["refused", "timed out", "a shard failed", "timed out at 1", "a shard failed at 1"],
)
def test_when_the_count_fails_every_task_with_no_term_is_counted_and_fails_the_step(
    request, capped, tmp_path, monkeypatch, answer, why
):
    """A count that raised, timed out or lost a shard is no count, whatever
    its total: every task with no term is counted, never none."""
    _count_answers(monkeypatch, answer)
    docs = _docs(tmp_path, True)
    results, _, _ = request.getfixturevalue("triage")({"case-cmdline-tasks-h1": docs}, {})
    task = results["tasks"]
    assert (task["status"], task["checked"], task.get("too_long")) == ("failed", 1, 2)
    assert task["not_checked"] == 0 and task["reason"] == _untold(why)


@pytest.mark.parametrize(
    ("short", "status"),
    [(False, "empty"), (True, "complete")],
    ids=["alone", "beside a short one"],
)
def test_tasks_with_no_command_alone_leave_the_step_as_it_was(
    request, capped, tmp_path, monkeypatch, short, status
):
    search, counted = tcl.Cluster.search, []

    def counting(self, index=None, body=None, **kw):  # the count of those with a Command
        if {"exists": {"field": "task.command"}} in body["query"].get("bool", {}).get(
            "must_not", []
        ):
            counted.append(body)
        return search(self, index=index, body=body, **kw)

    monkeypatch.setattr(tcl.Cluster, "search", counting)
    docs = [{"_id": "com", "task.name": "Com"}]  # a COM handler: no Command, no term
    docs += [_parsed(tmp_path, "short", "C:\\Users\\Public\\short.exe")] * short
    results, _, _ = request.getfixturevalue("triage")({"case-cmdline-tasks-h1": docs}, {})
    task = results["tasks"]
    assert len(counted) == 1  # the gap was counted, and none of it has a Command
    assert (task["status"], task["checked"]) == (status, short)
    assert "too_long" not in task and "reason" not in task


def test_a_whole_count_of_0_leaves_the_step_as_it_was(request, capped, tmp_path, monkeypatch):
    """Every shard answered in time and none has a Command with no term: the
    tasks with no term have no Command (a COM handler), and nothing fails."""
    _count_answers(monkeypatch, {**ZERO, "timed_out": False, "_shards": {"total": 1, "failed": 0}})
    short = _parsed(tmp_path, "short", "C:\\Users\\Public\\short.exe")
    docs = [{"_id": "com", "task.name": "Com"}, short]  # no long Command: the real count is 0
    assert [d["_id"] for d in docs if tcl._match(STATED, d)] == []
    results, _, _ = request.getfixturevalue("triage")({"case-cmdline-tasks-h1": docs}, {})
    task = results["tasks"]
    assert task["status"] != "failed" and task.get("too_long", 0) == 0, task
    assert task["checked"] == 1, task
    assert "task.command term" not in task.get("reason", ""), task


class _Refused(dict):
    def get(self, key, default=None):  # check_file refuses every value
        return ConnectionError("refused")


def test_a_read_the_breaker_stops_gives_no_count_of_the_tasks_with_no_term(
    request, capped, tmp_path
):
    """Every check_file call fails, so the breaker stops the read with values
    left: what the read summed is not a whole count, so the tasks with no term
    are not counted, and the step fails with the breaker's reason alone."""
    shorts = [_parsed(tmp_path, f"s{i}", f"C:\\Users\\Public\\s{i}.exe") for i in range(4)]
    docs = _docs(tmp_path, False) + shorts  # the long one, a COM handler, four short ones
    results, _, _ = request.getfixturevalue("triage")({"case-cmdline-tasks-h1": docs}, _Refused())
    task = results["tasks"]
    assert task["status"] == "failed", task
    assert "consecutive gateway call failures" in task["reason"], task
    assert task.get("too_long") is None and "task.command term" not in task["reason"], task


def test_a_count_the_time_limit_stops_counts_every_task_with_no_term(
    request, capped, tmp_path, monkeypatch
):
    """Under a tool call's time limit the count waits only for what is left of
    it, as each page does; one that runs out is a count that failed, so every
    task with no term is counted. Unbounded, it would answer past the limit."""
    real, search = tr.enrich_remote, tcl.Cluster.search

    def limited(client, case_id, **kw):
        return real(client, case_id, deadline=time.monotonic() + 600, **kw)

    def count(self, index=None, body=None, **kw):
        unread = body.get("query", {}).get("bool", {}).get("must_not", [])
        bounded = isinstance(kw.get("request_timeout"), TimeLeft)
        if bounded and {"exists": {"field": "task.command"}} in unread:  # the count
            raise ConnectionTimeout("TIMEOUT", "Read timed out", None)
        return search(self, index=index, body=body, **kw)

    monkeypatch.setattr(tr, "enrich_remote", limited)
    monkeypatch.setattr(tcl.Cluster, "search", count)
    docs = _docs(tmp_path, True)
    results, _, _ = request.getfixturevalue("triage")({"case-cmdline-tasks-h1": docs}, {})
    task = results["tasks"]
    assert (task["status"], task["checked"], task.get("too_long")) == ("failed", 1, 2)
    assert task["reason"] == _untold("timed out")


def test_a_count_with_no_time_left_is_not_made_and_counts_every_task_with_no_term(
    request, capped, tmp_path, monkeypatch
):
    """The read ends in time, but the clock reaches the deadline before the
    count: none is sent, as Distinct sends no page then, and that is a count
    that failed, so every task with no term is counted."""
    real, count, search, sent = tr.enrich_remote, tr._no_term_tasks, tcl.Cluster.search, []
    by = time.monotonic() + 600

    def limited(client, case_id, **kw):
        return real(client, case_id, deadline=by, **kw)

    def late(*args, **kw):  # after the last page, the clock is at the deadline
        monkeypatch.setattr(tr, "time", SimpleNamespace(monotonic=lambda: by))
        try:
            return count(*args, **kw)
        finally:
            monkeypatch.setattr(tr, "time", time)

    def counting(self, index=None, body=None, **kw):
        unread = body.get("query", {}).get("bool", {}).get("must_not", [])
        if {"exists": {"field": "task.command"}} in unread:  # the count
            sent.append(body)
        return search(self, index=index, body=body, **kw)

    monkeypatch.setattr(tr, "enrich_remote", limited)
    monkeypatch.setattr(tr, "_no_term_tasks", late)
    monkeypatch.setattr(tcl.Cluster, "search", counting)
    docs = _docs(tmp_path, True)
    results, _, _ = request.getfixturevalue("triage")({"case-cmdline-tasks-h1": docs}, {})
    task = results["tasks"]
    assert not sent, sent  # no count was asked for
    assert (task["status"], task["checked"], task.get("too_long")) == ("failed", 1, 2)
    assert task["reason"] == _untold("no time left")


def _tasks_read(monkeypatch, page):
    """Cluster.search with `page(composite, reply)` applied to each page of the
    tasks' read; returns the bodies of the counts of the tasks with no term."""
    search, sent = tcl.Cluster.search, []

    def wrapped(self, index=None, body=None, **kw):
        unread = body.get("query", {}).get("bool", {}).get("must_not", [])
        if {"exists": {"field": "task.command"}} in unread:  # the count
            sent.append(body)
        out = search(self, index=index, body=body, **kw)
        comp = (body.get("aggs") or {}).get("p", {}).get("composite", {})
        return page(comp, out) if "task.command" in str(comp.get("sources")) else out

    monkeypatch.setattr(tcl.Cluster, "search", wrapped)
    return sent


def test_a_read_a_page_error_ends_gives_no_count_of_the_tasks_with_no_term(
    request, capped, tmp_path, monkeypatch
):
    """The tasks' second page answers for only some shards: the read ends with
    an error, what it summed is not a whole count, so the tasks with no term
    are not counted, and the step fails with the page's reason."""

    def page(comp, out):  # the second page loses a shard
        return {**out, "_shards": {"total": 2, "failed": 1}} if comp.get("after") else out

    sent = _tasks_read(monkeypatch, page)
    docs = _docs(tmp_path, True)
    results, _, _ = request.getfixturevalue("triage")({"case-cmdline-tasks-h1": docs}, {})
    task = results["tasks"]
    assert task["status"] == "failed", task
    assert task["reason"].startswith("a page answered for only some shards"), task
    assert not sent, sent  # no count was asked for
    assert task.get("too_long") is None and "task.command term" not in task["reason"], task


def test_a_read_the_deadline_stops_gives_no_count_of_the_tasks_with_no_term(
    request, capped, tmp_path, monkeypatch
):
    """The tasks' first page is read, then the clock is at the deadline: the
    read stops, what it summed is not a whole count, so the tasks with no term
    are not counted, and the step fails with the time limit's reason."""
    real, late, by = tr.enrich_remote, [], time.monotonic() + 600

    def limited(client, case_id, **kw):
        return real(client, case_id, deadline=by, **kw)

    def page(comp, out):  # after the first page, the pager's clock is at the deadline
        late.append(comp)
        return out

    clock = SimpleNamespace(monotonic=lambda: by if late else time.monotonic())
    monkeypatch.setattr(case_scope, "time", clock)
    monkeypatch.setattr(tr, "enrich_remote", limited)
    sent = _tasks_read(monkeypatch, page)
    docs = _docs(tmp_path, True)
    results, _, _ = request.getfixturevalue("triage")({"case-cmdline-tasks-h1": docs}, {})
    task = results["tasks"]
    assert task["status"] == "failed", task
    assert task["reason"].startswith("stopped at the tool call's time limit"), task
    assert not sent, sent  # no count was asked for
    assert task.get("too_long") is None and "task.command term" not in task["reason"], task
