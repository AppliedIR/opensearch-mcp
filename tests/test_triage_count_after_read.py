"""The values a read can't see are counted by a search of their own, after it.

A task whose Command has no task.command term, and a Run value over 256
characters (no ValueData.keyword term), are in no bucket of the paged read.
Its pages have no point in time, and its total is page 1's: docs indexed
during the read land on later pages, so the total less what the pages held
can be 0 while such a value is there. Each is counted after a whole read
by its own search, so the step never says complete while one may be
unchecked. A count that fails says so and why, and fails the step, even
when the read's gap is 0; that gap is given only as an estimate.

The cluster is test_triage_command_lines' stand-in; the records are synthetic.
"""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
import test_triage_command_lines as tcl
from test_task_command_cap import ESTIMATE, UNREAD, _docs, _parsed, _untold, capped  # noqa: F401
from test_triage_command_lines import RUN, _reg, triage  # noqa: F401 (fixtures)

from opensearch_mcp import triage_remote as tr

TASKS, REGISTRY = "case-cmdline-tasks-h1", "case-cmdline-registry-h1"
LONG_RUN = "C:\\Users\\Public\\" + "x" * 295 + ".exe"
RUN_FIND = "find them with exists ValueData and not exists ValueData.keyword under the Run keys"
RUN_UNREAD = "{n} Run-key values are over 256 characters and were not checked; " + RUN_FIND


def _run_untold(why, estimate):
    """The reason when the count of the long Run values failed (`why`)."""
    return (
        f"the count of Run-key values over 256 characters failed ({why}), so some may not "
        "have been checked" + (ESTIMATE.format(n=estimate) if estimate else "") + "; " + RUN_FIND
    )


def _grows(monkeypatch, field, name, more, count_fails=None):
    """The read of `field` gains `more` docs in `name` once its first page is
    answered (each sorts after it, so a later page holds it). With
    `count_fails` (the count's must_not field), the count after the read
    raises."""
    search, grown = tcl.Cluster.search, []

    def wrapped(self, index=None, body=None, **kw):
        unread = body.get("query", {}).get("bool", {}).get("must_not", [])
        if count_fails and {"exists": {"field": count_fails}} in unread:
            raise ConnectionError("refused")
        out = search(self, index=index, body=body, **kw)
        comp = (body.get("aggs") or {}).get("p", {}).get("composite", {})
        if field in str(comp.get("sources")) and not comp.get("after") and not grown:
            grown.append(more)
            self.store[name].extend(more)
        return out

    monkeypatch.setattr(tcl.Cluster, "search", wrapped)
    return grown


def _more_tasks(tmp_path):
    """Two docs of a value that sorts after the short one: page 1's total
    (3) less the docs the pages hold (1 + 2) is 0."""
    return [_parsed(tmp_path, "zz", "C:\\Users\\Public\\zz.exe")] * 2


@pytest.mark.usefixtures("capped")
def test_tasks_indexed_during_the_read_leave_the_long_command_counted(
    request, tmp_path, monkeypatch
):
    grown = _grows(monkeypatch, "task.command", TASKS, _more_tasks(tmp_path))
    docs = _docs(tmp_path, True)  # the long one, a COM handler, a short one
    results, _, _ = request.getfixturevalue("triage")({TASKS: docs}, {})
    task = results["tasks"]
    assert grown, "the read never grew"
    assert (task["status"], task.get("too_long"), task.get("reason")) == ("failed", 1, UNREAD)
    assert task["checked"] == 2, task


@pytest.mark.usefixtures("capped")
def test_a_task_count_that_fails_after_a_read_whose_gap_is_0_fails_the_step(
    request, tmp_path, monkeypatch
):
    more = _more_tasks(tmp_path)
    grown = _grows(monkeypatch, "task.command", TASKS, more, count_fails="task.command")
    docs = _docs(tmp_path, True)
    results, _, _ = request.getfixturevalue("triage")({TASKS: docs}, {})
    task = results["tasks"]
    untold = _untold("refused", 0)  # no estimate at 0, and never "0 … were not checked"
    assert grown, "the read never grew"
    assert (task["status"], task.get("too_long"), task.get("reason")) == ("failed", 0, untold)


def _run_docs():
    """A long Run value and a short one: page 1's total is 2, and one doc is in a bucket."""
    return [_reg("long", RUN, LONG_RUN), _reg("s1", RUN, "C:\\Users\\Public\\short.exe")]


def _more_run():  # page 2: the gap is 2 - 2 = 0
    return [_reg("zz", RUN, "C:\\Users\\Public\\zz.exe")]


def test_run_values_indexed_during_the_read_leave_the_long_value_counted(monkeypatch, request):
    assert len(LONG_RUN) > 256
    grown = _grows(monkeypatch, "ValueData.keyword", REGISTRY, _more_run())
    results, sent, _ = request.getfixturevalue("triage")({REGISTRY: _run_docs()}, {})
    run = results["registry_run"]
    assert grown, "the read never grew"
    want = ("failed", 1, RUN_UNREAD.format(n=1))
    assert (run["status"], run.get("too_long"), run.get("reason")) == want, run
    assert LONG_RUN not in sent


@pytest.mark.parametrize(
    "grows, gap", [(True, 0), (False, 1)], ids=["the read grew: gap 0", "gap 1"]
)
def test_a_run_value_count_that_fails_gives_the_read_s_gap_and_fails_the_step(
    monkeypatch, request, grows, gap
):
    more = _more_run() if grows else []
    grown = _grows(monkeypatch, "ValueData.keyword", REGISTRY, more, "ValueData.keyword")
    results, _, _ = request.getfixturevalue("triage")({REGISTRY: _run_docs()}, {})
    run = results["registry_run"]
    assert grown, "the read was never answered"
    want = ("failed", gap, _run_untold("refused", gap))
    assert (run["status"], run.get("too_long"), run.get("reason")) == want, run


ANSWERED = {"hits": {"total": {"value": 1}, "hits": []}}  # a count of 1, the long value


@pytest.mark.parametrize(
    "answer, why",
    [
        ({**ANSWERED, "timed_out": True, "_shards": {"total": 1, "failed": 0}}, "timed out"),
        ({**ANSWERED, "_shards": {"total": 2, "failed": 1}}, "1 shard(s) failed"),
        (None, "no time left"),
    ],
    ids=["timed out", "a shard failed", "no time left"],
)
def test_a_run_value_count_that_did_not_finish_fails_the_step(monkeypatch, request, answer, why):
    """Beside a count that raised: one that timed out or lost a shard, whatever
    total it gave, or one with no time left to start, says so and fails the step."""
    search, real, count, by = tcl.Cluster.search, tr.enrich_remote, tr._count, None

    def wrapped(self, index=None, body=None, **kw):
        unread = body.get("query", {}).get("bool", {}).get("must_not", [])
        if answer and {"exists": {"field": "ValueData.keyword"}} in unread:
            return answer
        return search(self, index=index, body=body, **kw)

    def limited(client, case_id, **kw):
        return real(client, case_id, deadline=by, **kw)

    def late(client, index, query, deadline):  # the Run-value count meets the deadline
        if "ValueData.keyword" not in str(query):
            return count(client, index, query, deadline)
        monkeypatch.setattr(tr, "time", SimpleNamespace(monotonic=lambda: by))
        try:
            return count(client, index, query, deadline)
        finally:
            monkeypatch.setattr(tr, "time", time)

    monkeypatch.setattr(tcl.Cluster, "search", wrapped)
    if answer is None:
        by = time.monotonic() + 600
        monkeypatch.setattr(tr, "enrich_remote", limited)
        monkeypatch.setattr(tr, "_count", late)
    results, _, _ = request.getfixturevalue("triage")({REGISTRY: _run_docs()}, {})
    run = results["registry_run"]
    want = ("failed", 1, _run_untold(why, 1))  # the read's gap: 2 docs, 1 in a bucket
    assert (run["status"], run.get("too_long"), run.get("reason")) == want, run


def _count_raises(monkeypatch, field, error):
    """The count after the read (must_not exists `field`) raises `error`."""
    search = tcl.Cluster.search

    def wrapped(self, index=None, body=None, **kw):
        unread = body.get("query", {}).get("bool", {}).get("must_not", [])
        if {"exists": {"field": field}} in unread:
            raise error
        return search(self, index=index, body=body, **kw)

    monkeypatch.setattr(tcl.Cluster, "search", wrapped)


# an error whose text starts with a line break, or has only blanks: its why is
# its first line with text, else its type name, never empty
BLANK_FIRST = [(RuntimeError("\nboom"), "boom"), (RuntimeError("  \n "), "RuntimeError")]
BLANK_IDS = ["text after a line break", "only blanks"]


@pytest.mark.usefixtures("capped")
@pytest.mark.parametrize("error, why", BLANK_FIRST, ids=BLANK_IDS)
def test_a_task_count_whose_error_text_starts_blank_still_fails_the_step(
    request, tmp_path, monkeypatch, error, why
):
    _count_raises(monkeypatch, "task.command", error)
    docs = _docs(tmp_path, True)  # the long one, a COM handler, a short one: gap 2
    results, _, _ = request.getfixturevalue("triage")({TASKS: docs}, {})
    task = results["tasks"]
    want = ("failed", 2, _untold(why))
    assert (task["status"], task.get("too_long"), task.get("reason")) == want, task


@pytest.mark.parametrize("error, why", BLANK_FIRST, ids=BLANK_IDS)
def test_a_run_value_count_whose_error_text_starts_blank_still_fails_the_step(
    monkeypatch, request, error, why
):
    _count_raises(monkeypatch, "ValueData.keyword", error)
    results, _, _ = request.getfixturevalue("triage")({REGISTRY: _run_docs()}, {})
    run = results["registry_run"]
    want = ("failed", 1, _run_untold(why, 1))  # the read's gap: 2 docs, 1 in a bucket
    assert (run["status"], run.get("too_long"), run.get("reason")) == want, run


# the same at a read gap of 0 (the read grew), the case that read as complete: a
# blank error text gives the type name, and with no type name "failed"
BLANK_AT_0 = [(RuntimeError("  \n "), "RuntimeError"), (type("", (Exception,), {})(), "failed")]
BLANK_AT_0_IDS = ["only blanks", "no text and no type name"]


@pytest.mark.usefixtures("capped")
@pytest.mark.parametrize("error, why", BLANK_AT_0, ids=BLANK_AT_0_IDS)
def test_a_task_count_with_a_blank_error_at_a_gap_of_0_still_fails_the_step(
    request, tmp_path, monkeypatch, error, why
):
    grown = _grows(monkeypatch, "task.command", TASKS, _more_tasks(tmp_path))
    _count_raises(monkeypatch, "task.command", error)
    results, _, _ = request.getfixturevalue("triage")({TASKS: _docs(tmp_path, True)}, {})
    task = results["tasks"]
    assert grown, "the read never grew"
    want = ("failed", 0, _untold(why, 0))
    assert (task["status"], task.get("too_long"), task.get("reason")) == want, task


@pytest.mark.parametrize("error, why", BLANK_AT_0, ids=BLANK_AT_0_IDS)
def test_a_run_value_count_with_a_blank_error_at_a_gap_of_0_still_fails_the_step(
    monkeypatch, request, error, why
):
    grown = _grows(monkeypatch, "ValueData.keyword", REGISTRY, _more_run())
    _count_raises(monkeypatch, "ValueData.keyword", error)
    results, _, _ = request.getfixturevalue("triage")({REGISTRY: _run_docs()}, {})
    run = results["registry_run"]
    assert grown, "the read never grew"
    want = ("failed", 0, _run_untold(why, 0))
    assert (run["status"], run.get("too_long"), run.get("reason")) == want, run
