"""The values a read can't see are counted by a search of their own, after it.

A task whose Command has no task.command term, and a Run value over 256
characters (no ValueData.keyword term), are in no bucket of the paged read.
Its pages have no point in time, and its total is page 1's: docs indexed
during the read land on later pages, so the total less what the pages held
can be 0 while such a value is there. Each is counted after a whole read
by its own search, so the step never says complete while one may be
unchecked. A count that fails gives the read's gap as its number and fails
the step, even when that gap is 0.

The cluster is test_triage_command_lines' stand-in; the records are synthetic.
"""

from __future__ import annotations

import pytest
import test_triage_command_lines as tcl
from test_task_command_cap import UNREAD, UNTOLD, _docs, _parsed, capped  # noqa: F401
from test_triage_command_lines import RUN, _reg, triage  # noqa: F401 (fixtures)

TASKS, REGISTRY = "case-cmdline-tasks-h1", "case-cmdline-registry-h1"
LONG_RUN = "C:\\Users\\Public\\" + "x" * 295 + ".exe"
RUN_UNREAD = (
    "{n} Run-key values are over 256 characters and were not checked; "
    "find them with exists ValueData and not exists ValueData.keyword under the Run keys"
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


def test_tasks_indexed_during_the_read_leave_the_long_command_counted(
    triage, capped, tmp_path, monkeypatch
):
    grown = _grows(monkeypatch, "task.command", TASKS, _more_tasks(tmp_path))
    docs = _docs(tmp_path, True)  # the long one, a COM handler, a short one
    results, _, _ = triage({TASKS: docs}, {})
    task = results["tasks"]
    assert grown, "the read never grew"
    assert (task["status"], task.get("too_long"), task.get("reason")) == ("failed", 1, UNREAD)
    assert task["checked"] == 2, task


def test_a_task_count_that_fails_after_a_read_whose_gap_is_0_fails_the_step(
    triage, capped, tmp_path, monkeypatch
):
    more = _more_tasks(tmp_path)
    grown = _grows(monkeypatch, "task.command", TASKS, more, count_fails="task.command")
    docs = _docs(tmp_path, True)
    results, _, _ = triage({TASKS: docs}, {})
    task = results["tasks"]
    untold = UNTOLD.replace("2 tasks", "0 tasks", 1)  # the read's gap, its number
    assert grown, "the read never grew"
    assert (task["status"], task.get("too_long"), task.get("reason")) == ("failed", 0, untold)


def _run_docs():
    """A long Run value and a short one: page 1's total is 2, and one doc is in a bucket."""
    return [_reg("long", RUN, LONG_RUN), _reg("s1", RUN, "C:\\Users\\Public\\short.exe")]


def _more_run():  # page 2: the gap is 2 - 2 = 0
    return [_reg("zz", RUN, "C:\\Users\\Public\\zz.exe")]


def test_run_values_indexed_during_the_read_leave_the_long_value_counted(monkeypatch, triage):
    assert len(LONG_RUN) > 256
    grown = _grows(monkeypatch, "ValueData.keyword", REGISTRY, _more_run())
    results, sent, _ = triage({REGISTRY: _run_docs()}, {})
    run = results["registry_run"]
    assert grown, "the read never grew"
    want = ("failed", 1, RUN_UNREAD.format(n=1))
    assert (run["status"], run.get("too_long"), run.get("reason")) == want, run
    assert LONG_RUN not in sent


@pytest.mark.parametrize(
    "grows, gap", [(True, 0), (False, 1)], ids=["the read grew: gap 0", "gap 1"]
)
def test_a_run_value_count_that_fails_gives_the_read_s_gap_and_fails_the_step(
    monkeypatch, triage, grows, gap
):
    more = _more_run() if grows else []
    grown = _grows(monkeypatch, "ValueData.keyword", REGISTRY, more, "ValueData.keyword")
    results, _, _ = triage({REGISTRY: _run_docs()}, {})
    run = results["registry_run"]
    assert grown, "the read was never answered"
    want = ("failed", gap, RUN_UNREAD.format(n=gap))
    assert (run["status"], run.get("too_long"), run.get("reason")) == want, run
