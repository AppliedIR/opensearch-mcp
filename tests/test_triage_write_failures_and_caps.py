"""Triage enrichment doesn't say "complete" when its verdict writes fail or when an
aggregation leaves values unread. OpenSearch and call_tool are stand-ins.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from opensearchpy.exceptions import ConnectionTimeout, TransportError

from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote as tr

GW = [
    "shimcache",
    "amcache",
    "evtx_proc",
    "evtx_proc_path",
    "tasks",
    "vol_dlls",
    "evtx_svc",
    "vol_svcs",
    "registry_svcs",
    "registry_run",
    "registry_activestub",
    "registry_netsh",
]


def _key(spec, value):
    """A composite bucket's key, named by the request's sources (Amcache adds its hash)."""
    names = [next(iter(src)) for src in spec["composite"]["sources"]]
    return {"v": value, **({"h": "a" * 40} if "h" in names else {})}


class StubOS:
    def __init__(self, write_ok=True, fail_rule_writes=False):
        self.write_ok = write_ok
        self.fail_rule_writes = fail_rule_writes
        self.indices = MagicMock()
        self.writes = 0

    def search(self, index, body, **kw):
        aggs = body.get("aggs", {})
        if "svcscan" in index:
            hit = {"_id": "v1", "_source": {"Name": "s", "Binary (Registry)": "C:\\a.exe"}}
            return {"hits": {"hits": [hit]}}
        if aggs:
            name = next(iter(aggs))
            buckets = [{"key": _key(aggs[name], "C:\\x\\a.dll"), "doc_count": 1}]
            return {"hits": {"hits": []}, "aggregations": {name: {"buckets": buckets}}}
        if "event.code" in str(body):
            hit = {"_id": "e1", "_source": {"winlog.event_data": {"ServiceName": "s"}}}
            return {"hits": {"hits": [hit]}}
        hits = [
            {
                "_id": "r1",
                "_source": {
                    "KeyPath": "ROOT\\ControlSet001\\Services\\s",
                    "ValueData": "C:\\a.exe",
                },
            }
        ]
        return {"hits": {"hits": hits}}

    def update_by_query(self, index, body, **kw):
        is_rule = "params" not in body["script"] or "prefix" in body["script"].get("params", {})
        is_rule = is_rule or "known" in body["script"].get("params", {})
        if (is_rule and self.fail_rule_writes) or (not is_rule and not self.write_ok):
            raise RuntimeError("cluster_block_exception")
        self.writes += 1
        return {"updated": 1}


def _verdict(name, args, timeout=60):
    return {"verdict": "SUSPICIOUS", "confidence": "medium", "reasons": ["r"]}


def _enrich(stub):
    with (
        patch.object(tr, "gateway_available", return_value=True),
        patch.object(tr, "call_tool", side_effect=_verdict),
    ):
        return tr.enrich_remote(stub, "c1")


@pytest.mark.parametrize("name", GW)
def test_a_lookup_whose_verdict_cannot_be_written_is_not_complete(name):
    res = _enrich(StubOS(write_ok=False))
    assert res[name]["status"] != "complete", res[name]
    assert res[name].get("write_failures", 0) >= 1, res[name]
    assert "re-run idx_enrich_triage" in res[name]["reason"], res[name]


@pytest.mark.parametrize("name", GW)
def test_written_verdicts_stay_complete(name):
    res = _enrich(StubOS())
    assert res[name]["status"] == "complete", res[name]
    assert "write_failures" not in res[name]


def test_every_persistence_rule_whose_write_fails_is_counted():
    res = tr._enrich_registry_persistence(StubOS(fail_rule_writes=True), "c1")
    assert res["status"] != "complete", res
    assert res["rules_failed"] == 15, res


class ShellUnavailable(StubOS):
    """The cluster answers the Winlogon Shell rule's write 503; every other rule is applied."""

    def update_by_query(self, index, body, **kw):
        if body["script"].get("params", {}).get("prefix") == "Winlogon Shell: ":
            raise TransportError(503, "unavailable_shards_exception", {})
        return super().update_by_query(index, body, **kw)


def test_a_persistence_rule_the_cluster_answers_503_names_the_status():
    res = tr._enrich_registry_persistence(ShellUnavailable(), "c1")
    assert (res["status"], res["rules_failed"]) == ("failed", 1), res
    assert res["reason"] == "1 persistence rules could not be applied (OpenSearch answered 503)"


REJECTED = [{"status": 429, "cause": {"type": "es_rejected_execution_exception"}}]


class Rejected(StubOS):
    """Every verdict write is answered 200 with its documents failed 429."""

    def update_by_query(self, index, body, **kw):
        resp = super().update_by_query(index, body, **kw)
        params = body["script"].get("params", {})
        if "params" in body["script"] and "prefix" not in params and "known" not in params:
            return {**resp, "failures": REJECTED}
        return resp


@pytest.mark.parametrize("name", GW)
def test_a_write_answered_with_failed_documents_is_not_applied(name):
    res = _enrich(Rejected())
    assert res[name]["status"] != "complete", res[name]
    assert res[name]["write_failures"] >= 1 and res[name].get("enriched", 0) == 0, res[name]
    assert "OpenSearch answered 429" in res[name]["reason"], res[name]


class ShellRejected(StubOS):
    """The Winlogon Shell rule is answered 200 with its documents failed 429."""

    def update_by_query(self, index, body, **kw):
        resp = super().update_by_query(index, body, **kw)
        if body["script"].get("params", {}).get("prefix") == "Winlogon Shell: ":
            return {**resp, "failures": REJECTED}
        return resp


def test_a_persistence_rule_answered_with_failed_documents_is_not_applied():
    applied = tr._enrich_registry_persistence(StubOS(), "c1")["enriched"]
    res = tr._enrich_registry_persistence(ShellRejected(), "c1")
    assert (res["status"], res["rules_failed"]) == ("failed", 1), res
    assert res["enriched"] == applied - 1, res  # the rule's update isn't counted
    assert res["reason"] == "1 persistence rules could not be applied (OpenSearch answered 429)"


def test_idx_enrich_triage_is_incomplete_when_persistence_writes_fail():
    with (
        patch.object(tr, "gateway_available", return_value=False),
        patch.object(srv, "_get_os", return_value=StubOS(fail_rule_writes=True)),
        patch.object(srv.audit, "log", return_value=None),
    ):
        resp = srv.idx_enrich_triage(case_id="c1")
    assert resp["status"] == "incomplete", resp
    assert "registry_persistence" in resp["failed_artifacts"], resp


class ChunkedStub:
    """1,200 distinct paths, stamped in chunks of 500; the chunks in `fail` can't be written."""

    def __init__(self, fail=(2,)):
        self.fail = fail
        self.indices = MagicMock()
        self.calls = 0

    def search(self, index, body, **kw):
        buckets = [{"key": {"v": f"C:\\x\\f{i}.dll"}, "doc_count": 1} for i in range(1200)]
        return {"hits": {"hits": []}, "aggregations": {"p": {"buckets": buckets}}}

    def update_by_query(self, index, body, **kw):
        self.calls += 1
        if self.calls in self.fail:
            raise RuntimeError("cluster_block_exception")
        return {"updated": len(body["query"]["terms"]["FullPath.keyword"])}


def _amcache(stub):
    with patch.object(tr, "call_tool", side_effect=_verdict):
        return tr._enrich_file_artifact(
            stub, "c1", "case-c1-amcache-*", "FullPath.keyword", "amcache"
        )


def test_only_the_chunks_that_could_not_be_written_are_counted():
    res = _amcache(ChunkedStub(fail=(2,)))
    assert res["status"] == "failed", res
    assert res["write_failures"] == 500, res  # the second chunk's paths, not all 1,200
    assert res["enriched"] == 700, res


def test_the_values_of_every_failed_chunk_add_up():
    res = _amcache(ChunkedStub(fail=(1, 3)))
    assert res["write_failures"] == 700, res  # 500 + 200
    assert res["enriched"] == 500, res


class Unavailable(ChunkedStub):
    """The cluster answers the second chunk's write 503, a status a run doesn't retry."""

    def update_by_query(self, index, body, **kw):
        self.calls += 1
        if self.calls == 2:
            raise TransportError(503, "unavailable_shards_exception", {})
        return {"updated": len(body["query"]["terms"]["FullPath.keyword"])}


def test_a_write_the_cluster_answers_503_names_the_status():
    res = _amcache(Unavailable())
    assert res["status"] == "failed" and res["write_failures"] == 500, res
    assert (
        "500 verdicts could not be written to the index (SUSPICIOUS 500; OpenSearch answered 503)"
    ) in res["reason"], res


class FakeClock:
    """time for triage_remote: sleep moves the clock, nothing waits."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, s):
        self.now += s


class TaskStub:
    """A cluster whose writes take `takes` seconds: a write the caller waits on
    times out at the client's 10 s, as opensearch-py's does; one sent as a task
    finishes then. `ends` says how chunk n's task ends: "ok", "error" or "failures"."""

    def __init__(self, clock, takes=15.0, ends=None, n_paths=1200):
        self.clock = clock
        self.takes = takes
        self.ends = ends or {}
        self.n_paths = n_paths
        self.indices = MagicMock()
        self.tasks = MagicMock()
        self.tasks.get.side_effect = self._task
        self.submits = []
        self.running = {}

    def search(self, index, body, **kw):
        buckets = [{"key": {"v": f"C:\\x\\f{i}.dll"}, "doc_count": 1} for i in range(self.n_paths)]
        return {"hits": {"hits": []}, "aggregations": {"p": {"buckets": buckets}}}

    def update_by_query(self, index, body, **kw):
        self.submits.append(kw)
        n = len(self.submits)
        terms = (
            body["query"]["terms"]
            if "terms" in body["query"]
            else (body["query"]["bool"]["filter"][0]["terms"])
        )
        count = len(next(iter(terms.values())))
        if kw.get("wait_for_completion", True) and self.takes > 10:
            raise ConnectionTimeout("TIMEOUT", "Read timed out. (read timeout=10)", None)
        self.running[f"n:{n}"] = (self.clock.now + self.takes, self.ends.get(n, "ok"), count)
        return {"task": f"n:{n}"}

    def _task(self, task_id, **kw):
        done_at, end, count = self.running[task_id]
        if self.clock.now < done_at:
            return {"completed": False}
        if end == "error":
            return {"completed": True, "error": {"reason": "cluster_block_exception"}}
        failures = [{"cause": "x"}] if end == "failures" else []
        return {"completed": True, "response": {"updated": count, "failures": failures}}


def _amcache_slow(stub, clock):
    with (
        patch.object(tr, "call_tool", side_effect=_verdict),
        patch.object(tr, "time", clock),
    ):
        return tr._enrich_file_artifact(
            stub, "c1", "case-c1-amcache-*", "FullPath.keyword", "amcache"
        )


def test_a_write_the_cluster_finishes_after_the_read_timeout_is_complete():
    clock = FakeClock()
    stub = TaskStub(clock, takes=15.0)
    res = _amcache_slow(stub, clock)
    assert res["status"] == "complete", res
    assert res["enriched"] == 1200 and "write_failures" not in res, res
    assert clock.now >= 15, clock.now  # it waited for the tasks


def test_each_write_is_sent_as_a_throttled_task():
    clock = FakeClock()
    stub = TaskStub(clock, takes=1.0)
    _amcache_slow(stub, clock)
    assert len(stub.submits) == 3, stub.submits  # 1,200 paths in chunks of 500
    for kw in stub.submits:
        assert kw["wait_for_completion"] is False, kw
        assert kw["requests_per_second"] == 1000 and kw["conflicts"] == "proceed", kw


@pytest.mark.parametrize("end", ["error", "failures"])
def test_a_task_that_fails_names_the_verdict_its_count_and_the_rerun(end):
    clock = FakeClock()
    res = _amcache_slow(TaskStub(clock, ends={2: end}), clock)
    assert res["status"] == "failed", res
    assert res["write_failures"] == 500 and res["enriched"] == 700, res
    assert (
        "500 verdicts could not be written to the index (SUSPICIOUS 500); "
        "re-run idx_enrich_triage to write them"
    ) in res["reason"], res


class Answered(TaskStub):
    """A task that ends "failures" has its documents failed 503; one that ends "error"
    has an error with its type."""

    def _task(self, task_id, **kw):
        done = super()._task(task_id, **kw)
        if done.get("error"):
            done["error"] = {"type": "cluster_block_exception", "reason": "index blocked"}
        elif done.get("response", {}).get("failures"):
            done["response"]["failures"] = [{"status": 503, "cause": {"type": "x"}}]
        return done


@pytest.mark.parametrize("end, said", [("failures", "503"), ("error", "cluster_block_exception")])
def test_a_task_that_fails_names_what_opensearch_answered(end, said):
    clock = FakeClock()
    res = _amcache_slow(Answered(clock, ends={2: end}), clock)
    assert res["status"] == "failed" and res["write_failures"] == 500, res
    assert f"(SUSPICIOUS 500; OpenSearch answered {said})" in res["reason"], res


def _not_a_rule(body):
    """A verdict write or the clear of retired stamps, not a persistence rule's write."""
    params = body["script"].get("params", {})
    return "params" in body["script"] and "prefix" not in params and "known" not in params


def _left_unwritten(n, what="verdicts were written"):
    return (
        f"{n} documents changed while {what} (version conflicts) and were left unwritten; "
        "re-run idx_enrich_triage to write them"
    )


class Conflicted(StubOS):
    """Every verdict write and clear writes `updated` documents and leaves `conflicts` on
    a version conflict (they changed while it ran); `left` totals those."""

    def __init__(self, updated=0, conflicts=1, **kw):
        super().__init__(**kw)
        self.updated, self.conflicts, self.left = updated, conflicts, 0

    def update_by_query(self, index, body, **kw):
        resp = super().update_by_query(index, body, **kw)
        if not _not_a_rule(body):
            return resp
        self.left += self.conflicts
        return {**resp, "updated": self.updated, "version_conflicts": self.conflicts}


def _what(name):
    return "retired stamps were cleared" if name == "_cleared" else "verdicts were written"


@pytest.mark.parametrize("name", GW + ["_cleared"])
def test_a_step_whose_every_write_conflicted_failed(name):
    step = _enrich(Conflicted(updated=0))[name]
    n = step.get("version_conflicts", 0)
    assert step["status"] == "failed" and n >= 1, step
    assert step.get("enriched", 0) == step.get("cleared", 0) == 0, step
    assert _left_unwritten(n, _what(name)) in step["reason"], step


@pytest.mark.parametrize("name", GW + ["_cleared"])
def test_a_step_with_some_writes_conflicted_is_incomplete_with_the_count(name):
    step = _enrich(Conflicted(updated=1))[name]
    n = step.get("version_conflicts", 0)
    assert step["status"] == "incomplete" and n >= 1, step
    assert step.get("enriched", 0) + step.get("cleared", 0) >= 1, step
    assert step["reason"] == _left_unwritten(n, _what(name)), step


def test_every_conflict_of_a_run_is_named_in_a_step():
    stub = Conflicted(updated=1, conflicts=3)
    res = _enrich(stub)
    named = sum(r.get("version_conflicts", 0) for r in res.values() if isinstance(r, dict))
    assert stub.left > 0 and named == stub.left, (named, stub.left)


class RulesConflicted(StubOS):
    """Every persistence rule's write (or only the Winlogon Shell rule's, `only_shell`)
    writes `updated` documents and leaves one on a version conflict."""

    def __init__(self, updated=0, only_shell=False):
        super().__init__()
        self.updated, self.only_shell, self.left = updated, only_shell, 0

    def update_by_query(self, index, body, **kw):
        resp = super().update_by_query(index, body, **kw)
        shell = body["script"].get("params", {}).get("prefix") == "Winlogon Shell: "
        if _not_a_rule(body) or (self.only_shell and not shell):
            return resp
        self.left += 1
        return {**resp, "updated": self.updated, "version_conflicts": 1}


def test_persistence_whose_every_rule_write_conflicted_failed():
    stub = RulesConflicted(updated=0)
    res = tr._enrich_registry_persistence(stub, "c1")
    assert (res["status"], res["enriched"]) == ("failed", 0), res
    assert res["version_conflicts"] == stub.left >= 15, res
    assert res["reason"] == _left_unwritten(stub.left, "persistence flags were written"), res


def test_persistence_with_one_rule_write_conflicted_is_incomplete_with_the_count():
    applied = tr._enrich_registry_persistence(StubOS(), "c1")["enriched"]
    res = tr._enrich_registry_persistence(RulesConflicted(updated=1, only_shell=True), "c1")
    assert (res["status"], res["version_conflicts"]) == ("incomplete", 1), res
    assert res["enriched"] == applied and "rules_failed" not in res, res
    assert res["reason"] == _left_unwritten(1, "persistence flags were written"), res


def test_idx_enrich_triage_is_incomplete_when_a_step_left_documents_on_a_conflict():
    with (
        patch.object(tr, "gateway_available", return_value=False),
        patch.object(srv, "_get_os", return_value=RulesConflicted(updated=1, only_shell=True)),
        patch.object(srv.audit, "log", return_value=None),
    ):
        resp = srv.idx_enrich_triage(case_id="c1")
    assert resp["status"] == "incomplete", resp
    assert "registry_persistence" in resp["incomplete_artifacts"], resp
    assert "registry_persistence" not in resp.get("failed_artifacts", []), resp


class TaskConflicted(TaskStub):
    """Chunk 2's task ends with 100 of its documents left on a version conflict."""

    def _task(self, task_id, **kw):
        done = super()._task(task_id, **kw)
        if task_id == "n:2" and done.get("completed"):
            done["response"] = {"updated": 400, "failures": [], "version_conflicts": 100}
        return done


def test_a_task_that_left_documents_on_a_conflict_is_incomplete_with_the_count():
    clock = FakeClock()
    res = _amcache_slow(TaskConflicted(clock, takes=1.0), clock)
    assert res["status"] == "incomplete", res
    assert (res["enriched"], res["version_conflicts"]) == (1100, 100), res
    assert res["reason"] == _left_unwritten(100), res
    assert "write_failures" not in res, res


def test_failed_writes_are_named_by_each_verdict():
    clock = FakeClock()
    verdicts = {
        "C:\\a.exe": {"verdict": "EXPECTED", "confidence": "high"},
        "C:\\b.exe": {"verdict": "SUSPICIOUS", "confidence": "low"},
        "C:\\c.exe": {"verdict": "SUSPICIOUS", "confidence": "low"},
    }
    unwritten = {}
    stub = TaskStub(clock, ends={1: "error", 2: "error"})
    with patch.object(tr, "time", clock):
        updated, failed = tr._batch_stamp_verdicts(
            stub, "case-c1-*", "Path.keyword", verdicts, "*", unwritten
        )
    assert (updated, failed) == (0, 3) and unwritten == {"EXPECTED": 1, "SUSPICIOUS": 2}
    res = tr._loop_result(0, True, failed, unwritten=unwritten)
    assert "(EXPECTED 1, SUSPICIOUS 2)" in res["reason"], res


def _by_hash(paths):
    a = {"verdict": "EXPECTED", "confidence": "high"}
    b = {"verdict": "SUSPICIOUS", "confidence": "low", "reasons": ["r"]}
    return {f"C:\\x\\f{i}.dll": ({"h1": a, "h2": b} if i % 2 else {"h1": a}) for i in range(paths)}


def test_a_hash_stamp_the_cluster_finishes_after_the_read_timeout_is_counted():
    clock = FakeClock()
    stub = TaskStub(clock, takes=15.0)
    with patch.object(tr, "time", clock):
        updated, failed = tr._stamp_by_hash(
            stub, "case-c1-*", "FullPath.keyword", "SHA1.keyword", _by_hash(600)
        )
    assert (updated, failed) == (600, 0)
    assert all(kw["wait_for_completion"] is False for kw in stub.submits)
    assert all(kw["requests_per_second"] == 1000 for kw in stub.submits)


def test_a_failed_hash_stamp_names_each_paths_verdicts():
    clock = FakeClock()
    unwritten = {}
    stub = TaskStub(clock, ends={2: "failures"})
    with patch.object(tr, "time", clock):
        updated, failed = tr._stamp_by_hash(
            stub, "case-c1-*", "FullPath.keyword", "SHA1.keyword", _by_hash(600), unwritten
        )
    # the second chunk: paths 500-599, half with one hash, half with two verdicts
    assert (updated, failed) == (500, 100)
    assert unwritten == {"EXPECTED": 50, "EXPECTED/SUSPICIOUS": 50}, unwritten


def test_a_write_still_running_at_the_wait_limit_is_not_written():
    clock = FakeClock()
    stub = TaskStub(clock, takes=tr._CLEAR_WAIT + 60)
    res = _amcache_slow(stub, clock)
    assert res["status"] == "failed" and res["write_failures"] == 1200, res


def test_a_failed_write_is_counted_when_the_caller_keeps_no_tally():
    clock = FakeClock()
    verdicts = {"C:\\a.exe": {"verdict": "EXPECTED", "confidence": "high"}}
    with patch.object(tr, "time", clock):
        plain = tr._batch_stamp_verdicts(
            TaskStub(clock, ends={1: "error"}), "case-c1-*", "Path.keyword", verdicts
        )
        hashed = tr._stamp_by_hash(
            TaskStub(clock, ends={1: "error"}),
            "case-c1-*",
            "FullPath.keyword",
            "SHA1.keyword",
            _by_hash(3),
        )
    assert plain == (0, 1) and hashed == (0, 3)


class HashStub(TaskStub):
    """Amcache: 600 paths, the odd ones with a second SHA1."""

    def search(self, index, body, **kw):
        def pairs(i):  # each path's hashes in turn, as a composite page holds them
            return [{"key": {"v": f"C:\\x\\f{i}.dll", "h": h * 40}} for h in "ab"[: 1 + i % 2]]

        buckets = [b for i in range(600) for b in pairs(i)]
        return {"hits": {"hits": []}, "aggregations": {"p": {"buckets": buckets}}}


def _by_sha1(name, args, timeout=60):
    bad = args.get("hash") == "b" * 40
    return {"verdict": "SUSPICIOUS" if bad else "EXPECTED", "confidence": "low", "reasons": []}


def test_a_failed_amcache_hash_write_names_each_paths_verdicts():
    clock = FakeClock()
    with (
        patch.object(tr, "call_tool", side_effect=_by_sha1),
        patch.object(tr, "time", clock),
    ):
        res = tr._enrich_file_artifact(
            HashStub(clock, ends={2: "error"}),
            "c1",
            "case-c1-amcache-*",
            "FullPath.keyword",
            "amcache",
            hash_field="SHA1.keyword",
        )
    assert res["status"] == "failed" and res["enriched"] == 500, res
    assert (
        "100 verdicts could not be written to the index (EXPECTED 50, EXPECTED/SUSPICIOUS 50)"
    ) in res["reason"], res
