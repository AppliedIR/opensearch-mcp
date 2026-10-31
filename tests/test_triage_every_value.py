"""An enrichment run checks every distinct value.

One pager reads every value a page at a time, with no value count: the eight
aggregated sources, each Amcache path's hashes, and the pre-0.6.4 host pairs.
A page of only some shards' values is not complete. The tool call is bounded
by its time limit instead, and says what it left; the background run is not.
The cluster stand-in answers today's terms aggregation (its size cap and
sum_other_doc_count) and a composite one (after_key pages) over the same values.
"""

from __future__ import annotations

import time
from unittest.mock import MagicMock, patch

import pytest

from opensearch_mcp import case_scope
from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote as tr

AGG = [
    "shimcache",
    "amcache",
    "evtx_proc",
    "tasks",
    "vol_dlls",
    "registry_run",
    "registry_activestub",
    "registry_netsh",
]
ABOVE = 5003  # past the old 5,000 cap, and over five 1,000-value pages


class Cluster:
    """`n` distinct values for any aggregated field; `hashes` values for a
    second one (Amcache's SHA1, or a host pair's id). Page `fail_page` of each
    field's read answers for only some shards. Every other search answers as a
    one-document case."""

    def __init__(self, n=10, hashes=1, fail_page=0, unkeyed=0):
        self.values = [f"C:\\x\\f{i:05d}.dll" for i in range(n)]
        self.unkeyed = unkeyed  # docs matched with no keyword term (over 256 characters)
        self.hashes = [f"{j:040x}" for j in range(hashes)]
        self.fail_page = fail_page
        self.page = 0
        self.indices = MagicMock()

    def search(self, index, body, **kw):
        aggs = body.get("aggs") or {}
        if "svcscan" in index:
            hit = {"_id": "v1", "_source": {"Name": "s", "Binary (Registry)": "C:\\a.exe"}}
            return {"hits": {"hits": [hit]}}
        if not aggs:
            if "event.code" in str(body):
                hit = {"_id": "e1", "_source": {"winlog.event_data": {"ServiceName": "s"}}}
                return {"hits": {"hits": [hit]}}
            src = {"KeyPath": "ROOT\\ControlSet001\\Services\\s", "ValueData": "C:\\a.exe"}
            return {"hits": {"hits": [{"_id": "r1", "_source": src}]}}
        name, spec = next(iter(aggs.items()))
        self.page = self.page + 1 if spec.get("composite", {}).get("after") else 1
        agg = self._composite(spec) if "composite" in spec else self._terms(spec)
        failed = int(self.page == self.fail_page)
        why = [{"index": index, "reason": {"reason": "Trying to create too many buckets"}}]
        return {
            "timed_out": False,
            "_shards": {
                "total": 2,
                "successful": 2 - failed,
                "failed": failed,
                **({"failures": why} if failed else {}),
            },
            "hits": {"hits": [], "total": {"value": len(self.values) + self.unkeyed}},
            "aggregations": {name: agg},
        }

    def _terms(self, spec):
        size, sub = spec["terms"]["size"], spec.get("aggs", {}).get("hashes")
        buckets = []
        for v in self.values[:size]:
            b = {"key": v, "doc_count": len(self.hashes) if sub else 1}
            if sub:
                cap = sub["terms"]["size"]
                hashes = [{"key": h, "doc_count": 1, "sizes": {"buckets": [{"key": "10"}]}}
                          for h in self.hashes[:cap]]  # fmt: skip
                b["hashes"] = {
                    "buckets": hashes,
                    "sum_other_doc_count": max(0, len(self.hashes) - cap),
                }
            buckets.append(b)
        per = len(self.hashes) if sub else 1
        return {"buckets": buckets, "sum_other_doc_count": per * max(0, len(self.values) - size)}

    def _composite(self, spec):
        comp = spec["composite"]
        names = [next(iter(s)) for s in comp["sources"]]
        keys = (
            [(v, h) for v in self.values for h in self.hashes]
            if len(names) > 1
            else [(v,) for v in self.values]
        )
        start = 0
        if comp.get("after"):
            start = keys.index(tuple(comp["after"][n] for n in names)) + 1
        subs = {s: {"buckets": [{"key": "10"}]} for s in spec.get("aggs", {})}
        buckets = [
            {"key": dict(zip(names, k)), "doc_count": 1, **subs}
            for k in keys[start : start + comp["size"]]
        ]
        return {"buckets": buckets, **({"after_key": buckets[-1]["key"]} if buckets else {})}

    def update_by_query(self, index, body, **kw):
        return {"updated": 1}


class Clock:
    """time.monotonic, advanced by each check_file call."""

    def __init__(self, step=0.0):
        self.t, self.step = 1000.0, step

    def __call__(self):
        return self.t


@pytest.fixture
def gateway(monkeypatch):
    clock = Clock()
    sent, at = [], []

    def call_tool(name, args, timeout=None):
        sent.append(args)
        at.append((clock.t - 1000.0, name))
        clock.t += clock.step
        return {"verdict": "SUSPICIOUS", "confidence": "medium", "reasons": ["r"]}

    monkeypatch.setattr(time, "monotonic", clock)
    monkeypatch.setattr(tr, "gateway_available", lambda: True)
    monkeypatch.setattr(tr, "call_tool", call_tool)
    monkeypatch.setattr(srv.audit, "log", lambda *a, **k: None)
    return {"clock": clock, "sent": sent, "at": at}


def _tool(cluster):
    with patch.object(srv, "_get_os", return_value=cluster):
        return srv.idx_enrich_triage(case_id="c1")["details"]


def _background(cluster):
    return tr.enrich_remote(cluster, "c1")


ROUTES = {"tool": _tool, "background": _background}


@pytest.mark.parametrize("n", [10, ABOVE], ids=["below-the-old-cap", "above-it"])
@pytest.mark.parametrize("name", AGG)
@pytest.mark.parametrize("route", ROUTES)
def test_every_distinct_value_is_checked(gateway, route, name, n):
    res = ROUTES[route](Cluster(n=n))[name]
    assert res["status"] == "complete", res
    assert res["checked"] == n, res


@pytest.mark.parametrize("hashes", [5, 150], ids=["below-the-old-cap", "above-it"])
@pytest.mark.parametrize("route", ROUTES)
def test_every_hash_of_an_amcache_path_is_checked(gateway, route, hashes):
    res = ROUTES[route](Cluster(n=2, hashes=hashes))["amcache"]
    assert res["status"] == "complete", res
    asked = {(a["path"], a.get("hash")) for a in gateway["sent"] if a.get("hash")}
    assert len(asked) == 2 * hashes


@pytest.mark.parametrize("page", [1, 2], ids=["first-page", "a-later-page"])
@pytest.mark.parametrize("name", AGG)
def test_a_page_of_only_some_shards_is_not_complete(gateway, name, page):
    res = _background(Cluster(n=1500, fail_page=page))[name]
    assert res["status"] == "failed", res
    assert res.get("checked", 0) == 1000 * (page - 1), res
    reason = res["reason"]
    assert "1 shard(s) failed: Trying to create too many buckets" in reason  # what failed
    assert "the values past it were not checked and have no stamp" in reason  # the meaning
    assert "Tell the examiner" in reason and "idx_status" in reason  # what to do, and where
    assert "--" not in reason  # no syntax


def _v1(cluster):
    mapped = {"host": {"properties": {"name": {"type": "keyword"}, "id": {"type": "keyword"}}}}
    cluster.indices.get_mapping.return_value = {
        "case-c1-evtx": {"mappings": {"properties": mapped}}
    }
    return case_scope._v1_pairs(cluster, "case-c1-evtx")


def test_every_pre_064_host_pair_is_read():
    pairs = _v1(Cluster(n=1200, hashes=2))
    assert len(pairs) == 2400 and len(set(pairs)) == 2400


def test_a_pre_064_page_of_only_some_shards_is_refused():
    with pytest.raises(case_scope.V1ReadIncomplete, match="1 shard\\(s\\) failed"):
        _v1(Cluster(n=1200, hashes=2, fail_page=2))


@pytest.mark.parametrize("step", [0.1, 0.239])  # 100 s and 239 s a 1,000-value page
def test_the_tool_call_stops_at_its_time_limit_and_says_what_it_left(gateway, step):
    gateway["clock"].step = step
    details = _tool(Cluster(n=ABOVE))
    paged = [t for t, name in gateway["at"] if name == "check_file"]
    assert 240 - step <= paged[-1] + step <= 240 + step + 1e-6, paged[-1]  # one check past it
    late = [name for t, name in gateway["at"] if t >= 240]
    assert set(late) <= {"check_service"}  # the service checks are not bounded yet
    assert 0 < sum(details[k]["checked"] for k in AGG) < ABOVE
    for k in AGG:
        reason = details[k]["reason"]
        assert details[k]["status"] == "failed", details[k]
        assert "stopped at the tool call's time limit after checking" in reason
        assert (
            "the rest get no stamp from this call, and a re-run stops at the same point" in reason
        )
        assert "Tell the examiner this case's values exceed one triage call" in reason
        assert "post-ingest background enrichment" in reason
        assert "idx_" not in reason and "--" not in reason  # no location, no syntax


def test_the_background_run_has_no_time_limit(gateway):
    gateway["clock"].step = 0.1  # the same pace runs past 240 s
    res = _background(Cluster(n=ABOVE))
    for k in AGG:
        assert res[k]["status"] == "complete" and res[k]["checked"] == ABOVE, res[k]


def test_values_the_gateway_breaker_left_unread_are_not_too_long(gateway, monkeypatch):
    def down(name, args, timeout=None):
        raise ConnectionError("gateway down")

    monkeypatch.setattr(tr, "call_tool", down)
    res = _background(Cluster(n=50))["registry_run"]
    assert res["status"] == "failed" and res["checked"] == 3, res
    assert "too_long" not in res and "256" not in res["reason"], res


def test_run_values_with_no_keyword_term_are_still_counted(gateway):
    res = _background(Cluster(n=50, unkeyed=2))["registry_run"]  # the control
    assert res["checked"] == 50 and res["too_long"] == 2, res


class SlowClear(Cluster):
    """Each by-query task runs `clear_for` seconds on the clock; each poll answers."""

    def __init__(self, clock, clear_for, **kw):
        super().__init__(**kw)
        self.clock, self.clear_for, self.started = clock, clear_for, 0.0
        self.limits = []  # each task request's own limit
        self.tasks = MagicMock()
        self.tasks.get.side_effect = self._task

    def update_by_query(self, index, body, **kw):
        if kw.get("wait_for_completion") is not False:
            return super().update_by_query(index, body, **kw)
        self.limits.append(kw.get("request_timeout"))
        self.started = self.clock.t
        return {"task": "n:1"}

    def _task(self, task_id, **kw):
        self.limits.append(kw.get("request_timeout"))
        done = self.clock.t - self.started >= self.clear_for
        return {"completed": done, "response": {"updated": 2}}


def _slow_clear(gateway, monkeypatch, clear_for):
    clock = gateway["clock"]
    monkeypatch.setattr(time, "sleep", lambda s: setattr(clock, "t", clock.t + s))
    return SlowClear(clock, clear_for, n=10)


def test_a_clear_still_running_at_the_time_limit_ends_the_tool_call(gateway, monkeypatch):
    cluster = _slow_clear(gateway, monkeypatch, clear_for=3600)
    details = _tool(cluster)
    assert gateway["clock"].t - 1000.0 <= 240 + 1  # one poll past it at most
    assert all(limit is not None and 0 < limit <= 240 for limit in cluster.limits)
    assert gateway["at"] == [(0.0, "get_health")]  # the versions, read first; no value checked
    assert set(details) == {"_reference_op", "_cleared"}  # nothing else starts
    reason = details["_cleared"]["reason"]
    assert details["_cleared"]["status"] == "failed"
    assert "stopped at the tool call's time limit while clearing retired stamps" in reason
    assert "the clear may still be running on the cluster" in reason
    assert "Tell the examiner" in reason and "post-ingest background enrichment" in reason
    assert "idx_" not in reason and "--" not in reason  # no location, no syntax


def test_a_clear_that_ends_at_the_time_limit_keeps_its_count(gateway, monkeypatch):
    cluster = _slow_clear(gateway, monkeypatch, clear_for=120)  # two tasks: done at 240 s
    details = _tool(cluster)
    assert gateway["clock"].t - 1000.0 == 240
    assert details["_cleared"] == {"status": "complete", "cleared": 4}  # it finished
    assert set(details) == {"_reference_op", "_cleared", "_stopped"}  # nothing else starts
    reason = details["_stopped"]["reason"]
    assert details["_stopped"]["status"] == "failed"
    assert "stopped at the tool call's time limit after clearing retired stamps" in reason
    assert "may still be running" not in reason
    assert "Tell the examiner" in reason and "post-ingest background enrichment" in reason
    assert "idx_" not in reason and "--" not in reason


def test_a_clear_inside_the_time_limit_goes_on_to_the_checks(gateway, monkeypatch):
    cluster = _slow_clear(gateway, monkeypatch, clear_for=5)
    details = _tool(cluster)
    assert details["_cleared"] == {"status": "complete", "cleared": 4}
    assert all(details[k]["checked"] == 10 for k in AGG)


def test_the_background_clear_keeps_its_own_wait(gateway, monkeypatch):
    cluster = _slow_clear(gateway, monkeypatch, clear_for=600)
    res = _background(cluster)
    assert res["_cleared"] == {"status": "complete", "cleared": 4}
    assert set(cluster.limits) == {None}  # the client's own limit


def test_the_refresh_before_the_checks_keeps_its_short_limit(gateway):
    cluster = Cluster(n=1)
    _tool(cluster)
    assert cluster.indices.refresh.call_args.kwargs.get("request_timeout") == 10
