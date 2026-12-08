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

from opensearch_mcp import case_scope, ops
from opensearch_mcp import client as client_mod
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
            if "ValueData.keyword" in str(body.get("query")):  # the count of the unkeyed
                return {"hits": {"hits": [], "total": {"value": self.unkeyed}}}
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
    assert late == []  # nothing is checked after it, the service checks included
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
    assert set(details) == {"_reference_op", "_cleared", "_mapped"}  # nothing else starts
    assert [m["error"] for m in details["_mapped"]] == [tr._NOT_STARTED]  # named, not done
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
    assert set(details) == {"_reference_op", "_cleared", "_stopped", "_mapped"}  # nothing else
    assert [m["error"] for m in details["_mapped"]] == [tr._NOT_STARTED]  # named, not done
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


class Mapped(Cluster):
    """A case with one index to map. Each mapping request and each stamp write is
    logged in order, with its request limit and, given a clock, the seconds into the
    run it was sent at; the clear's own requests are not."""

    def __init__(self, clock=None, **kw):
        super().__init__(**kw)
        self.clock, self.sent, self.at = clock, [], []  # (what, request limit); its time
        self.cat = MagicMock()
        self.cat.indices.side_effect = lambda **k: self._log("list", k, [{"index": "case-c1-0"}])
        self.indices.put_mapping.side_effect = lambda **k: self._log("map", k, {})

    def _log(self, what, kw, answer):
        self.sent.append((what, kw.get("request_timeout")))
        self.at.append(self.clock.t - 1000.0 if self.clock else None)
        return answer

    def update_by_query(self, index, body, **kw):
        if "for (f in params.f)" not in str(body):  # a stamp write, not the clear's script
            self._log("write", kw, None)
        return super().update_by_query(index, body, **kw)


class Confirms(Mapped):
    """Mapped, whose listing names one index of each artifact the run stamps, under
    the case's own prefix, so the run maps each and confirms it; `stamped` keeps the
    listed indices each stamp write reached."""

    ARTIFACTS = ("shimcache", "amcache", "evtx", "tasks", "vol-dlllist", "registry")

    def __init__(self, **kw):
        super().__init__(**kw)
        self.listed, self.stamped = [], set()
        self.cat.indices.side_effect = lambda **k: self._log("list", k, self._names(k["index"]))

    def _names(self, expression):
        prefix = expression.split(",")[0].rstrip("*")
        self.listed = [f"{prefix}{a}-h1" for a in self.ARTIFACTS]
        return [{"index": n} for n in self.listed]

    def update_by_query(self, index, body, **kw):
        if "for (f in params.f)" not in str(body):
            self.stamped.update(n for n in self.listed if ops.reaches(index, n))
        return super().update_by_query(index, body, **kw)


@pytest.mark.parametrize(
    "stand_in",
    [Mapped, pytest.param(Confirms, marks=pytest.mark.stamp_gate, id="the-real-stamp-gate")],
)
@pytest.mark.parametrize("route", ROUTES)
def test_the_value_is_mapped_before_the_first_stamp_is_written(gateway, route, stand_in):
    cluster = stand_in(n=10)
    res = ROUTES[route](cluster)
    order = [what for what, _ in cluster.sent]
    assert "map" in order and "write" in order, order
    assert order.index("map") < order.index("write"), order
    assert "_unstamped" not in res, res["_unstamped"]
    assert stand_in is Mapped or cluster.stamped, cluster.sent  # stamps reached the confirmed


@pytest.mark.parametrize("spent", [0, 210], ids=["all-of-it-left", "30-s-left"])
def test_the_tool_calls_mapping_waits_only_for_what_is_left(gateway, monkeypatch, spent):
    """Each mapping request waits what is left of the 240 s when it is sent, at most
    the client's 120: with 30 s left, 30, which a fixed limit would not give."""
    clock = gateway["clock"]

    def clear(*a):  # the clear takes `spent` seconds
        clock.t += spent
        return {"status": "complete", "cleared": 0}

    monkeypatch.setattr(tr, "_clear_stamps", clear)
    cluster = Mapped(clock=clock, n=10)
    _tool(cluster)
    sent = [(at, x) for (what, x), at in zip(cluster.sent, cluster.at) if what in ("list", "map")]
    assert sent and all(isinstance(x, client_mod.TimeLeft) for _, x in sent), sent
    assert all(x == min(client_mod.REQUEST_TIMEOUT, 240 - at) for at, x in sent), sent
    assert all(at == spent for at, _ in sent), sent  # sent right after the clear


PROBE = 10  # seconds the index refresh and the mapping after it share, in a background run
REFRESH = 4  # seconds a slow index refresh takes of them


def _slow_refresh(cluster, clock, seconds):
    def refresh(**kw):
        clock.t += seconds

    cluster.indices.refresh.side_effect = refresh


def test_the_background_mapping_waits_only_for_what_the_refresh_left(gateway):
    """A background run has no time limit of its own: its mapping requests wait
    only what the index refresh left of the probe limit they share, not the
    client's own limit each. No deadline goes with them: a timeout there is a
    cluster not answering, not a time limit's cut."""
    clock = gateway["clock"]
    cluster = Mapped(clock=clock, n=10)
    _slow_refresh(cluster, clock, REFRESH)
    _background(cluster)
    limits = [x for what, x in cluster.sent if what in ("list", "map")]
    assert limits and all(isinstance(x, client_mod.TimeLeft) for x in limits), limits
    assert all(x.by is None and x == PROBE - REFRESH for x in limits), limits


@pytest.mark.parametrize("cut", ["while mapping", "by the refresh"])
def test_a_background_mapping_the_probe_limit_cuts_leaves_the_mapping_as_it_was(gateway, cut):
    """Cut by the probe limit, a background run's mapping leaves each index's
    mapping as it was (at most one request an index, none sent again, none sent
    once the refresh has used the limit), ends within the probe limit, and the
    run goes on and returns, naming the mapping not done, with no error raised."""
    from opensearchpy import ConnectionTimeout

    clock = gateway["clock"]
    cluster = Mapped(clock=clock, n=10)
    _slow_refresh(cluster, clock, REFRESH if cut == "while mapping" else PROBE - 0.5)

    def put_mapping(**kw):  # the cluster doesn't answer: the request waits its limit
        cluster._log("map", kw, None)
        clock.t += kw.get("request_timeout") or 10  # none given: the client's own 10 s
        raise ConnectionTimeout("TIMEOUT", "timed out", None)

    cluster.indices.put_mapping.side_effect = put_mapping
    res = _background(cluster)
    sent = [(what, at, x) for (what, x), at in zip(cluster.sent, cluster.at)]
    mapping = [(at, x) for what, at, x in sent if what in ("list", "map")]
    assert all(at + (x or 10) <= PROBE for at, x in mapping), sent
    assert [w for w, _, _ in sent].count("map") == (cut == "while mapping"), sent
    assert "error" not in res, res
    (named,) = res["_mapped"]
    if cut == "while mapping":
        assert named["index"] == "case-c1-0" and "ConnectionTimeout" in named["error"], named
    else:
        assert named["error"].startswith("not started:"), named


EACH = 4  # seconds the cluster takes to map one index


def test_a_background_mapping_the_probe_limit_cuts_part_way_keeps_each_index_whole(gateway):
    """Three indices to map, each taking 4 s, after a refresh that took 1.5 s of the
    probe limit: the first two are mapped and keep it, the third is not started and
    keeps the mapping it had. One request an index at most, the mapping ends within
    the probe limit, and the run returns with no error raised."""
    from opensearchpy import ConnectionTimeout

    clock = gateway["clock"]
    cluster = Mapped(clock=clock, n=10)
    _slow_refresh(cluster, clock, 1.5)
    names = ["case-c1-0", "case-c1-1", "case-c1-2"]
    mappings = dict.fromkeys(names, "text")  # each index's mapping before the run
    cluster.cat.indices.side_effect = lambda **k: cluster._log(
        "list", k, [{"index": n} for n in names]
    )
    done = []  # the time each mapping request ended

    def put_mapping(index, **kw):
        cluster._log("map", kw, None)
        limit = kw.get("request_timeout") or 10  # none given: the client's own 10 s
        clock.t += min(EACH, limit)
        done.append(clock.t - 1000.0)
        if limit < EACH:
            raise ConnectionTimeout("TIMEOUT", "timed out", None)
        mappings[index] = "keyword"
        return {}

    cluster.indices.put_mapping.side_effect = put_mapping
    res = _background(cluster)
    assert mappings == {"case-c1-0": "keyword", "case-c1-1": "keyword", "case-c1-2": "text"}
    tried = [c.kwargs["index"] for c in cluster.indices.put_mapping.call_args_list]
    assert len(tried) == len(set(tried)), tried
    assert done and max(done) <= PROBE, done
    assert "error" not in res, res
    (named,) = res["_mapped"]
    assert named["index"] == "case-c1-2" and named["error"].startswith("not started:"), named


def test_a_mapping_the_time_limit_leaves_no_time_for_is_not_started(gateway, monkeypatch):
    gateway["clock"].step = 1.25  # the versions' read; the clear then ends 0.75 s before 240
    cluster = _slow_clear(gateway, monkeypatch, clear_for=119)  # two tasks: done at 239.25 s
    cluster.cat = MagicMock()
    cluster.cat.indices.return_value = [{"index": "case-c1-x-0"}]
    details = _tool(cluster)
    assert details["_cleared"] == {"status": "complete", "cleared": 4}  # inside the limit
    assert [m["error"] for m in details["_mapped"]] == [tr._NOT_STARTED], details["_mapped"]
    assert not cluster.cat.indices.called and not cluster.indices.put_mapping.called


class SlowPages(Cluster):
    """Each composite page takes its whole request limit on the clock and times out,
    from page `hang` on; the pages before it answer at once."""

    def __init__(self, clock, hang=1, **kw):
        super().__init__(**kw)
        self.clock, self.hang, self.pages = clock, hang, []  # (start, limit) of each page

    def search(self, index, body, **kw):
        if "composite" not in str(body.get("aggs")):
            return super().search(index, body, **kw)
        limit = kw.get("request_timeout")
        self.pages.append((self.clock.t - 1000.0, limit))
        if len(self.pages) >= self.hang:
            from opensearchpy import ConnectionTimeout

            self.clock.t += limit or 120
            raise ConnectionTimeout("TIMEOUT", "timed out", None)
        return super().search(index, body, **kw)


def test_each_page_of_the_tool_call_waits_only_for_what_is_left(gateway):
    gateway["clock"].step = 0.1  # 100 s a 1,000-value page
    cluster = SlowPages(gateway["clock"], hang=10**6, n=ABOVE)
    _tool(cluster)
    assert cluster.pages and all(0 < limit <= max(1.0, 240 - t) for t, limit in cluster.pages)
    assert all(limit <= 120 for _, limit in cluster.pages)  # never past the request limit


def test_a_page_that_hangs_at_the_time_limit_is_a_stop_not_a_search_error(gateway):
    gateway["clock"].step = 0.2  # the first page's checks take 200 s
    cluster = SlowPages(gateway["clock"], hang=2, n=ABOVE)
    details = _tool(cluster)
    start, limit = cluster.pages[1]
    assert 200 <= start < 240 and limit == pytest.approx(240 - start)
    assert gateway["clock"].t - 1000.0 <= 240 + 1
    for k in AGG:
        if k in details and details[k].get("status") == "failed":
            assert "stopped at the tool call's time limit" in details[k]["reason"], details[k]


def test_the_background_pages_keep_the_client_limit(gateway):
    cluster = SlowPages(gateway["clock"], hang=10**6, n=10)
    _background(cluster)
    assert cluster.pages and {limit for _, limit in cluster.pages} == {None}


class SlowWrites(Cluster):
    """Each stamp write runs `write_for` seconds on the clock, and its values'
    stamps land only when it finishes. Every request is logged with its limit."""

    def __init__(self, clock, write_for, **kw):
        super().__init__(**kw)
        self.clock, self.write_for = clock, write_for
        self.stamped, self.running, self.requests, self.write_limits = {}, {}, [], []
        self.tasks = MagicMock()
        self.tasks.get.side_effect = self._task

    def _log(self, kw):
        self.requests.append((self.clock.t - 1000.0, kw.get("request_timeout")))

    def search(self, index, body, **kw):
        self._log(kw)
        return super().search(index, body, **kw)

    def update_by_query(self, index, body, **kw):
        self._log(kw)
        params = body.get("script", {}).get("params", {})
        if kw.get("wait_for_completion") is not False or "verdict" not in params:
            return {"updated": 0}  # the clear and the rules: nothing this stand-in stamps
        query = body["query"]
        terms = query["terms"] if "terms" in query else query["bool"]["filter"][0]["terms"]
        self.write_limits.append(kw.get("request_timeout"))
        task = f"n:{len(self.running) + 1}"
        self.running[task] = (self.clock.t, next(iter(terms.values())), params["verdict"])
        return {"task": task}

    def _task(self, task_id, **kw):
        self._log(kw)
        self.write_limits.append(kw.get("request_timeout"))
        started, values, verdict = self.running[task_id]
        if self.clock.t - started < self.write_for:
            return {"completed": False}
        self.stamped.update(dict.fromkeys(values, verdict))
        return {"completed": True, "response": {"updated": len(values)}}


def _slow_writes(gateway, monkeypatch, write_for, n=ABOVE):
    clock = gateway["clock"]
    clock.step = 0.1  # the reads stop at 240 s, with some 2,400 values checked
    monkeypatch.setattr(time, "sleep", lambda s: setattr(clock, "t", clock.t + s))
    return SlowWrites(clock, write_for, n=n)


def test_values_checked_by_the_time_limit_are_written_after_it(gateway, monkeypatch):
    cluster = _slow_writes(gateway, monkeypatch, write_for=2)
    res = _tool(cluster)["shimcache"]
    assert 0 < res["checked"] < ABOVE
    assert res["enriched"] == res["checked"] == len(cluster.stamped)
    assert set(cluster.stamped.values()) == {"SUSPICIOUS"}
    assert "write_failures" not in res and "unwritten_at_time_limit" not in res
    assert max(t for t, _ in cluster.requests) > 240  # written after the reads stopped


def test_an_early_write_keeps_the_request_limit(gateway, monkeypatch):
    cluster = _slow_writes(gateway, monkeypatch, write_for=2, n=1200)  # reads end near 120 s
    res = _tool(cluster)["shimcache"]
    assert res["enriched"] == res["checked"] == 1200 == len(cluster.stamped)
    assert max(cluster.write_limits) == tr.REQUEST_TIMEOUT  # not the 170 s or so left


def test_writes_still_running_at_the_write_limit_are_named_and_nothing_runs_after_it(
    gateway, monkeypatch
):
    cluster = _slow_writes(gateway, monkeypatch, write_for=20)  # two writes fit after 240 s
    details = _tool(cluster)
    assert all(
        t <= 290 and (limit is None or t + limit <= 290 + 1e-6) for t, limit in cluster.requests
    ), max(cluster.requests)
    assert [name for t, name in gateway["at"] if t >= 240] == []
    res = details["shimcache"]
    n, written = res["checked"], len(cluster.stamped)
    assert res["enriched"] == written == 1000  # only the writes that returned
    assert res["write_failures"] == n - written
    cut = res["unwritten_at_time_limit"]
    assert len(cut) == len(range(0, n, 500)) - 2
    assert cut[0] == f"SUSPICIOUS values 1001-1500 of {n}, {tr._CUT_OFF}"
    assert all(c.endswith((tr._CUT_OFF, tr._NOT_STARTED)) for c in cut)
    reason = res["reason"]
    assert res["status"] == "failed" and f"(SUSPICIOUS {n - written})" in reason
    assert f"{len(cut)} of those writes were stopped by the tool call's time limit" in reason
    assert "named in unwritten_at_time_limit" in reason and "Tell the examiner" in reason
    assert "a re-run writes the same verdicts" in reason and "--" not in reason
    for k in ("evtx_svc", "vol_svcs", "registry_svcs"):
        assert details[k]["status"] == "failed", details[k]
        assert details[k]["reason"].startswith("not started: the tool call's time limit")
    cluster.write_for = 0  # a re-run on a cluster that keeps up writes the same verdicts
    again = _tool(cluster)["shimcache"]
    assert again["enriched"] == again["checked"] == len(cluster.stamped) >= n
    assert set(cluster.stamped.values()) == {"SUSPICIOUS"}


def test_no_write_starts_that_its_first_poll_would_cut(gateway, monkeypatch):
    cluster = _slow_writes(gateway, monkeypatch, write_for=20, n=20000)
    gateway["clock"].step = 0.01  # every value read by 200 s: some 36 writes are left
    res = _tool(cluster)["shimcache"]
    starts = sorted(t - 1000.0 for t, _, _ in cluster.running.values())
    assert starts and starts[-1] <= 290 - 2, starts  # each had a poll and a second left
    cut = res["unwritten_at_time_limit"]
    assert [c.endswith(tr._CUT_OFF) for c in cut[:5]] == [True, False, False, False, False]
    assert all(c.endswith(tr._NOT_STARTED) for c in cut[1:5])
    stopped = len(range(0, res["checked"], 500)) - (len(starts) - 1)  # all but those written
    assert cut[5:] == [f"and {stopped - 5} more"]  # named once, in the counts only
    assert f"{stopped} of those writes were stopped" in res["reason"]
    assert "values" not in res["reason"] and len(res["reason"]) < 600, res["reason"]


@pytest.mark.parametrize(
    "failure, named",
    [(RuntimeError("3 documents failed"), []), (TimeoutError(), [tr._CUT_OFF])],
    ids=["failed", "timed-out"],
)
def test_a_write_that_fails_near_the_write_limit_keeps_its_own_reason(gateway, failure, named):
    clock, client = gateway["clock"], MagicMock()
    by = clock.t + 5

    def fails(**kw):
        clock.t = by - 0.5
        raise failure

    client.update_by_query.side_effect = fails
    unwritten, cut = {}, []
    done = tr._stamp_by_hash(
        client, "case-c1-amcache", "p.keyword", "h.keyword",
        {"a.exe": {"": {"verdict": "SUSPICIOUS"}}}, unwritten=unwritten, by=by, cut=cut,
    )  # fmt: skip
    assert done == (0, 1) and unwritten == {"SUSPICIOUS": 1}
    assert cut == [f"values 1-1 of 1 by hash, {why}" for why in named]


def test_the_background_writes_keep_their_own_wait(gateway, monkeypatch):
    cluster = _slow_writes(gateway, monkeypatch, write_for=20)
    res = _background(cluster)["shimcache"]
    assert res["status"] == "complete" and res["enriched"] == ABOVE, res
    assert set(cluster.write_limits) == {None}  # the client's own


class HangingValueWrites(Cluster):
    """Each registry value's stamp write takes its whole request limit and times out."""

    def __init__(self, clock, **kw):
        super().__init__(**kw)
        self.clock, self.limits = clock, []

    def update_by_query(self, index, body, **kw):
        if "verdict" not in body.get("script", {}).get("params", {}):
            return super().update_by_query(index, body, **kw)
        from opensearchpy import ConnectionTimeout

        self.limits.append(kw.get("request_timeout"))
        self.clock.t += kw.get("request_timeout") or 120
        raise ConnectionTimeout("TIMEOUT", "timed out", None)


@pytest.mark.parametrize("name", ["registry_run", "registry_activestub"])
def test_a_registry_value_write_ends_by_the_write_limit_and_is_named(gateway, name):
    cluster = HangingValueWrites(gateway["clock"], n=2)
    by = gateway["clock"].t + 5
    if name == "registry_run":
        res = tr._enrich_registry_run_keys(cluster, "c1", write_deadline=by)
    else:
        res = tr._enrich_registry_check_file(
            cluster, "c1", {"match_all": {}}, "ValueData", name, write_deadline=by
        )
    first, second = cluster.values
    assert cluster.limits == [5]  # the second value's write never started
    assert isinstance(cluster.limits[0], client_mod.TimeLeft)  # its retries share those 5 s
    assert res["unwritten_at_time_limit"] == [
        f"the value {first!r}, {tr._CUT_OFF}",
        f"the value {second!r}, {tr._NOT_STARTED}",
    ]
    assert res["write_failures"] == 2 and res["enriched"] == 0 and res["status"] == "failed"


SERVICES = ("evtx_svc", "vol_svcs", "registry_svcs")


def _services_seen(monkeypatch) -> list:
    """The (deadline, write_deadline) each services step is given."""
    seen, real = [], tr._enrich_services

    def spy(*a, **kw):
        seen.append((kw.get("deadline"), kw.get("write_deadline")))
        return real(*a, **kw)

    monkeypatch.setattr(tr, "_enrich_services", spy)
    return seen


def test_each_services_step_gets_the_tool_call_s_limits(gateway, monkeypatch):
    seen = _services_seen(monkeypatch)
    _tool(Cluster(n=1))  # the clock stands at the call's start: 1000 s
    assert seen == [(1240.0, 1290.0)] * len(SERVICES)


def test_the_background_services_steps_keep_no_limit(gateway, monkeypatch):
    seen = _services_seen(monkeypatch)
    _background(Cluster(n=1))
    assert seen == [(None, None)] * len(SERVICES)


class Services(Cluster):
    """`services` 7045 records, one service each, read in one page; `n` file values.
    Each service's stamp write answers at once and is logged with its limit."""

    def __init__(self, services=1, n=0):
        super().__init__(n=n)
        self.services = [f"s{i}" for i in range(services)]
        self.limits = []

    def search(self, index, body, **kw):
        if "event.code" in str(body) and not body.get("aggs"):
            hits = [
                {"_id": f"e{i}", "_source": {"winlog.event_data": {"ServiceName": name}}}
                for i, name in enumerate(self.services)
            ]
            return {"hits": {"hits": hits}}
        return super().search(index, body, **kw)

    def update_by_query(self, index, body, **kw):
        params = body.get("script", {}).get("params", {})
        if "verdict" not in params or "ids" not in body.get("query", {}):
            return super().update_by_query(index, body, **kw)
        self.limits.append(kw.get("request_timeout"))
        return self._stamp(kw)

    def _stamp(self, kw):
        return {"updated": 1}


class HangingServiceWrites(Services):
    """Each service's stamp write takes its whole request limit and times out."""

    def __init__(self, clock, services=1):
        super().__init__(services)
        self.clock = clock

    def _stamp(self, kw):
        from opensearchpy import ConnectionTimeout

        self.clock.t += kw.get("request_timeout") or 120
        raise ConnectionTimeout("TIMEOUT", "timed out", None)


def _slow_service_checks(gateway, monkeypatch, each):
    """Each check_service call takes `each` seconds on the clock; check_file none."""
    clock, real = gateway["clock"], tr.call_tool

    def call_tool(name, args, timeout=None):
        answer = real(name, args, timeout)
        if name == "check_service":
            clock.t += each
        return answer

    monkeypatch.setattr(tr, "call_tool", call_tool)


def test_service_checks_stop_at_the_time_limit_and_say_what_they_left(gateway, monkeypatch):
    """A services step started just before the limit asks no service after it."""
    _slow_service_checks(gateway, monkeypatch, each=2)
    cluster, start = Services(10), gateway["clock"].t
    res = tr.enrich_remote(cluster, "c1", deadline=start + 5, write_deadline=start + 50)
    asked = [t for t, name in gateway["at"] if name == "check_service"]
    assert asked == [0.0, 2.0, 4.0]  # none starts at or after the limit
    svc = res["evtx_svc"]
    assert svc["status"] == "failed", svc
    assert (svc["checked"], svc.get("not_asked"), svc["enriched"]) == (3, 7, 3), svc
    assert cluster.limits and all(0 < w <= tr.REQUEST_TIMEOUT for w in cluster.limits)
    reason = svc["reason"]
    assert "stopped at the tool call's time limit after checking 3 of 10 services" in reason
    assert "Tell the examiner" in reason and "post-ingest background enrichment" in reason
    assert "idx_" not in reason and "--" not in reason  # no location, no syntax


def test_services_left_unasked_and_tasks_with_nothing_to_send_keep_their_own_keys(
    gateway, monkeypatch
):
    """not_asked: services the time limit left unasked; not_checked: task values that
    name nothing to send. One run has both, and neither key carries the other's count."""
    _slow_service_checks(gateway, monkeypatch, each=2)
    start = gateway["clock"].t
    res = tr.enrich_remote(Services(10, n=1), "c1", deadline=start + 5)
    assert "not_checked" in res["tasks"] and "not_asked" not in res["tasks"], res["tasks"]
    assert res["evtx_svc"].get("not_asked") == 7 and "not_checked" not in res["evtx_svc"]


def test_a_service_stamp_write_ends_by_the_write_limit_and_is_named(gateway):
    clock = gateway["clock"]
    cluster = HangingServiceWrites(clock)
    start = clock.t
    res = tr.enrich_remote(cluster, "c1", deadline=start + 240, write_deadline=start + 5)
    assert cluster.limits[:1] == [5], cluster.limits  # the first service's write: 5 s left
    assert isinstance(cluster.limits[0], client_mod.TimeLeft)  # its retries share those 5 s
    svc = res["evtx_svc"]
    assert svc.get("unwritten_at_time_limit") == [f"the service 's0', {tr._CUT_OFF}"], svc
    assert svc["write_failures"] == 1 and svc["enriched"] == 0 and svc["status"] == "failed"
    assert clock.t <= start + 5 + 1e-6  # nothing waited past the write limit


def test_a_service_stamp_with_no_time_left_is_named_not_a_gateway_failure(gateway):
    """A stamp that can't finish by the write limit doesn't start: it is counted
    unwritten and named, and the checks after it go on."""
    clock = gateway["clock"]
    cluster = HangingServiceWrites(clock, services=4)
    start = clock.t
    res = tr.enrich_remote(cluster, "c1", deadline=start + 240, write_deadline=start + 0.5)
    assert cluster.limits == []  # no service stamp was sent
    asked = [a["service_name"] for a in gateway["sent"] if "service_name" in a]
    assert asked[:4] == ["s0", "s1", "s2", "s3"]  # every check ran: no breaker
    svc = res["evtx_svc"]
    assert svc.get("unwritten_at_time_limit") == [
        f"the service 's{i}', {tr._NOT_STARTED}" for i in range(4)
    ], svc
    assert svc["status"] == "failed" and svc.get("write_failures") == 4, svc
    assert "consecutive gateway call failures" not in svc["reason"]


def test_the_health_probe_s_time_counts_against_the_tool_call_s_limits(gateway, monkeypatch):
    """The probe that hands the tool its client runs on the call's clock: a slow
    one leaves less time for the checks and the writes, never more."""
    clock, cluster = gateway["clock"], Cluster(n=1)
    given, real = [], tr.enrich_remote

    def slow_probe(by=None):
        clock.t += 40  # the cluster's health check answered after 40 s
        return cluster

    def spy(*a, **kw):
        given.append((kw.get("deadline"), kw.get("write_deadline")))
        return real(*a, **kw)

    monkeypatch.setattr(srv, "_get_os", slow_probe)
    monkeypatch.setattr(tr, "enrich_remote", spy)
    srv.idx_enrich_triage(case_id="c1")  # the call starts at 1000 s
    assert given == [(1240.0, 1290.0)]


class SlowScroll(Services):
    """`pages` pages of one 7045 record each, read through a scroll; each later page
    takes 2 s on the clock, or its whole limit when that is less. Each read request's
    limit is kept in `reads`, by kind."""

    def __init__(self, clock, pages=10):
        super().__init__(services=0)
        self.clock, self.pages, self.reads, self.sent = clock, pages, [], 0

    def _page(self):
        i, self.sent = self.sent, self.sent + 1
        src = {"winlog.event_data": {"ServiceName": f"s{i}"}}
        hits = [{"_id": f"e{i}", "_source": src}] if i < self.pages else []
        return {"_scroll_id": "sc", "hits": {"hits": hits}}

    def search(self, index, body, **kw):
        if "event.code" in str(body) and not body.get("aggs"):
            self.reads.append(("search", kw.get("request_timeout")))
            return self._page()
        return super().search(index, body, **kw)

    def scroll(self, scroll_id, scroll, **kw):
        limit = kw.get("request_timeout")
        self.reads.append(("scroll", limit))
        self.clock.t += min(2, limit or 2)
        return self._page()

    def clear_scroll(self, scroll_id, **kw):
        self.reads.append(("clear", kw.get("request_timeout")))


def test_a_slow_services_read_ends_at_the_time_limit_and_says_so(gateway):
    """Each page of a services read waits only for what is left of the tool call's
    limit, and none starts past it: a read still going there stops, asks about no
    service, and says so."""
    clock = gateway["clock"]
    cluster, start = SlowScroll(clock), clock.t
    res = tr.enrich_remote(cluster, "c1", deadline=start + 5, write_deadline=start + 50)
    assert clock.t <= start + 5 + 1e-6, clock.t - start  # no page waited past the limit
    assert [kind for kind, _ in cluster.reads][-1] == "clear", cluster.reads
    limits = [w for _, w in cluster.reads]
    assert all(isinstance(w, client_mod.TimeLeft) and w <= 5 for w in limits), cluster.reads
    assert not [a for a in gateway["sent"] if "service_name" in a]  # no service asked
    svc = res["evtx_svc"]
    assert svc["status"] == "failed", svc
    reason = svc["reason"]
    assert reason.startswith("stopped at the tool call's time limit while reading the services"), (
        reason
    )
    assert "Tell the examiner" in reason and "post-ingest background enrichment" in reason
