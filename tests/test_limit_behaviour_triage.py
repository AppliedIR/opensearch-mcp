"""How the triage run keeps to the tool call's time limit when it maps the
checked-value field and lists each artifact's indices. The cluster is a
stand-in; the clock is the gateway fixture's, advanced only by the stand-in."""

# ruff: noqa: F811 (the gateway fixture is imported, then named as a test argument)

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from opensearchpy.exceptions import ConnectionTimeout, RequestError
from test_triage_every_value import ROUTES, Cluster, Mapped, gateway  # noqa: F401

from opensearch_mcp import case_scope, write_context
from opensearch_mcp import client as client_mod
from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote as tr

# -- the checked-value mapping


@pytest.mark.parametrize("silent", ["new", "old"], ids=["current part", "older part"])
def test_a_part_whose_listing_errors_is_still_read_beside_one_that_matches(silent):
    """A case read as two parts, each named when a listing finds an index in
    it: a listing that errors finds out nothing, so that part is still read,
    never dropped because the other part's listing matched."""
    (write_context.case_dir_for("two-part-case") / "CASE.yaml").write_text(
        "case_id: two-part-case\ncase_uuid: fedcba9876543210fedcba9876543210\nnaming_version: 1\n"
    )
    parts = {"new": "case-fedcba987654-*", "old": "case-two-part-case-*"}

    def listing(**kw):
        if kw["index"] == parts[silent]:
            raise ConnectionTimeout("TIMEOUT", "the listing got no answer", None)
        return {kw["index"].rstrip("*") + "evtx-host1": {}}

    client = MagicMock()
    client.indices.get.side_effect = listing
    got = case_scope.case_read_scope("two-part-case", client)
    assert got == f"{parts['new']},{parts['old']}", got
    assert parts[silent] in [c.kwargs["index"] for c in client.indices.get.call_args_list]


CONFLICT = "mapper [triage.value] cannot be changed from type [text] to [keyword]"


class TwoIndices(Mapped):
    """A case with two indices to map, case-c1-a and case-c1-b. `refuse`: the
    index whose put_mapping is refused for a field already mapped otherwise.
    `takes`: the seconds the first put_mapping takes on the clock."""

    def __init__(self, clock=None, refuse=None, takes=0.0, **kw):
        super().__init__(clock, **kw)
        self.refuse, self.takes = refuse, takes
        listed = [{"index": "case-c1-a"}, {"index": "case-c1-b"}]
        self.cat.indices.side_effect = lambda **k: self._log("list", k, listed)
        self.indices.put_mapping.side_effect = self._put

    def _put(self, **kw):
        first = not [what for what, _ in self.sent if what == "map"]
        self._log("map", kw, {})
        if first and self.clock is not None:
            self.clock.t += self.takes
        if kw["index"] == self.refuse:
            err = {"type": "illegal_argument_exception", "reason": CONFLICT}
            raise RequestError(400, "illegal_argument_exception", {"error": err, "status": 400})
        return {}


def _puts(cluster):
    return [c.kwargs["index"] for c in cluster.indices.put_mapping.call_args_list]


@pytest.mark.parametrize("route", ROUTES)
def test_a_mapping_the_index_refuses_leaves_the_run_incomplete(gateway, route):
    """A put_mapping refused for a reason other than the time limit is a step
    the run didn't do: the run is incomplete, and names that index only."""
    cluster = TwoIndices(gateway["clock"], refuse="case-c1-a")
    details = ROUTES[route](cluster)
    assert _puts(cluster) == ["case-c1-a", "case-c1-b"], _puts(cluster)
    failed, _ = tr.unfinished(details)
    assert "_mapped" in failed, (failed, details.get("_mapped"))
    assert "case-c1-a" in failed["_mapped"], failed["_mapped"]
    assert "case-c1-b" not in failed["_mapped"], failed["_mapped"]


def test_a_mapping_the_index_refuses_leaves_the_tool_call_incomplete(gateway):
    cluster = TwoIndices(gateway["clock"], refuse="case-c1-a")
    with patch.object(srv, "_get_os", return_value=cluster):
        reply = srv.idx_enrich_triage(case_id="c1")
    assert reply["status"] == "incomplete", reply["status"]
    assert "_mapped" in reply["failed_artifacts"], reply["failed_artifacts"]


def test_a_mapping_request_with_under_a_second_left_leaves_the_run_incomplete(gateway):
    """The first put_mapping leaves under a second: the second index isn't
    mapped, and the run's details name it."""
    clock = gateway["clock"]
    cluster = TwoIndices(clock, takes=9.5)
    start = clock.t
    res = tr.enrich_remote(cluster, "c1", deadline=start + 10, write_deadline=start + 60)
    assert _puts(cluster) == ["case-c1-a"], _puts(cluster)
    assert {"index": "case-c1-b", "error": tr._NOT_STARTED} in res["_mapped"], res["_mapped"]
    failed, _ = tr.unfinished(res)
    assert "_mapped" in failed and "case-c1-b" in failed["_mapped"], failed


# -- each artifact's listing keeps to the limit

FILES = ["shimcache", "amcache", "evtx_proc", "evtx_proc_path", "tasks", "vol_dlls"]
SERVICES = ["evtx_svc", "vol_svcs", "registry_svcs"]
WHOLE = "case-c1-*"


class SlowListings(Cluster):
    """Each listing of one artifact type's indices takes `takes` seconds on the
    clock, or times out at its limit when that is less, and is logged (start,
    limit, pattern). The whole case's listing answers at once."""

    def __init__(self, clock, takes):
        super().__init__(n=1)
        self.clock, self.takes, self.listed = clock, takes, []
        self.indices.get.side_effect = self._get
        self.cat = MagicMock()
        self.cat.indices.return_value = []

    def _get(self, index, **kw):
        limit = kw.get("request_timeout")
        self.listed.append((self.clock.t - 1000.0, limit, index))
        if index == WHOLE:
            return {"case-c1-x": {}}
        if limit is not None and self.takes > limit:
            self.clock.t += limit
            raise ConnectionTimeout("TIMEOUT", "timed out", None)
        self.clock.t += self.takes
        return {index.split(",")[0].rstrip("*") + "0": {}}


def _only_listings(monkeypatch, each=None):
    """Every check stubbed, so the run's time goes to listing each artifact's
    indices; returns the artifacts whose check started. `each(name)` runs as
    each check starts."""
    started = []

    def check(*a, **kw):
        name = kw.get("artifact_name") or a[4]
        started.append(name)
        if each:
            each(name)
        return {"status": "complete", "checked": 0}

    for name in ("_enrich_file_artifact", "_enrich_services"):
        monkeypatch.setattr(tr, name, check)
    for name in ("_clear_stamps", "_enrich_registry_persistence", "_enrich_registry_run_keys",
                 "_enrich_registry_check_file"):  # fmt: skip
        monkeypatch.setattr(tr, name, lambda *a, **kw: {"status": "complete"})
    return started


def _not_started(res):
    assert res["status"] == "failed", res
    assert "time limit" in res["reason"] and "Tell the examiner" in res["reason"], res
    assert "idx_" not in res["reason"], res


def _past(cluster, by):
    """Listings that could run past `by` (seconds into the run): none given a
    limit that ends by it."""
    return [
        (t, limit, index)
        for t, limit, index in cluster.listed
        if index != WHOLE and (limit is None or t + float(limit) > by + 1e-6)
    ]


def test_an_artifact_s_listing_keeps_to_the_time_limit(gateway, monkeypatch):
    """A listing waits only for what is left, and an artifact whose listing the
    limit stopped is named not started."""
    started = _only_listings(monkeypatch)
    clock = gateway["clock"]
    cluster = SlowListings(clock, takes=4)
    start = clock.t
    res = tr.enrich_remote(cluster, "c1", deadline=start + 30, write_deadline=start + 80)
    assert _past(cluster, 30) == [], _past(cluster, 30)
    assert all(isinstance(lim, client_mod.TimeLeft) for _, lim, ix in cluster.listed
               if ix != WHOLE), cluster.listed  # fmt: skip
    assert clock.t - start <= 30, clock.t - start
    assert started and started == FILES[: len(started)], started
    for name in FILES + SERVICES:
        if name not in started:
            _not_started(res[name])


def test_no_services_listing_starts_after_the_time_limit(gateway, monkeypatch):
    """The file checks end at the limit: no services listing starts after it,
    and each services step is named not started."""
    clock = gateway["clock"]
    start = clock.t

    def at_the_limit(name):
        if name == FILES[-1]:
            clock.t = start + 48

    started = _only_listings(monkeypatch, at_the_limit)
    cluster = SlowListings(clock, takes=0)
    res = tr.enrich_remote(cluster, "c1", deadline=start + 48, write_deadline=start + 98)
    after = [(t, index) for t, _, index in cluster.listed if t >= 48]
    assert after == [], after
    assert started == FILES, started
    for name in SERVICES:
        _not_started(res[name])


def test_the_background_listings_keep_the_client_limit(gateway, monkeypatch):
    started = _only_listings(monkeypatch)
    cluster = SlowListings(gateway["clock"], takes=4)
    tr.enrich_remote(cluster, "c1")
    assert {limit for _, limit, _ in cluster.listed} == {None}, cluster.listed
    assert started == FILES + SERVICES, started


class HangingListing(Cluster):
    """A cluster whose listing of a pattern holding `slow` hangs `takes` seconds:
    one with a limit times out at it. Every other listing finds nothing at once.
    `requests`: the searches and update_by_query calls made, in order."""

    def __init__(self, clock, slow, takes=30):
        super().__init__(n=1)
        self.clock, self.slow, self.takes = clock, slow, takes
        self.listed, self.requests = [], []
        self.indices.get.side_effect = self._get
        self.cat = MagicMock()
        self.cat.indices.return_value = []

    def _get(self, index, **kw):
        limit = kw.get("request_timeout")
        self.listed.append((self.clock.t - 1000.0, limit, index))
        if self.slow not in index:
            return {}
        if limit is not None:
            self.clock.t += float(limit)
            raise ConnectionTimeout("TIMEOUT", "timed out", None)
        self.clock.t += self.takes
        return {index.split(",")[0].rstrip("*") + "0": {}}

    def search(self, index, body, **kw):
        self.requests.append(("search", index))
        return super().search(index, body, **kw)

    def update_by_query(self, index, body, **kw):
        self.requests.append(("update_by_query", index))
        return super().update_by_query(index, body, **kw)


def test_a_slow_listing_of_the_whole_case_stops_the_tool_call_inside_its_limit(gateway):
    """The first listing, of the whole case, waits only for what is left; one
    the limit stops ends the call there, before any check, and says so."""
    clock = gateway["clock"]
    cluster = HangingListing(clock, WHOLE)
    start = clock.t
    res = tr.enrich_remote(cluster, "c1", deadline=start + 5, write_deadline=start + 55)
    assert clock.t - start <= 5, clock.t - start
    assert cluster.requests == [], cluster.requests
    stopped = {k: v for k, v in res.items() if isinstance(v, dict) and v.get("status") == "failed"}
    assert any("time limit" in v.get("reason", "") for v in stopped.values()), res


def test_a_listing_that_fails_at_the_time_limit_is_a_stop_not_a_match(gateway):
    """A listing the limit stopped before the clear found out nothing: the call
    ends there, nothing cleared and nothing checked, rather than reading on as
    if the listing had matched."""
    clock = gateway["clock"]
    cluster = HangingListing(clock, "evtx")
    start = clock.t
    res = tr.enrich_remote(cluster, "c1", deadline=start + 5, write_deadline=start + 55)
    assert clock.t - start <= 5, clock.t - start
    assert cluster.requests == [], cluster.requests
    assert res["_cleared"]["status"] == "failed", res["_cleared"]


def _own_case(tmp_path, monkeypatch, case_yaml: str) -> None:
    """Case c1 in a directory of this row's own, with `case_yaml` as its CASE.yaml: not
    the session's shared one, which an earlier test's ingest may have given an identity."""
    case_dir = tmp_path / "c1"
    case_dir.mkdir()
    (case_dir / "CASE.yaml").write_text(case_yaml)
    monkeypatch.setattr(write_context, "case_dir_for", lambda c: case_dir if c == "c1" else None)


def test_a_listing_that_fails_inside_the_time_limit_is_read_as_before(
    gateway, tmp_path, monkeypatch
):
    """The control: a listing that fails at once, well inside the limit, may
    match: that part is named, as with no limit."""
    _own_case(tmp_path, monkeypatch, "case_id: c1\n")
    client = MagicMock()
    client.indices.get.side_effect = ConnectionTimeout("TIMEOUT", "timed out", None)
    got = case_scope.case_read_scope("c1", client, "evtx")
    assert got.split(",")[0] == "case-c1-evtx-*", got


C1_UUID = "0123456789abcdef0123456789abcdef"


def test_a_listing_that_fails_inside_the_time_limit_is_read_as_before_in_a_case_with_its_uuid(
    gateway, tmp_path, monkeypatch
):
    """The control, in a case that has written under its identity (case_uuid), as a
    real case has: each part's listing fails at once, well inside the limit, so each
    may match and is named, as with no limit: the current part first, then the part
    from before 0.6.4."""
    _own_case(tmp_path, monkeypatch, f"case_id: c1\ncase_uuid: {C1_UUID}\nnaming_version: 1\n")
    client = MagicMock()
    client.indices.get.side_effect = ConnectionTimeout("TIMEOUT", "timed out", None)
    got = case_scope.case_read_scope("c1", client, "evtx")
    assert got.split(",") == ["case-0123456789ab-evtx-*", "case-c1-evtx-*"], got


def test_the_persistence_rules_listing_keeps_to_the_time_limit(gateway):
    """A listing the limit stops starts no rule, and is named not started."""
    clock = gateway["clock"]
    cluster = HangingListing(clock, "registry")
    start = clock.t
    res = tr._enrich_registry_persistence(cluster, tr._CaseIndices("c1", cluster), None, start + 5)
    assert clock.t - start <= 5, clock.t - start
    assert cluster.requests == [], cluster.requests
    _not_started(res)


REGISTRY_READS = {
    "registry_run": lambda c, ix, by: tr._enrich_registry_run_keys(c, ix, None, by, by + 50),
    "registry_netsh": lambda c, ix, by: tr._enrich_registry_check_file(
        c, ix, {"match_all": {}}, "ValueData", "registry_netsh", deadline=by,
        write_deadline=by + 50,
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", REGISTRY_READS)
def test_a_registry_value_read_s_listing_keeps_to_the_time_limit(gateway, name):
    """A registry value read whose listing the limit stopped replies as one
    stopped before its first page."""
    clock = gateway["clock"]
    cluster = HangingListing(clock, "registry")
    start = clock.t
    res = REGISTRY_READS[name](cluster, tr._CaseIndices("c1", cluster), start + 5)
    assert clock.t - start <= 5, clock.t - start
    assert cluster.requests == [], cluster.requests
    assert res["status"] == "failed" and "time limit" in res["reason"], res


def test_the_background_run_s_every_listing_keeps_the_client_limit(gateway):
    """The guard: with no deadline, no listing on the run's path carries a limit."""
    cluster = HangingListing(gateway["clock"], "none-such")
    tr.enrich_remote(cluster, "c1")
    assert {limit for _, limit, _ in cluster.listed} == {None}, cluster.listed
    named = {index for _, _, index in cluster.listed}
    assert {WHOLE, "case-c1-evtx-*", "case-c1-registry-*"} <= named, named
