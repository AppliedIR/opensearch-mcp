"""The triage tool call's first connection keeps to its time limit.

A tool's first verified connection probes the cluster and installs the
templates, which give the active case's indices the stamp's fields. Triage
passes its time limit: the probe and the stamp fields keep to it, an install
the limit cuts short isn't recorded as done (the next call of any tool
completes it), and the cut is named in triage's reply. Every other tool's
first call is unchanged.
"""

from __future__ import annotations

import json
import time
from unittest.mock import MagicMock

import pytest
from opensearchpy.exceptions import ConnectionTimeout, RequestError

from opensearch_mcp import client as client_mod
from opensearch_mcp import mappings as mp
from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote as tr

C12 = "0123456789ab"
CASE_INDEX = f"case-{C12}-evtx-host1"
AGAIN = "; it will be tried again on the next call"


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _cluster(clock, takes, templates_take=0.0):
    """A cluster whose stamp-field mapping takes `takes` seconds, or times out
    at its limit when that is less; each one is logged (start, limit). Its
    first template install takes `templates_take` seconds."""
    c = MagicMock()
    c.indices.simulate_index_template.return_value = {}
    c.indices.get_mapping.return_value = {}
    c.ingest.simulate.return_value = {"docs": []}
    c.cat.indices.return_value = [{"index": CASE_INDEX}]
    c.stamps = []

    def put_index_template(**kw):
        if not c.indices.put_index_template.call_count - 1:
            clock.t += templates_take
        return {"acknowledged": True}

    c.indices.put_index_template.side_effect = put_index_template

    def put_mapping(index, body, request_timeout=None, **kw):
        if not set(mp.STAMP_FIELDS) & set(body.get("properties") or {}):
            return {"acknowledged": True}
        c.stamps.append((clock.t - 1000.0, request_timeout))
        if request_timeout is not None and takes >= request_timeout:
            clock.t += request_timeout
            raise ConnectionTimeout("TIMEOUT", "no reply in time", None)
        clock.t += takes
        return {"acknowledged": True}

    c.indices.put_mapping.side_effect = put_mapping
    return c


@pytest.fixture
def first_call(monkeypatch):
    """The server before its first verified connection, the active case c1,
    each install logged (its stamp indices, whether it was given a limit) and
    triage's own run stubbed (its limits logged)."""
    clock = Clock()
    monkeypatch.setattr(time, "monotonic", clock)
    monkeypatch.setattr(srv, "_client_verified", False)
    monkeypatch.setattr(srv, "_install_settled", False)
    monkeypatch.setattr(srv, "_install_at", None)
    monkeypatch.setattr(srv, "audit", MagicMock())
    monkeypatch.setattr(srv, "_get_active_case", lambda: "c1")
    monkeypatch.setattr(srv, "_case_c12", lambda cid: C12 if cid else "")
    installs, runs, real = [], [], mp.ensure_winlog_pipeline

    def install(*a, **kw):
        installs.append((a[2] if len(a) > 2 else kw.get("stamp_indices", ""), "limit" in kw))
        return real(*a, **kw)

    def enrich(client, cid, audit=None, **limits):
        runs.append(limits)
        return {"_reference_op": "", "shimcache": {"status": "complete", "enriched": 0}}

    monkeypatch.setattr(mp, "ensure_winlog_pipeline", install)
    monkeypatch.setattr(tr, "enrich_remote", enrich)

    def connect(takes, templates_take=0.0):
        cluster = _cluster(clock, takes, templates_take)
        monkeypatch.setattr(srv, "_client", cluster)
        return cluster

    return {"clock": clock, "installs": installs, "runs": runs, "connect": connect}


def _probe_limit(cluster):
    return cluster.cluster.health.call_args.kwargs["request_timeout"]


def test_triage_s_first_call_keeps_its_probe_and_stamp_fields_to_its_limit(first_call):
    """Was: the probe kept its own 10 s, retried as the client retries, and the
    stamp fields waited with no limit: a mapping that hung ran the tool call
    past the gateway's 300 s. Each stamp request keeps the request cap, and
    its retries share the tool call's deadline."""
    cluster = first_call["connect"](takes=300)
    srv.idx_enrich_triage(case_id="c1")
    probe = _probe_limit(cluster)
    assert isinstance(probe, client_mod.TimeLeft) and probe == 10.0, probe
    assert first_call["installs"] == [(f"case-{C12}-*", True)]
    assert cluster.stamps == [(0.0, 120.0)], cluster.stamps
    assert all(isinstance(limit, client_mod.TimeLeft) for _, limit in cluster.stamps)
    assert all(limit.by == 1240.0 for _, limit in cluster.stamps)
    assert first_call["clock"].t - 1000.0 <= 240.0


@pytest.mark.parametrize(
    "takes,templates_take,named,stamped",
    [
        (300, 120.0, f"{CASE_INDEX}: {tr._CUT_OFF}{AGAIN}", 1),
        (1, 239.5, f"case-{C12}-*: {tr._NOT_STARTED}{AGAIN}", 0),
    ],
    ids=["mapping-hangs-to-it", "not-started"],
)
def test_an_install_the_limit_cut_is_named_in_triage_s_reply(
    first_call, takes, templates_take, named, stamped
):
    """A mapping that hangs to the limit, or one the templates before it left
    under a second for (not started, named by the case's pattern)."""
    cluster = first_call["connect"](takes, templates_take)
    resp = srv.idx_enrich_triage(case_id="c1")
    assert len(cluster.stamps) == stamped, cluster.stamps
    assert resp["status"] == "incomplete", resp
    assert "_stamp_fields" in resp["failed_artifacts"], resp
    cut = resp["details"]["_stamp_fields"]
    assert cut["status"] == "failed", cut
    reason = cut["reason"]
    assert named in reason and "time limit" in reason, reason
    assert "Tell the examiner" in reason, reason
    assert "idx_" not in reason and "--" not in reason


def test_an_install_the_limit_cut_is_completed_by_the_next_call_of_any_tool(first_call):
    """Was: the cut install counted as the connection's first, so the next one
    gave the case's indices no stamp fields, and none after it did either."""
    cluster = first_call["connect"](takes=300, templates_take=120.0)
    srv.idx_enrich_triage(case_id="c1")
    assert srv._install_settled is False  # nothing half-installed is kept as done
    first_call["clock"].t += 5
    srv._get_os()  # a tool that passes no limit
    assert first_call["installs"][1:] == [(f"case-{C12}-*", False)], first_call["installs"]
    assert cluster.stamps[1:] == [(245.0, None)], cluster.stamps


def test_an_install_inside_the_limit_is_kept_as_before(first_call):
    cluster = first_call["connect"](takes=1)
    resp = srv.idx_enrich_triage(case_id="c1")
    assert "_stamp_fields" not in resp["details"], resp
    assert "_stamp_fields" not in resp.get("failed_artifacts", []), resp
    assert len(cluster.stamps) == 1
    first_call["clock"].t += 5
    srv._get_os()
    assert len(first_call["installs"]) == 1  # not again within the minute, as before


def test_another_tool_s_first_call_is_unchanged(first_call):
    """The probe keeps its own 10 s and the install no limit: the same call as
    before."""
    cluster = first_call["connect"](takes=1)
    srv._get_os()
    probe = _probe_limit(cluster)
    assert probe == 10 and type(probe) is int, probe
    assert first_call["installs"] == [(f"case-{C12}-*", False)]
    assert cluster.stamps == [(0.0, None)]


def _text(body) -> str:
    return body.decode() if isinstance(body, bytes) else str(body or "")


def test_triage_s_first_call_gives_the_real_client_its_limit(first_call, tmp_path, monkeypatch):
    """The real client, on a configuration this test writes: its connection
    answers each request at once and keeps the timeout it was given. The
    probe keeps its 10 s, and the stamp-field mapping, a request with no
    120 s default of its own, gets the request cap."""
    cfg = tmp_path / "opensearch.yaml"
    cfg.write_text("host: https://127.0.0.1:1\nuser: u\npassword: p\n")
    os_client = client_mod.get_client(cfg)
    sent = []

    def answer(self, method, url, params=None, body=None, timeout=None, **kw):
        sent.append((method, url, _text(body), timeout))
        if url == "/_cluster/health":
            return 200, {}, '{"status": "green"}'
        if url.startswith("/_cat/indices/"):
            return 200, {}, json.dumps([{"index": CASE_INDEX}])
        return 200, {}, "{}"

    monkeypatch.setattr(os_client.transport.connection_class, "perform_request", answer)
    monkeypatch.setattr(srv, "_client", None)
    monkeypatch.setattr(srv, "get_client", lambda *a, **kw: os_client)
    srv.idx_enrich_triage(case_id="c1")
    probes = [t for _, url, _, t in sent if url == "/_cluster/health"]
    stamps = [
        t
        for method, url, body, t in sent
        if method == "PUT" and url == f"/{CASE_INDEX}/_mapping" and mp.STAMP_FIELDS[0] in body
    ]
    assert probes and all(9 <= t <= 10 for t in probes), probes
    assert stamps and all(119 <= t <= 120 for t in stamps), stamps


def test_triage_s_own_stamp_field_failures_keep_their_reply(first_call):
    """Triage's own field mapping, given its limit, fails an index as before:
    its index and error, no more, and the same reason in the reply."""
    clock, pattern = first_call["clock"], f"case-{C12}-*"
    client = MagicMock()
    client.cat.indices.return_value = [{"index": CASE_INDEX}]
    timeout = ConnectionTimeout("TIMEOUT", "no reply in time", None)
    hang_by = clock.t + 240

    def hang(**kw):
        clock.t = hang_by
        raise timeout

    client.indices.put_mapping.side_effect = hang
    got = mp.put_stamp_fields(client, None, pattern, None, limit=lambda: tr._write_limit(hang_by))
    assert got == {"patched": [], "failed": [{"index": CASE_INDEX, "error": str(timeout)}]}, got
    failed, _ = tr.unfinished({"_mapped": got["failed"]})
    assert failed == {
        "_mapped": f"the checked-value field was not mapped on {CASE_INDEX} ({timeout})"
    }, failed

    late_by = clock.t + 0.5
    got = mp.put_stamp_fields(client, None, pattern, None, limit=lambda: tr._write_limit(late_by))
    assert got == {"patched": [], "failed": [{"index": pattern, "error": tr._NOT_STARTED}]}, got


REFUSED = f"case-{C12}-evtx-host0"  # sorted before CASE_INDEX
REFUSAL = RequestError(400, "mapper_parsing_exception", "vhir.content_hash is text")


def _refusing(first_call, *indices, at=239.5):
    """The case's indices are `indices`; REFUSED's stamp mapping is refused
    (400) `at` seconds into the call: by default half a second before triage's
    limit, which leaves any request after it under a second."""
    clock = first_call["clock"]
    cluster = first_call["connect"](takes=1)
    cluster.cat.indices.return_value = [{"index": i} for i in indices]
    stamp_put = cluster.indices.put_mapping.side_effect

    def put_mapping(index, body, request_timeout=None, **kw):
        if index != REFUSED:
            return stamp_put(index=index, body=body, request_timeout=request_timeout, **kw)
        clock.t = 1000.0 + at
        raise REFUSAL

    cluster.indices.put_mapping.side_effect = put_mapping
    return cluster


def test_a_refused_index_beside_a_cut_one_is_named_as_refused_not_as_mapped_next(first_call):
    """Was: only the cut index was named. A refused one beside it was left
    out, though its refusal comes again on the next call: it is named as
    refused, not as one the next call maps."""
    cluster = _refusing(first_call, REFUSED, CASE_INDEX)
    resp = srv.idx_enrich_triage(case_id="c1")
    assert cluster.stamps == [], cluster.stamps  # CASE_INDEX's wasn't started
    assert srv._install_settled is False
    reason = resp["details"]["_stamp_fields"]["reason"]
    assert f"{CASE_INDEX}: {tr._NOT_STARTED}{AGAIN}" in reason, reason
    assert f"{REFUSED} was refused: {REFUSAL}" in reason, reason
    assert reason.count(REFUSED) == 1, reason  # never as one the next call maps
    assert reason.endswith("Tell the examiner"), reason


def test_a_refusal_alone_near_the_limit_is_not_a_cut(first_call):
    """A control: a refusal alone, with every step after it in time, is the
    refusal's, as before, and not the limit's cut: no step timed out, so the
    install's reply names nothing."""
    _refusing(first_call, REFUSED, at=10.0)
    resp = srv.idx_enrich_triage(case_id="c1")
    assert "_stamp_fields" not in resp["details"], resp
    assert "_stamp_fields" not in resp.get("failed_artifacts", []), resp


def test_a_refusal_that_leaves_the_steps_after_it_not_started_is_named_beside_them(first_call):
    """A refusal half a second before the limit leaves every step after it under a
    second: they aren't started, so the install timed out, and the reply names
    both the refusal, which comes again, and the steps the next call tries."""
    _refusing(first_call, REFUSED)
    resp = srv.idx_enrich_triage(case_id="c1")
    details = resp["details"]
    stamp = details["_stamp_fields"]["reason"]
    assert f"{REFUSED} was refused: {REFUSAL}" in stamp, stamp
    assert stamp.endswith("Tell the examiner"), stamp
    for later in ("_template_fields", "_evtx_install"):
        reason = details[later]["reason"]
        assert f"{tr._NOT_STARTED}{AGAIN}" in reason, (later, reason)
    assert srv._install_settled is False


def test_an_install_timeout_inside_the_limit_is_named_and_tried_again_by_the_next_call(
    first_call,
):
    """Was: a stamp mapping that timed out at its 120 s, with the call's limit
    120 s away, wasn't named in triage's reply. It isn't the limit's cut, but
    it isn't done either: it is named, and the next call of any tool installs
    again."""
    cluster = first_call["connect"](takes=300)
    resp = srv.idx_enrich_triage(case_id="c1")
    assert resp["status"] == "incomplete", resp
    assert "_stamp_fields" in resp["failed_artifacts"], resp
    reason = resp["details"]["_stamp_fields"]["reason"]
    assert f"{CASE_INDEX} had no answer in time: " in reason and AGAIN in reason, reason
    assert tr._CUT_OFF not in reason and reason.endswith("Tell the examiner"), reason
    assert srv._install_settled is False
    first_call["clock"].t += 5
    srv._get_os()  # a tool that passes no limit
    assert first_call["installs"][1:] == [(f"case-{C12}-*", False)], first_call["installs"]
    assert cluster.stamps[1:] == [(125.0, None)], cluster.stamps


PREFETCH_INDEX = f"case-{C12}-prefetch-host1"
REFUSED_PF = f"case-{C12}-prefetch-host0"  # sorted before PREFETCH_INDEX
REFUSAL_PF = RequestError(400, "mapper_parsing_exception", "a field is mapped as text")


def _catching_up(cluster, clock, takes, refused=False):
    """The case's prefetch index lacks its template's fields: the install's
    catch-up reads it, then maps them, which takes `takes` seconds, or times out
    at its limit when that is less; each read and put is logged (start, limit).
    `refused`: REFUSED_PF lacks them too, and its put is refused (400) half a
    second before triage's limit, which leaves the put after it under a second."""
    cluster.catchups = []
    stamp_put = cluster.indices.put_mapping.side_effect
    lacking = [REFUSED_PF, PREFETCH_INDEX] if refused else [PREFETCH_INDEX]

    def get_mapping(index, request_timeout=None, **kw):
        if "filter_path" in kw or "case-*-prefetch-*" not in str(index).split(","):
            return {}
        cluster.catchups.append((clock.t - 1000.0, request_timeout))
        return {i: {"mappings": {"properties": {}}} for i in lacking}

    def put_mapping(index, body, request_timeout=None, **kw):
        if index not in lacking:
            return stamp_put(index=index, body=body, request_timeout=request_timeout, **kw)
        cluster.catchups.append((clock.t - 1000.0, request_timeout))
        if index == REFUSED_PF:
            clock.t = 1000.0 + 239.5
            raise REFUSAL_PF
        if request_timeout is not None and takes >= request_timeout:
            clock.t += request_timeout
            raise ConnectionTimeout("TIMEOUT", "no reply in time", None)
        clock.t += takes
        return {"acknowledged": True}

    cluster.indices.get_mapping.side_effect = get_mapping
    cluster.indices.put_mapping.side_effect = put_mapping
    return cluster


def test_triage_s_first_call_keeps_the_case_indices_catch_up_to_its_limit(first_call):
    """Was: after the stamp fields, the install read the case indices' mappings
    and put their templates' fields with no limit: a put that hung ran the tool
    call past the gateway's 300 s. The read and each put keep the request cap,
    and the tool call's deadline."""
    cluster = _catching_up(first_call["connect"](takes=1), first_call["clock"], takes=300)
    srv.idx_enrich_triage(case_id="c1")
    assert cluster.catchups == [(1.0, 120.0), (1.0, 120.0)], cluster.catchups
    assert all(isinstance(limit, client_mod.TimeLeft) for _, limit in cluster.catchups)
    assert all(limit.by == 1240.0 for _, limit in cluster.catchups)
    assert first_call["clock"].t - 1000.0 <= 240.0


@pytest.mark.parametrize(
    "takes,templates_take,named,catchups,stamps",
    [
        (
            300,
            120.0,
            f"{PREFETCH_INDEX}: {tr._CUT_OFF}{AGAIN}",
            [(121.0, 119.0), (121.0, 119.0)],
            [(120.0, 120.0)],
        ),
        (1, 239.5, f"the case indices: {tr._NOT_STARTED}{AGAIN}", [], []),
    ],
    ids=["put-hangs-to-it", "not-started"],
)
def test_a_catch_up_the_limit_cut_is_named_in_triage_s_reply(
    first_call, takes, templates_take, named, catchups, stamps
):
    """A put that hangs to the limit (named by its index), or a read the steps
    before it left under a second for (not started: no index was read to name,
    so it is named as the case indices)."""
    cluster = first_call["connect"](1, templates_take)
    _catching_up(cluster, first_call["clock"], takes)
    resp = srv.idx_enrich_triage(case_id="c1")
    assert len(cluster.catchups) == len(catchups), cluster.catchups
    assert resp["status"] == "incomplete", resp
    assert "_template_fields" in resp["failed_artifacts"], resp
    cut = resp["details"]["_template_fields"]
    assert cut["status"] == "failed", cut
    reason = cut["reason"]
    assert named in reason and "time limit" in reason, reason
    assert "Tell the examiner" in reason, reason
    assert "idx_" not in reason and "--" not in reason and "*" not in reason
    assert cluster.catchups == catchups, cluster.catchups
    assert cluster.stamps == stamps, cluster.stamps


def test_a_refused_catch_up_beside_a_cut_one_is_named_as_refused_not_as_mapped_next(
    first_call,
):
    """Was: the catch-up kept no limit, so a put after the refused one ran past
    triage's; under the limit, the refused index is named as refused, not as
    one the next call maps."""
    cluster = _catching_up(first_call["connect"](takes=1), first_call["clock"], 1, refused=True)
    resp = srv.idx_enrich_triage(case_id="c1")
    # the read, then REFUSED_PF's put; PREFETCH_INDEX's put wasn't started
    assert cluster.catchups == [(1.0, 120.0), (1.0, 120.0)], cluster.catchups
    assert srv._install_settled is False
    reason = resp["details"]["_template_fields"]["reason"]
    assert f"{PREFETCH_INDEX}: {tr._NOT_STARTED}{AGAIN}" in reason, reason
    assert f"{REFUSED_PF} was refused: {REFUSAL_PF}" in reason, reason
    assert reason.count(REFUSED_PF) == 1, reason  # never as one the next call maps
    assert reason.endswith("Tell the examiner"), reason


def test_a_catch_up_the_limit_cut_is_completed_by_the_next_call_of_any_tool(first_call):
    cluster = first_call["connect"](1, 120.0)
    _catching_up(cluster, first_call["clock"], takes=300)
    srv.idx_enrich_triage(case_id="c1")
    assert srv._install_settled is False  # nothing half-installed is kept as done
    first_call["clock"].t += 5
    srv._get_os()  # a tool that passes no limit
    assert first_call["installs"][1:] == [(f"case-{C12}-*", False)], first_call["installs"]
    assert cluster.catchups[2:] == [(246.0, None), (246.0, None)], cluster.catchups


def test_a_catch_up_inside_the_limit_is_kept_as_before(first_call):
    cluster = _catching_up(first_call["connect"](takes=1), first_call["clock"], takes=1)
    resp = srv.idx_enrich_triage(case_id="c1")
    assert "_template_fields" not in resp["details"], resp
    assert "_template_fields" not in resp.get("failed_artifacts", []), resp
    assert cluster.catchups == [(1.0, 120.0), (1.0, 120.0)], cluster.catchups


def test_another_tool_s_catch_up_keeps_no_limit(first_call):
    cluster = _catching_up(first_call["connect"](takes=1), first_call["clock"], takes=1)
    srv._get_os()
    assert cluster.catchups == [(1.0, None), (1.0, None)], cluster.catchups


def test_a_catch_up_timeout_inside_the_limit_is_named_and_tried_again_by_the_next_call(
    first_call,
):
    """A catch-up put that times out at its 120 s, with the call's limit 119 s
    away: not the limit's cut, but not done either. It is named in triage's
    reply, and the next call of any tool installs again."""
    cluster = _catching_up(first_call["connect"](takes=1), first_call["clock"], takes=300)
    resp = srv.idx_enrich_triage(case_id="c1")
    assert resp["status"] == "incomplete", resp
    assert "_template_fields" in resp["failed_artifacts"], resp
    reason = resp["details"]["_template_fields"]["reason"]
    assert f"{PREFETCH_INDEX} had no answer in time: " in reason and AGAIN in reason, reason
    assert tr._CUT_OFF not in reason and reason.endswith("Tell the examiner"), reason
    assert srv._install_settled is False
    first_call["clock"].t += 5
    srv._get_os()  # a tool that passes no limit
    assert cluster.catchups[2:] == [(127.0, None), (127.0, None)], cluster.catchups


def test_the_catch_up_s_failures_keep_their_entries_without_a_limit():
    """A control: with no limit, a catch-up put that times out fails its index
    as before, with its index, error and fields, no more."""
    client = MagicMock()
    client.indices.get_mapping.return_value = {PREFETCH_INDEX: {"mappings": {"properties": {}}}}
    timeout = ConnectionTimeout("TIMEOUT", "no reply in time", None)
    client.indices.put_mapping.side_effect = timeout
    fields = {"vhir.note": {"type": "keyword"}}
    templates = {"vhir-prefetch": {"template": {"mappings": {"properties": fields}}}}
    got = mp.patch_case_indices(client, None, templates)
    assert got["failed"] == [
        {"index": PREFETCH_INDEX, "error": str(timeout), "fields": ["vhir.note"]}
    ], got


INSTALL_REQUESTS = (  # every request the install sends, as owner.method
    "cluster.put_component_template",
    "indices.put_index_template",
    "indices.get_mapping",
    "indices.put_mapping",
    "indices.simulate_index_template",
    "indices.delete_index_template",
    "ingest.simulate",
    "ingest.put_pipeline",
    "cat.indices",
)


def _slow(cluster, clock, takes):
    """Every install request takes `takes` seconds, or times out at its limit when
    that is less, and then answers as the cluster does; each is logged (request,
    start, limit) in `sent`."""
    cluster.sent = []
    for request in INSTALL_REQUESTS:
        owner, name = request.split(".")
        method = getattr(getattr(cluster, owner), name)

        def slow(*a, _request=request, _then=method.side_effect, _ret=method.return_value, **kw):
            limit = kw.get("request_timeout")
            cluster.sent.append((_request, clock.t - 1000.0, limit))
            if limit is not None and takes >= limit:
                clock.t += limit
                raise ConnectionTimeout("TIMEOUT", "no reply in time", None)
            clock.t += takes
            return _then(*a, **kw) if callable(_then) else _ret

        method.side_effect = slow
    return cluster


def test_a_slow_cluster_s_whole_install_ends_by_triage_s_limit(first_call):
    """Was: only the stamp fields and the case indices' catch-up kept to the limit;
    the template puts, the dynamic-rule repairs and every evtx step had none, so on a
    cluster that takes 15 s a request the install ran past 240 s (measured: 329 s). Each
    request keeps to the one deadline, and once the limit cut one, no later step
    starts: each is named not started, and tried again on the next call."""
    cluster = _slow(first_call["connect"](takes=0), first_call["clock"], takes=15)
    resp = srv.idx_enrich_triage(case_id="c1")
    assert first_call["clock"].t - 1000.0 <= 240.0, first_call["clock"].t - 1000.0
    limits = [limit for _, _, limit in cluster.sent]
    assert all(isinstance(t, client_mod.TimeLeft) and t.by == 1240.0 for t in limits), cluster.sent
    details = resp["details"]
    assert tr._CUT_OFF in details.get("_index_templates", {}).get("reason", ""), details
    for later in ("_stamp_fields", "_template_fields", "_evtx_install"):
        reason = details.get(later, {}).get("reason", "")
        assert f"{tr._NOT_STARTED}{AGAIN}" in reason and "Tell the examiner" in reason, later
    assert srv._install_settled is False


def test_a_stamp_refusal_beside_a_catch_up_timeout_is_named_too(first_call):
    """Was: a step was named only when one of its own requests timed out, so a stamp
    mapping refused for good, beside a catch-up put that timed out, went unnamed: the
    examiner heard of the timeout, which the next call retries, and not the refusal,
    which comes again. Once any step timed out, every step's refusals are named."""
    cluster = _catching_up(first_call["connect"](takes=1), first_call["clock"], takes=300)
    catch_up = cluster.indices.put_mapping.side_effect

    def put_mapping(index, body, request_timeout=None, **kw):
        if index == CASE_INDEX and set(mp.STAMP_FIELDS) & set(body.get("properties") or {}):
            raise REFUSAL
        return catch_up(index=index, body=body, request_timeout=request_timeout, **kw)

    cluster.indices.put_mapping.side_effect = put_mapping
    resp = srv.idx_enrich_triage(case_id="c1")
    details = resp["details"]
    stamp = details.get("_stamp_fields", {}).get("reason", "")
    assert f"{CASE_INDEX} was refused: {REFUSAL}" in stamp, details
    assert stamp.endswith("Tell the examiner"), stamp
    caught_up = details.get("_template_fields", {}).get("reason", "")
    assert f"{PREFETCH_INDEX} had no answer in time: " in caught_up, details


@pytest.mark.parametrize("probe", [1, 2], ids=["collision-check", "outrank-check"])
def test_an_evtx_check_that_had_no_answer_in_time_is_named_and_tried_again(first_call, probe):
    """Was: the evtx install's check for another template's pipeline (the first
    simulate) or for a template outranking ours (the second) that timed out on its
    own request limit, well inside the call's, was dropped: the check was skipped,
    the install said ok and was kept as done, with nothing named. Unchecked, it is
    not done: it is named, and the next call of any tool installs again."""
    clock = first_call["clock"]
    cluster = first_call["connect"](takes=1)

    def simulate_index_template(name, request_timeout=None, **kw):
        if cluster.indices.simulate_index_template.call_count != probe:
            return {}
        clock.t += float(request_timeout)
        raise ConnectionTimeout("TIMEOUT", "no reply in time", None)

    cluster.indices.simulate_index_template.side_effect = simulate_index_template
    resp = srv.idx_enrich_triage(case_id="c1")
    assert srv._install_settled is False
    reason = resp["details"].get("_evtx_install", {}).get("reason", "")
    assert " had no answer in time: " in reason and AGAIN in reason, resp["details"]
    assert tr._CUT_OFF not in reason and reason.endswith("Tell the examiner"), reason
    first_call["clock"].t += 5
    srv._get_os()  # a tool that passes no limit
    assert first_call["installs"][1:] == [(f"case-{C12}-*", False)], first_call["installs"]


REFUSED_DELETE = RequestError(400, "illegal_argument_exception", "the template is in use")


def test_a_refused_legacy_template_delete_beside_a_timeout_is_named(first_call):
    """Was: the old evtx template's delete, refused, was dropped, so it went
    unnamed even when another step timed out and the reply named that one."""
    cluster = _catching_up(first_call["connect"](takes=1), first_call["clock"], takes=300)
    cluster.indices.delete_index_template.side_effect = REFUSED_DELETE
    resp = srv.idx_enrich_triage(case_id="c1")
    details = resp["details"]
    evtx = details.get("_evtx_install", {}).get("reason", "")
    assert f"{mp._LEGACY_TEMPLATE_NAME} was refused: {REFUSED_DELETE}" in evtx, details
    assert evtx.endswith("Tell the examiner"), evtx
    caught_up = details.get("_template_fields", {}).get("reason", "")
    assert f"{PREFETCH_INDEX} had no answer in time: " in caught_up, details
