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
from opensearchpy.exceptions import ConnectionTimeout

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
