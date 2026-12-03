"""The case summary's leads against a cluster: triage's own writer stamps a case seeded the way
ingest writes it (flat dotted keys, `host.id`), under the tree's templates installed for that
case alone, and the leads are read back from the cluster. Only windows-triage is a stand-in: its
answer is fixed by the value sent. Skipped without a cluster; values are synthetic."""

from __future__ import annotations

import copy
import json
import re
import uuid
from contextlib import contextmanager

import _scratch_templates
import pytest
from sift_common import host_identity
from sift_common.audit import AuditOutcome

from opensearch_mcp import case_scope, gateway, mappings
from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote as tr
from opensearch_mcp import write_context as wc

pytestmark = pytest.mark.integration

REASON = "not at this path in the baseline"
PUB, SYS = "C:\\Users\\Public\\shim.exe", "C:\\Windows\\System32\\cmd.exe"
AMC, DBG, TASK = "C:\\ProgramData\\am.exe", "C:\\Temp\\dbg.exe", "C:\\Temp\\t.exe /run"
SVC, DLL, VSB = "C:\\Temp\\svc.exe", "C:\\Temp\\inj.dll", "C:\\Temp\\vs.exe"
RUNV, RSV, STUB = "C:\\Temp\\run.exe", "C:\\Temp\\rs.exe", "C:\\Temp\\stub.exe"
HELP = "C:\\Temp\\helper.dll"
HKLM = "HKLM\\SOFTWARE\\Microsoft\\"
RUN = HKLM + "Windows\\CurrentVersion\\Run"
IFEO = HKLM + "Windows NT\\CurrentVersion\\Image File Execution Options\\"
SVCK = "HKLM\\SYSTEM\\ControlSet001\\Services\\regsvc"
ASK = HKLM + "Active Setup\\Installed Components\\{0000}"
NETSH = HKLM + "NetSh"

# (artifact, host, docs, the fields as ingest writes them, the value triage judges, or None)
SEEDS = [
    ("shimcache", "WKS1", 3, {"Path": PUB}, PUB),
    ("shimcache", "WKS1", 5, {"Path": SYS}, SYS),  # EXPECTED, and the most docs
    ("evtx", "WKS1", 1, {"event.code": "4688", "process.name": PUB}, PUB),  # a second artifact
    ("evtx", "WKS1", 6, {"event.code": "4624", "process.name": "C:\\Temp\\logon.exe"}, None),
    ("amcache", "WKS1", 1, {"FullPath": AMC, "SHA1": "a" * 40, "Size": "1000"}, AMC),
    *[("registry", "WKS1", 1, {"KeyPath": IFEO + exe, "ValueName": "Debugger",
                               "ValueData": DBG}, DBG) for exe in ("sethc.exe", "utilman.exe",
                                                                  "osk.exe")],
    ("tasks", "WKS1", 2, {"task.command": TASK}, TASK),
    ("registry", "WKS1", 1, {"KeyPath": ASK, "ValueName": "StubPath", "ValueData": STUB}, STUB),
    ("registry", "WKS1", 1, {"KeyPath": NETSH, "ValueName": "h", "ValueData": HELP}, HELP),
    ("vol-dlllist", "WKS2", 4, {"Path": DLL}, DLL),
    ("registry", "WKS2", 3, {"KeyPath": RUN, "ValueName": "u", "ValueData": RUNV}, RUNV),
    ("evtx", "WKS2", 2, {"event.code": "7045",
                         "winlog.event_data": {"ServiceName": "evilsvc", "ImagePath": SVC}}, SVC),
    ("vol-svcscan", "WKS2", 1, {"Name": "volsvc", "Binary": VSB}, VSB),
    ("registry", "WKS2", 1, {"KeyPath": SVCK, "ValueName": "ImagePath", "ValueData": RSV}, RSV),
]  # fmt: skip
# Hayabusa alerts: (host, rule, level, count)
ALERTS = [("WKS1", "Rule A", "high", 5), ("WKS1", "Rule B", "crit", 4),
          ("WKS1", "Rule C", "high", 3), ("WKS1", "Rule D", "high", 2),
          ("WKS1", "Noise", "med", 9), ("WKS2", "Rule E", "crit", 1)]  # fmt: skip
# Stamps an earlier version wrote, on records this version no longer stamps or clears
STALE = [
    ("evtx", "WKS2", {"event.code": "4624", "process.name": "C:\\old\\x.exe", "triage.verdict":
                      "SUSPICIOUS", "triage.value": "C:\\old\\x.exe", "triage.reason": "old",
                      "triage.checked": True}),
    ("registry", "WKS2", {"KeyPath": IFEO + "notepad.exe", "ValueName": "Debugger",
                          "ValueData": " ", "triage.verdict": "SUSPICIOUS",
                          "triage.value": "C:\\old\\dbg.exe",
                          "triage.reason": "IFEO debugger: C:\\old\\dbg.exe",
                          "triage.checked": True}),
]  # fmt: skip
SYNTAX = re.compile(r"\w\(|\w=|\w:[\w\"'*(]|\bAND\b|\bOR\b|`|[\[\]{}<>]")


def judged(value: str) -> bool:
    return any(m in value.lower() for m in ("\\temp\\", "\\public\\", "\\programdata\\"))


def windows_triage(tool, args, timeout=None):
    """windows-triage as stood in: SUSPICIOUS for a value under Temp, Public or ProgramData."""
    if tool == "get_db_stats":
        return {"db_version": "rig"}
    sent = " ".join(str(v) for v in args.values())
    if judged(sent):
        return {"verdict": "SUSPICIOUS", "confidence": "medium", "reasons": [f"{REASON}: {sent}"]}
    return {"verdict": "EXPECTED", "confidence": "high", "reasons": ["in the baseline"]}


class Case:
    """A case directory with its own identity, and the tree's templates for its indices only."""

    def __init__(self, client, name: str):
        self.id = name
        d = wc.case_dir_for(name)
        (d / "CASE.yaml").write_text(
            f"case_id: {name}\ncase_uuid: {uuid.uuid4()}\nnaming_version: 2\n"
        )
        self.c12 = host_identity.ensure_case_uuid(d)[0]
        self.prefix = f"case-{self.c12}-"
        self.tag = f"leads-{self.c12}"
        self.created = _scratch_templates.install(client, self.tag, c12=self.c12)

    def index(self, artifact: str) -> str:
        return f"{self.prefix}{artifact}-0"


@contextmanager
def older_templates(client, case):
    """The case's templates as they were before they mapped the judged value: a value written
    meanwhile is mapped by its first document, as text."""

    def unmapped(path):
        body = copy.deepcopy(load(path))
        body.get("template", {}).get("mappings", {}).get("properties", {}).pop("triage.value", 0)
        return body

    load, scratch = mappings._load_json, {"components": [], "pipelines": [], "templates": []}
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(mappings, "_load_json", unmapped)
        _scratch_templates._put(client, case.tag, case.c12, copy.deepcopy(scratch))
    try:
        yield
    finally:
        _scratch_templates._put(client, case.tag, case.c12, copy.deepcopy(scratch))


def put(client, case, rows):
    """rows: (artifact, host, fields), one document each, as ingest writes them."""
    body = []
    for artifact, host, fields in rows:
        body += [{"index": {"_index": case.index(artifact)}}, {"host.id": host, **fields}]
    got = client.bulk(body=body, refresh=True)
    assert not got.get("errors"), json.dumps(got)[:2000]


@pytest.fixture(scope="module")
def rig():
    try:
        from opensearch_mcp.client import get_client

        client = get_client()
        if client.cluster.health().get("status") not in ("green", "yellow"):
            pytest.skip("OpenSearch cluster not healthy")
    except Exception:
        pytest.skip("OpenSearch not available")
    mp = pytest.MonkeyPatch()
    for mod in (tr, gateway):  # never a real gateway
        mp.setattr(mod, "gateway_available", lambda *a, **k: True)
        mp.setattr(mod, "call_tool", windows_triage)
    mp.setattr(srv.audit, "record", lambda **kw: AuditOutcome(audit_id="aid-1"))
    mp.setattr(srv, "_get_active_case", lambda: None)
    mp.setattr(srv, "_get_os", lambda: client)
    run, cases = uuid.uuid4().hex[:8], []

    def new(name: str) -> Case:
        cases.append(Case(client, f"{name}-{run}"))
        return cases[-1]

    try:
        yield client, new
    finally:
        for case in cases:
            client.indices.delete(index=case.prefix + "*", ignore=[404])
            _scratch_templates.remove(client, case.created)
        mp.undo()


@pytest.fixture(scope="module")
def main(rig):
    client, new = rig
    case = new("gmain")
    put(client, case, [(a, h, f) for a, h, n, f, _ in SEEDS for _ in range(n)])
    put(client, case, [(a, h, f) for a, h, f in STALE])
    put(client, case, [("hayabusa", h, {"RuleTitle": r, "Level": lv}) for h, r, lv, n in ALERTS
                       for _ in range(n)])  # fmt: skip
    result = tr.enrich_remote(client, case.id)
    client.indices.refresh(index=case.prefix + "*")
    return client, case, result


def stamped(client, case, artifact, query):
    hits = client.search(index=case.index(artifact), body={"query": query, "size": 100})
    return [h["_source"] for h in hits["hits"]["hits"]]


# -- the writer: each stamp records the value it judged ------------------------------------------

SITES = {  # the stamp site, the artifact, a query naming the seeded record, its value
    "file step (shimcache)": ("shimcache", {"term": {"Path.keyword": PUB}}, PUB),
    "file step (evtx process creation)": ("evtx", {"term": {"event.code": "4688"}}, PUB),
    "file step (scheduled task command)": ("tasks", {"term": {"task.command": TASK}}, TASK),
    "file step (memory dll path)": ("vol-dlllist", {"term": {"Path.keyword": DLL}}, DLL),
    "by hash (amcache)": ("amcache", {"term": {"FullPath.keyword": AMC}}, AMC),
    "service (7045)": ("evtx", {"term": {"event.code": "7045"}}, SVC),
    "service (memory svcscan)": ("vol-svcscan", {"term": {"Name.keyword": "volsvc"}}, VSB),
    "service (registry ImagePath)": ("registry", {"term": {"ValueData.keyword": RSV}}, RSV),
    "Run key": ("registry", {"term": {"ValueData.keyword": RUNV}}, RUNV),
    "Active Setup StubPath": ("registry", {"term": {"ValueData.keyword": STUB}}, STUB),
    "NetSh helper": ("registry", {"term": {"ValueData.keyword": HELP}}, HELP),
    "persistence rule (IFEO Debugger)": ("registry", {"term": {"ValueData.keyword": DBG}}, DBG),
}


@pytest.mark.parametrize("site", list(SITES))
def test_each_suspicious_stamp_records_the_value_it_judged(main, site):
    client, case, _ = main
    artifact, query, value = SITES[site]
    docs = stamped(client, case, artifact, query)
    assert docs and all(d.get("triage.verdict") == "SUSPICIOUS" for d in docs), docs
    assert {d.get("triage.value") for d in docs} == {value}, docs
    assert all(d.get("triage.reason") for d in docs), docs


def test_an_expected_stamp_records_its_value_too_and_is_no_lead(main):
    client, case, _ = main
    docs = stamped(client, case, "shimcache", {"term": {"Path.keyword": SYS}})
    assert {d.get("triage.verdict") for d in docs} == {"EXPECTED"}
    assert {d.get("triage.value") for d in docs} == {SYS}
    leads = srv.idx_case_summary(case_id=case.id)["leads"]["hosts"]
    assert all(row[0] != SYS for h in leads.values() for row in h.get("suspicious", []))


def test_the_value_is_mapped_keyword_on_each_triaged_index(main):
    client, case, _ = main
    for artifact in ("shimcache", "evtx", "tasks", "vol-dlllist", "registry"):
        got = client.indices.get_field_mapping(index=case.index(artifact), fields="triage.value")
        field = got[case.index(artifact)]["mappings"].get("triage.value", {}).get("mapping", {})
        assert field.get("value", {}).get("type") == "keyword", (artifact, got)  # by its leaf


def test_a_stamp_cleared_or_unstamped_takes_its_value_with_it(main):
    client, case, _ = main
    old = stamped(client, case, "evtx", {"term": {"process.name": "C:\\old\\x.exe"}})
    rule = stamped(client, case, "registry", {"term": {"KeyPath.keyword": IFEO + "notepad.exe"}})
    assert old and rule
    assert [d for d in old + rule if any(k.startswith("triage.") for k in d)] == []


# -- the reader: the scope reply's leads, per host -----------------------------------------------


def test_each_host_leads_with_its_top_suspicious_values(main):
    client, case, _ = main
    hosts = srv.idx_case_summary(case_id=case.id)["leads"]["hosts"]
    got = {h: [row[:3] for row in v.get("suspicious", [])] for h, v in hosts.items()}
    assert got == {
        "WKS1": [[PUB, ["evtx", "shimcache"], 4], [DBG, ["registry"], 3], [TASK, ["tasks"], 2]],
        "WKS2": [[DLL, ["vol-dlllist"], 4], [RUNV, ["registry"], 3], [SVC, ["evtx"], 2]],
    }


def test_each_lead_carries_the_reason_its_records_were_stamped_with(main):
    client, case, _ = main
    hosts = srv.idx_case_summary(case_id=case.id)["leads"]["hosts"]
    why = {row[0]: row[3] for v in hosts.values() for row in v.get("suspicious", [])}
    assert why[PUB] == f"{REASON}: {PUB}"
    assert why[DLL] == f"{REASON}: {DLL}"
    assert why[DBG] == f"IFEO debugger: {DBG}"
    assert all(isinstance(r, str) and r for r in why.values()), why


def test_a_value_in_five_indices_names_three_and_counts_the_other_two(rig):
    client, new = rig
    case = new("gfive")
    keyword = {"type": "keyword"}
    body = {"mappings": {"properties": {f: keyword for f in (
        "host.id", "triage.verdict", "triage.value", "triage.reason")}}}  # fmt: skip
    arts = [f"held{i}" for i in range(5)]
    for a in arts:
        client.indices.create(index=case.index(a), body=body)
    stamp = {"triage.verdict": "SUSPICIOUS", "triage.value": PUB, "triage.reason": REASON}
    put(client, case, [(a, "FIVE1", stamp) for a in arts])
    [row] = srv.idx_case_summary(case_id=case.id)["leads"]["hosts"]["FIVE1"]["suspicious"]
    assert len(row) == 5 and row[0] == PUB and row[2:] == [5, REASON, 2], row
    assert len(row[1]) == 3 and set(row[1]) <= set(arts), row  # the other two are counted


def test_a_value_one_shard_leaves_out_of_its_top_values_is_still_counted_whole(rig):
    """Each shard returns only its top values per host: a value frequent on one shard and
    outranked on the other keeps every record in its count."""
    client, new = rig
    case = new("gshards")
    ix, keyword = case.index("shards"), {"type": "keyword"}
    client.indices.create(index=ix, body={
        "settings": {"number_of_shards": 2, "number_of_replicas": 0},
        "mappings": {"properties": {f: keyword for f in (
            "host.id", "triage.verdict", "triage.value", "triage.reason")}}})  # fmt: skip
    shard: dict = {}  # a routing value for each shard
    for r in (f"r{i}" for i in range(64)):
        got = client.search_shards(index=ix, params={"routing": r})
        shard.setdefault(got["shards"][0][0]["shard"], r)
    assert set(shard) == {0, 1}, shard
    split = "C:\\Temp\\split.exe"
    others = [f"C:\\Temp\\c{i:02}.exe" for i in range(20) for _ in range(2)]  # 2 records each
    rows = [(shard[0], split)] * 10 + [(shard[1], v) for v in [split, *others]]
    body: list = []
    for r, v in rows:
        stamp = {"triage.verdict": "SUSPICIOUS", "triage.value": v, "triage.reason": REASON}
        body += [{"index": {"_index": ix, "routing": r}}, {"host.id": "SPLIT1", **stamp}]
    assert not client.bulk(body=body, refresh=True).get("errors")
    hosts = srv.idx_case_summary(case_id=case.id)["leads"]["hosts"]
    [row] = [r for r in hosts["SPLIT1"]["suspicious"] if r[0] == split]
    assert row == [split, ["shards"], 11, REASON], row  # 10 on one shard, 1 on the other


def test_a_value_outranked_by_more_values_than_a_shard_returns_is_counted_in_every_index(rig):
    """Isolates the second pass: one index's shard holds more competing values than the first
    pass's shard_size returns, so only a count over the values chosen finds the value there."""
    client, new = rig
    case = new("giso")
    keyword = {"type": "keyword"}
    body = {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"properties": {f: keyword for f in (
                "host.id", "triage.verdict", "triage.value", "triage.reason")}}}  # fmt: skip
    for a in ("iso-a", "iso-b"):
        client.indices.create(index=case.index(a), body=body)
    lone = "C:\\Temp\\lone.exe"
    stamp = {"triage.verdict": "SUSPICIOUS", "triage.reason": REASON}
    others = [f"C:\\Temp\\o{i:03}.exe" for i in range(120) for _ in range(2)]  # 120 > 100
    rows = [("iso-a", lone)] * 10 + [("iso-b", v) for v in [lone, *others]]
    put(client, case, [(a, "ISO1", {**stamp, "triage.value": v}) for a, v in rows])
    hosts = srv.idx_case_summary(case_id=case.id)["leads"]["hosts"]
    [row] = [r for r in hosts["ISO1"]["suspicious"] if r[0] == lone]
    assert row == [lone, ["iso-a", "iso-b"], 11, REASON], row  # both indices, m 2: no fifth


def test_a_value_too_long_to_search_is_read_whole_by_its_field_in_parts(rig, monkeypatch):
    """The route the note on unsearchable values gives: found by host, read by triage.value."""
    client, new = rig
    case = new("glong")
    value = "C:\\Temp\\" + "x" * 40_000 + ".exe"
    stamp = {"triage.verdict": "SUSPICIOUS", "triage.value": value, "triage.reason": REASON}
    put(client, case, [("registry", "LONG1", stamp)])
    found = srv.idx_search(query='host.id:"LONG1"', index=case.index("registry"),
                           case_id=case.id)  # fmt: skip
    [hit] = found["results"]
    monkeypatch.setattr(case_scope, "_active_case_id", lambda: case.id)  # active, as examiners do
    parts, at = [], 0
    while at is not None and len(parts) < 50:
        page = srv.idx_get_event(event_id=hit["_id"], index=hit["_index"], field="triage.value",
                                 offset=at)  # fmt: skip
        parts.append(page["value"])
        at = page.get("next_offset")
    assert len(parts) > 1 and "".join(parts) == value, [len(p) for p in parts]


def test_each_host_leads_with_its_top_rules_high_and_above(main):
    client, case, _ = main
    hosts = srv.idx_case_summary(case_id=case.id)["leads"]["hosts"]
    assert hosts["WKS1"]["rules"] == [["Rule A", 5], ["Rule B", 4], ["Rule C", 3]]
    assert hosts["WKS2"]["rules"] == [["Rule E", 1]]
    assert list(hosts) == ["WKS1", "WKS2"]  # the host with the most alerts first


def test_each_kind_of_lead_gets_one_line_of_advice_naming_where_to_go(main):
    client, case, _ = main
    advice = srv.idx_case_summary(case_id=case.id)["leads"]["advice"]
    assert set(advice) == {"suspicious", "rules"}
    assert "not that it is malicious" in advice["suspicious"]
    assert "list_playbooks on forensic-mcp" in advice["suspicious"]
    route = "idx_search over the case's Hayabusa indices finds the alerts of level high and above"
    assert "not a finding" in advice["rules"] and route in advice["rules"], advice["rules"]
    for line in advice.values():
        assert not SYNTAX.search(line), line


def test_leads_come_on_the_first_page_only(main):
    client, case, _ = main
    assert "leads" in srv.idx_case_summary(case_id=case.id)
    assert "leads" not in srv.idx_case_summary(case_id=case.id, offset=1)


# -- the budget: lists shorten before any host is left out ---------------------------------------


def busy(client, new, name, n_hosts):
    case = new(name)
    title = "A rule title long enough to need the room of a real one, number {}"
    put(client, case, [("hayabusa", f"H{h:03}", {"RuleTitle": title.format(r), "Level": "high"})
                       for h in range(n_hosts) for r in range(3)
                       for _ in range(3 - r + h // 100)])  # fmt: skip
    return srv.idx_case_summary(case_id=case.id)["leads"]


@pytest.mark.parametrize("n_hosts, each", [(38, 2), (60, 1)])
def test_many_hosts_shorten_each_list_before_any_host_is_left_out(rig, n_hosts, each):
    leads = busy(*rig, f"g{n_hosts}", n_hosts)
    assert len(json.dumps(leads)) * 4 <= srv.REPLY_BYTES
    assert "hosts_left_out" not in leads and len(leads["hosts"]) == n_hosts
    assert {len(h["rules"]) for h in leads["hosts"].values()} == {each}


def test_too_many_hosts_for_one_each_leave_out_the_fewest_alerts(rig):
    leads = busy(*rig, "gmany", 400)
    assert len(json.dumps(leads)) * 4 <= srv.REPLY_BYTES
    kept = list(leads["hosts"])
    assert leads["hosts_left_out"] == 400 - len(kept) > 0
    most = sorted(range(400), key=lambda h: (-(h // 100), h))  # H300-H399 have the most alerts
    assert kept == [f"H{h:03}" for h in most[: len(kept)]]
    assert {len(h["rules"]) for h in leads["hosts"].values()} == {1}


# -- a case indexed before this version, enriched after ------------------------------------------


def test_a_case_indexed_before_the_value_was_mapped_still_gets_its_leads(rig):
    client, new = rig
    case = new("gold")
    with older_templates(client, case):
        debugger = {"KeyPath": IFEO + "sethc.exe", "ValueName": "Debugger", "ValueData": DBG}
        put(client, case, [("registry", "OLD1", debugger)])
    tr.enrich_remote(client, case.id)
    client.indices.refresh(index=case.prefix + "*")
    hosts = srv.idx_case_summary(case_id=case.id)["leads"]["hosts"]
    assert [row[:3] for row in hosts["OLD1"]["suspicious"]] == [[DBG, ["registry"], 1]]


def test_a_case_whose_alerts_cannot_be_scoped_reads_no_other_case(main, rig, monkeypatch):
    client, case, _ = main
    other = rig[1]("gnoscope")
    monkeypatch.setattr(srv, "_hayabusa_index", lambda **k: "")  # the scope helper's "no case"
    leads = srv._case_leads(client, other.id, None)
    assert leads == {}, leads  # not the alerts of another case on the cluster
