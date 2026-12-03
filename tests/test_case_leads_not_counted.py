"""The leads' note on what they could not count, against a cluster as test_case_leads_cluster runs:
an index the count cannot read, and a case triage stamped before it recorded the value it judged,
read with this version as after an upgrade. Skipped without a cluster; values are synthetic."""

from __future__ import annotations

import json

import pytest
from test_case_leads_cluster import (  # noqa: F401
    DBG,
    IFEO,
    PUB,
    REASON,
    SYNTAX,
    SYS,
    main,
    older_templates,
    put,
    rig,
)

from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote as tr

pytestmark = pytest.mark.integration

AMC = "C:\\ProgramData\\old.exe"
# The stamps an earlier version wrote, with no value: (artifact, host, fields)
OLD = [
    ("shimcache", "OLD1", {"Path": PUB, "triage.verdict": "SUSPICIOUS", "triage.checked": True,
                           "triage.reason": f"{REASON}: {PUB}", "triage.confidence": "medium"}),
    ("shimcache", "OLD1", {"Path": SYS, "triage.verdict": "EXPECTED", "triage.checked": True,
                           "triage.reason": "in the baseline", "triage.confidence": "high"}),
    ("registry", "OLD1", {"KeyPath": IFEO + "sethc.exe", "ValueName": "Debugger", "ValueData": DBG,
                          "triage.verdict": "SUSPICIOUS", "triage.checked": True,
                          "triage.reason": f"IFEO debugger: {DBG}"}),
    ("hayabusa", "OLD1", {"RuleTitle": "Rule A", "Level": "high"}),
]  # fmt: skip
TEXT = {"mappings": {"properties": {"triage.value": {"type": "text"}, "host.id": {
    "type": "keyword"}, "triage.verdict": {"type": "keyword"}}}}  # fmt: skip
KEYWORD = {"mappings": {"properties": {"triage.value": {"type": "keyword"}, "host.id": {
    "type": "keyword"}, "triage.verdict": {"type": "keyword"}}}}  # fmt: skip


class _FirstPassTimesOut:
    """The cluster, except that the triage counts' first pass answers as one that timed out:
    from only some shards, naming no index. Records what the second pass asked and what the
    cluster answered it."""

    def __init__(self, client):
        self.client, self.second, self.answer = client, "", None

    def __getattr__(self, name):
        return getattr(self.client, name)

    def search(self, index=None, body=None, **kw):
        got = self.client.search(index=index, body=body, **kw)
        aggs = (body or {}).get("aggs", {})
        field = aggs.get("h", {}).get("aggs", {}).get("v", {}).get("terms", {}).get("field")
        if "p" in aggs:
            self.second, self.answer = index, got
        elif field == "triage.value":  # the first pass: the values each host is judged by
            got = {**got, "timed_out": True}
        return got


def notes(leads) -> dict:
    """The note's groups by their advice: {advice: (artifacts, how many more)}."""
    got = leads.get("not_counted", [])
    assert isinstance(got, list), leads
    return {n["advice"]: (n["artifacts"], n.get("artifacts_left_out", 0)) for n in got}


def text_case(client, new, name, host):
    """A registry index whose triage.value arrived as text, under the templates before these."""
    case = new(name)
    with older_templates(client, case):
        debugger = {"KeyPath": IFEO + "sethc.exe", "ValueName": "Debugger", "ValueData": DBG}
        put(client, case, [("registry", host, {**debugger, "triage.value": "x"})])
    put(client, case, [("shimcache", host, {"Path": PUB})])
    tr.enrich_remote(client, case.id)
    client.indices.refresh(index=case.prefix + "*")
    return case


def old_case(client, new, name):
    """A case indexed and triaged by an earlier version: its stamps carry no value."""
    case = new(name)
    with older_templates(client, case):
        put(client, case, OLD)
    docs = client.search(index=case.prefix + "*", body={"size": 10, "query": {"term": {
        "triage.verdict": "SUSPICIOUS"}}})["hits"]["hits"]  # fmt: skip
    assert len(docs) == 2 and not any("triage.value" in d["_source"] for d in docs), docs
    return case


def test_the_note_on_an_unread_index_names_no_cause_and_its_search_finds_the_records(rig):  # noqa: F811
    client, new = rig
    case = text_case(client, new, "gncause", "NC1")
    [(advice, (artifacts, more))] = notes(srv.idx_case_summary(case_id=case.id)["leads"]).items()
    assert (artifacts, more) == (["registry"], 0)
    assert "idx_search" in advice and "SUSPICIOUS" in advice and "not absent" in advice, advice
    assert advice.startswith("The leads in these artifacts' indices could not be counted, so ")
    assert not any(w in advice for w in ("(", "text", "mapped", "before")), advice  # no one cause
    assert not SYNTAX.search(advice), advice
    found = srv.idx_search(query="triage.verdict:SUSPICIOUS", index=case.index("registry"),
                           case_id=case.id)  # fmt: skip
    assert [r.get("ValueData") for r in found["results"]] == [DBG], found


def test_an_index_that_cannot_be_read_is_named_once_with_the_note_for_it(rig):  # noqa: F811
    """An index the count can't read can also hold a stamp with no value; running triage again
    can't fix what can't be read, so the index is named once, in the unread note."""
    client, new = rig
    case = new("gnonce")
    client.indices.create(index=case.index("registry"), body=TEXT)
    stamp = {"triage.verdict": "SUSPICIOUS"}
    put(client, case, [("registry", "ONCE1", {**stamp, "triage.value": "x"}),
                       ("registry", "ONCE1", stamp)])  # fmt: skip
    got = notes(srv.idx_case_summary(case_id=case.id)["leads"])
    assert list(got.values()) == [(["registry"], 0)] and "idx_search" in next(iter(got)), got


def test_a_case_triaged_before_the_upgrade_names_the_artifacts_whose_values_are_missing(rig):  # noqa: F811
    client, new = rig
    case = old_case(client, new, "gnold")
    leads = srv.idx_case_summary(case_id=case.id)["leads"]
    assert leads["hosts"] == {"OLD1": {"rules": [["Rule A", 1]]}}, leads  # no value to lead with
    [(advice, (artifacts, more))] = notes(leads).items()
    assert (artifacts, more) == (["registry", "shimcache"], 0)
    assert "idx_enrich_triage" in advice and "not absent" in advice, advice
    assert "idx_search" not in advice, advice  # not the unread note
    assert not SYNTAX.search(advice), advice


def test_running_idx_enrich_triage_again_records_the_values_the_note_says(rig):  # noqa: F811
    client, new = rig
    case = old_case(client, new, "gnredo")
    tr.enrich_remote(client, case.id)
    client.indices.refresh(index=case.prefix + "*")
    leads = srv.idx_case_summary(case_id=case.id)["leads"]
    assert {row[0] for row in leads["hosts"]["OLD1"]["suspicious"]} == {PUB, DBG}, leads
    assert "not_counted" not in leads, leads


def test_a_case_triaged_by_this_version_gets_no_note(main):  # noqa: F811
    client, case, _ = main
    leads = srv.idx_case_summary(case_id=case.id)["leads"]
    assert "not_counted" not in leads, leads


def test_an_unread_index_and_values_never_recorded_are_both_named_each_with_its_advice(rig):  # noqa: F811
    client, new = rig
    case = text_case(client, new, "gnboth", "NB1")
    stamp = {"triage.verdict": "SUSPICIOUS", "triage.checked": True, "triage.reason": "old"}
    put(client, case, [("amcache", "NB1", {"FullPath": AMC, **stamp})])
    leads = srv.idx_case_summary(case_id=case.id)["leads"]
    got = notes(leads)
    assert sorted(got.values()) == [(["amcache"], 0), (["registry"], 0)], got
    unread = next(a for a, (arts, _) in got.items() if arts == ["registry"])
    unvalued = next(a for a, (arts, _) in got.items() if arts == ["amcache"])
    assert "idx_search" in unread and "idx_enrich_triage" not in unread, got
    assert "idx_enrich_triage" in unvalued and "idx_search" not in unvalued, got
    assert [row[0] for row in leads["hosts"]["NB1"]["suspicious"]] == [PUB], leads


def test_many_unread_artifacts_keep_the_leads_in_a_quarter_of_the_reply(rig):  # noqa: F811
    client, new = rig
    case = new("gnmany")
    names = [f"delim-a-file-name-as-long-as-a-real-export-{i:03}" for i in range(150)]
    for n in names:
        client.indices.create(index=case.index(n), body=TEXT)
    docs = [(n, "MANY1", {"triage.verdict": "SUSPICIOUS", "triage.value": "x"}) for n in names]
    put(client, case, docs + [("hayabusa", "MANY1", {"RuleTitle": "Rule A", "Level": "high"})])
    leads = srv.idx_case_summary(case_id=case.id)["leads"]
    assert len(json.dumps(leads)) * 4 <= srv.REPLY_BYTES
    [(artifacts, more)] = notes(leads).values()
    assert artifacts == names[: len(artifacts)] and more == 150 - len(artifacts) > 0, leads
    assert leads["hosts"] == {"MANY1": {"rules": [["Rule A", 1]]}}  # the hosts keep their room


def test_an_unread_hayabusa_index_is_named_with_the_detections_advice_not_the_triage_one(rig):  # noqa: F811
    """The rules count can fail on the Hayabusa index as the triage count fails on the others:
    each is named with the advice for what its index holds."""
    client, new = rig
    case = text_case(client, new, "gnrules", "NR1")
    body = {"mappings": {"properties": {"RuleTitle": {"type": "text"}, "host.id": {
        "type": "keyword"}, "Level": {"type": "keyword"}}}}  # fmt: skip
    client.indices.create(index=case.index("hayabusa"), body=body)
    put(client, case, [("hayabusa", "NR1", {"RuleTitle": "Rule A", "Level": "high"})])
    got = notes(srv.idx_case_summary(case_id=case.id)["leads"])
    rules = [a for a, (arts, _) in got.items() if "hayabusa" in arts]
    assert len(rules) == 1, got
    [advice] = rules
    assert got[advice] == (["hayabusa"], 0), got  # never beside the triage-stamped ones
    route = "idx_search over the case's Hayabusa indices finds the alerts of level high and above"
    assert route in advice and "not absent" in advice, advice
    assert not any(w in advice for w in ("SUSPICIOUS", "triage")), advice  # not the unread note
    assert not SYNTAX.search(advice), advice
    [triage] = [a for a, (arts, _) in got.items() if arts == ["registry"]]
    assert "idx_search" in triage and "SUSPICIOUS" in triage, got  # the others keep theirs


def test_a_second_pass_that_leaves_out_every_index_writes_no_row(rig, monkeypatch):  # noqa: F811
    """The first pass times out and names no index, so all five are unread and the second
    pass leaves each one out. The cluster answers that whole and empty (no shard asked, none
    failed): no row is written, and the one note names all five as missing, not absent."""
    client, new = rig
    case = new("gnall")
    names = [f"delim-all-unread-{i}" for i in range(5)]
    for n in names:
        client.indices.create(index=case.index(n), body=KEYWORD)
    stamp = {"triage.verdict": "SUSPICIOUS", "triage.checked": True, "triage.reason": "why"}
    put(client, case, [(n, "ALL1", {**stamp, "triage.value": f"C:\\all\\{n}.exe"}) for n in names])
    seen = _FirstPassTimesOut(client)
    monkeypatch.setattr(srv, "_get_os", lambda: seen)
    leads = srv.idx_case_summary(case_id=case.id)["leads"]
    left_out = {f"-{case.index(n)}" for n in names}
    assert left_out <= set(seen.second.split(",")), seen.second
    shards = seen.answer["_shards"]
    assert (shards["total"], shards["successful"], shards["failed"]) == (0, 0, 0), seen.answer
    assert all("suspicious" not in h for h in leads.get("hosts", {}).values()), leads
    [(advice, (artifacts, more))] = notes(leads).items()
    assert (artifacts, more) == (names, 0), leads
    assert advice == srv._UNREAD_ADVICE and "not absent" in advice, advice
