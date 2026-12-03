"""Which step maps triage.value, against a cluster as test_case_leads_cluster runs: an index ingest
makes after enrich mapped the case's indices, and an index whose value already arrived as text.
Skipped without a cluster; values are synthetic."""

from __future__ import annotations

import pytest
from test_case_leads_cluster import DBG, IFEO, PUB, older_templates, put, rig  # noqa: F401

from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote as tr

pytestmark = pytest.mark.integration

LATE = "C:\\Temp\\late.exe"


def test_an_index_ingest_makes_while_enrich_runs_is_mapped_and_in_the_leads(rig, monkeypatch):  # noqa: F811
    """enrich and ingest both hold the case lock shared, so ingest can make an index after the
    enrich step mapped the case's indices; the file step still stamps it."""
    client, new = rig
    case = new("glate")
    put(client, case, [("shimcache", "LATE1", {"Path": PUB})])
    late = f"{case.prefix}shimcache-1"
    first = tr._enrich_registry_persistence  # the first step after the mapping

    def ingest_then_first(c, case_ix, on_progress=None, deadline=None):  # the step's signature
        got = client.bulk(body=[{"index": {"_index": late}}, {"host.id": "LATE1", "Path": LATE}],
                          refresh=True)  # fmt: skip
        assert not got.get("errors"), got
        return first(c, case_ix, on_progress, deadline)

    monkeypatch.setattr(tr, "_enrich_registry_persistence", ingest_then_first)
    tr.enrich_remote(client, case.id)
    client.indices.refresh(index=case.prefix + "*")
    leads = srv.idx_case_summary(case_id=case.id)["leads"]["hosts"]["LATE1"]["suspicious"]
    assert {row[0] for row in leads} == {PUB, LATE}, leads
    field = client.indices.get_field_mapping(index=late, fields="triage.value")[late]["mappings"]
    leaf = field.get("triage.value", {}).get("mapping", {}).get("value", {})
    assert leaf.get("type") == "keyword", field


def test_an_index_whose_value_is_already_text_is_named_in_the_leads_never_left_out(rig):  # noqa: F811
    """put_mapping can't change a text field to keyword (a 400 on that index, the others mapped);
    the leads count the other indices and name the artifact they could not count."""
    client, new = rig
    case = new("gtext")
    with older_templates(client, case):  # the field arrives as text, by dynamic mapping
        debugger = {"KeyPath": IFEO + "sethc.exe", "ValueName": "Debugger", "ValueData": DBG}
        put(client, case, [("registry", "TXT1", {**debugger, "triage.value": "x"})])
    put(client, case, [("shimcache", "TXT1", {"Path": PUB})])
    res = tr.enrich_remote(client, case.id)
    assert [f["index"] for f in res["_mapped"]] == [case.index("registry")], res["_mapped"]
    assert "cannot be changed from type [text] to [keyword]" in res["_mapped"][0]["error"]
    client.indices.refresh(index=case.prefix + "*")
    leads = srv.idx_case_summary(case_id=case.id)["leads"]
    assert [row[0] for row in leads["hosts"]["TXT1"]["suspicious"]] == [PUB], leads
    [note] = leads.get("not_counted", [{}])  # one note: the index it could not read
    assert note.get("artifacts") == ["registry"], leads
    advice = note.get("advice", "")
    assert "idx_search" in advice and "SUSPICIOUS" in advice and "not absent" in advice, advice
    assert not any(s in advice for s in ("idx_search(", "=", "[", "{", ':"')), advice  # no syntax


def test_a_case_whose_only_judged_index_is_text_still_gets_the_note(rig):  # noqa: F811
    client, new = rig
    case = new("gtextonly")
    with older_templates(client, case):
        debugger = {"KeyPath": IFEO + "osk.exe", "ValueName": "Debugger", "ValueData": DBG}
        put(client, case, [("registry", "TXT2", {**debugger, "triage.value": "x"})])
    tr.enrich_remote(client, case.id)
    client.indices.refresh(index=case.prefix + "*")
    leads = srv.idx_case_summary(case_id=case.id).get("leads", {})
    assert [n.get("artifacts") for n in leads.get("not_counted", [])] == [["registry"]], leads
