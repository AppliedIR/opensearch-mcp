"""The case summary's advice says where to look, not what to type: no reply string outside the
evidence carries a query clause or a call with arguments, and each indexed artifact's hint still
names suggest_tools for that artifact. Stand-in cluster; values are synthetic."""

from __future__ import annotations

import re

import pytest
from test_partial_shard_answers import run  # noqa: F401 (a fixture)
from test_reply_fits import TYPES, _HostsCluster, _many_hosts

from opensearch_mcp import server as srv

SYNTAX = re.compile(
    r"\b\w+\(\s*\w+\s*="  # a call with a keyword argument
    r"|\b\w+="  # an argument to type, bare
    r"|\b[A-Za-z_][\w.]+\\?\*?:[\w*(\[\"<]"  # field:value (a drive letter is one character)
    r"|\[\S+ TO \S+\]|\b_exists_\b|\b(?:AND|OR|NOT)\b"  # range, exists, boolean operators
    r"|\b\w+\(\s*(?!e?s\))[A-Za-z_]\w*\s*[,)]"  # a call, bare argument; a plural's (s) is prose
    r"|\b\w+\"?\s*[=:]\s*(?:true|false)\b"  # a flag set on or off
    r"|(?<![\w-])--[a-z]"  # a command-line option
)


def advice_strings(reply):
    """Every string in the reply with a space in it, outside index names, times and audit ids."""
    out = []

    def walk(node, key=""):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, str) and " " in node and key not in (
                "audit_id", "earliest", "latest", "index", "indices"):  # fmt: skip
            out.append(node)

    walk(reply)
    return out


def hinted(run, monkeypatch):  # noqa: F811
    """Summaries until every hint is given and the pointer comes, at most 6."""
    srv.reset_enrichment_state()
    c = _HostsCluster(_many_hosts(monkeypatch, 2), ["mft", "usn", "evtx", "prefetch", "hayabusa"])
    out = [run(c, "idx_case_summary", case="acme")]
    while len(out) < 6 and (len(out) < 2 or out[-1].get("investigation_hints") !=
                            out[-2].get("investigation_hints")):  # fmt: skip
        out.append(run(c, "idx_case_summary", case="acme"))
    return out


def test_no_reply_string_outside_evidence_carries_query_or_call_syntax(run, monkeypatch):  # noqa: F811
    replies = hinted(run, monkeypatch)
    assert replies[-1].get("investigation_hints") == replies[-2].get("investigation_hints")
    crowded = run(_HostsCluster(_many_hosts(monkeypatch, 240), TYPES), "idx_case_summary",
                  case="acme")  # fmt: skip
    assert "hosts_note" in crowded, sorted(crowded)
    found = {m.group(0) for r in [*replies, crowded] for s in advice_strings(r)
             for m in SYNTAX.finditer(s)}  # fmt: skip
    assert not found, sorted(found)


def test_older_intel_stamps_get_advice_without_syntax(run, monkeypatch):  # noqa: F811
    """A case whose documents carry an older release's single threat-intel stamp:
    the warning names the tool that clears them, and no reply string carries syntax."""
    srv.reset_enrichment_state()
    c = _HostsCluster(_many_hosts(monkeypatch, 2), ["evtx"])
    c.counts = {"threat_intel.verdict": 3}
    reply = run(c, "idx_case_summary", case="acme")
    (warning,) = [w for w in reply.get("warnings", []) if "threat-intel stamp" in w]
    assert warning.startswith("3 documents") and "idx_enrich_intel" in warning, warning
    assert "force" in warning, warning
    found = {m.group(0) for s in advice_strings(reply) for m in SYNTAX.finditer(s)}
    assert not found, sorted(found)


@pytest.mark.parametrize("artifact", ["mft", "usn", "evtx"])
def test_each_indexed_artifact_still_gets_advice_naming_its_location(run, monkeypatch, artifact):  # noqa: F811
    given = [h for r in hinted(run, monkeypatch) for h in r.get("investigation_hints") or []]
    hints = [h for h in given if artifact.upper() in h.upper()]
    assert hints, f"no advice for {artifact}: {given}"
    named = re.compile(rf"suggest_tools\W+(?:\w+\W+){{0,2}}{artifact}\b", re.I)
    assert any(named.search(h) for h in hints), hints


def test_control_the_syntax_check_catches_the_query_forms():
    for s in ("event.code:4624", "idx_aggregate(field='host.id', query=x)", "InUse:False",
              "UpdateReasons:*Delete* AND ParentPath:*Prefetch*", "SI<FN:True", "with index=.",
              "UpdateTimestamp:[<from> TO <to>]", "FileName\\:(*.exe)", "force = true",
              "force: true", "--force", '{"force": true}', "idx_enrich_intel(force)"):  # fmt: skip
        assert SYNTAX.search(s), s
    for s in ("Logons (event 4624) show who signed in.", "C:\\Users\\Public\\p.exe",
              "See suggest_tools for usn: its investigation patterns.",
              "3 document(s) in 2 index(es); idx_enrich_intel, run with force, clears them -- "
              "a forced run"):  # fmt: skip
        assert not SYNTAX.search(s), s
