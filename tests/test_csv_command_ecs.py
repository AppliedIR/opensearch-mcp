# ruff: noqa: F811 - `cluster`, `cases` and `new_process` are the fixtures imported below
"""`opensearch-ingest csv --tool <tool>` stamps the tool as the parse method,
so a pre-parsed CSV gets the same ECS copies as the scan route gives it.

The route is real: `ingest_cli.cmd_csv`; OpenSearch is the record-id stand-in.
"""

from __future__ import annotations

import argparse
import contextlib
import io
from unittest import mock

from record_ids_cluster import make_case
from test_record_ids import MACHINE, cases, cluster, new_process  # noqa: F401
from test_windows_parser_ecs import AMCACHE

from opensearch_mcp import ingest_cli
from opensearch_mcp import write_context as wc

SHA1 = "0123456789abcdef0123456789abcdef01234567"


def test_csv_command_writes_the_tools_ecs_copies(cluster, cases, monkeypatch):
    from sift_common import host_identity

    monkeypatch.setattr(host_identity, "new_machine_key", lambda: MACHINE)
    make_case(cases, "prof")
    csv = cases / "prof" / "evidence" / "amcache" / "Amcache_UnassociatedFileEntries.csv"
    csv.parent.mkdir(parents=True, exist_ok=True)
    csv.write_text(AMCACHE)
    monkeypatch.setattr(ingest_cli, "get_client", cluster.client)
    for name in ("_preflight_shard_capacity", "_ensure_case_active"):
        monkeypatch.setattr(ingest_cli, name, mock.MagicMock())
    monkeypatch.setattr(ingest_cli, "_load_case_host_dict", lambda *a, **k: None)
    monkeypatch.setattr(ingest_cli, "_resolve_case_id", lambda c: "prof")
    audit = cases.parent / "audit"
    audit.mkdir(exist_ok=True)
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(audit))
    args = argparse.Namespace(
        tool_name="amcache", csv_path=str(csv), hostname="HOST-S", case="prof"
    )
    out = io.StringIO()
    try:
        with contextlib.redirect_stderr(out), contextlib.redirect_stdout(out):
            ingest_cli.cmd_csv(args)
    finally:
        wc.set_current(None)
    docs = [d for (i, _), d in cluster.store.items() if "-amcache-" in i]
    assert len(docs) == 1, out.getvalue()
    assert docs[0].get("vhir.parse_method") == "amcache"
    assert docs[0].get("file.hash.sha1") == SHA1
