"""A supertimeline ingested into a cluster is found by a time-range query.

Its rows went in with `time` (HH:MM:SS) as @timestamp, which the index's
date field ignores as malformed, so no row had a time and a range query found
none. Templates are the tree's, under this run's names. Values are synthetic.
"""

from __future__ import annotations

import pytest
from test_event_time_owner import l2t_rows, write_l2t
from test_host_keys_cluster import cases, client  # noqa: F401

from opensearch_mcp import parse_delimited
from opensearch_mcp import write_context as wc
from opensearch_mcp.paths import stem_type

pytestmark = pytest.mark.integration


def test_every_supertimeline_row_is_found_in_its_time_range(client, cases, tmp_path):  # noqa: F811
    case, _ = cases("evtime")
    rows = l2t_rows()
    path = tmp_path / "supertimeline.csv"
    write_l2t(path, [r for r, _ in rows])
    ctx = wc.open_unit(case, "evidence/HOST-A", "HOST-A", source="test")
    with wc.writing(ctx):
        index = wc.index_name(stem_type("delim", "supertimeline"))
        count, *_ = parse_delimited.ingest_delimited(path, client, index, "HOST-A")
    client.indices.refresh(index=index)
    assert count == 200
    assert client.count(index=index)["count"] == 200
    first = min(w for _, w in rows).isoformat()
    last = max(w for _, w in rows).isoformat()
    query = {"query": {"range": {"@timestamp": {"gte": first, "lte": last}}}}
    assert client.count(index=index, body=query)["count"] == 200
