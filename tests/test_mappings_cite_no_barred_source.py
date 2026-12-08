"""Every source the shipped mappings cite is Microsoft's, ECS's or our own
measurement: no cite key, source text or URL names Winlogbeat, a beats page or
an exported-fields page, and no row cites such a key."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

MAPPINGS = Path(__file__).resolve().parents[1] / "src" / "opensearch_mcp" / "mappings"
BARRED = re.compile(r"winlogbeat|exported-fields|/beats/|\bWLB\b", re.I)


def _files() -> list[Path]:
    return sorted(p for p in MAPPINGS.iterdir() if p.is_file() and p.suffix in {".tsv", ".json"})


def _barred_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if BARRED.search(line)]


def test_the_mappings_are_there():
    names = {p.name for p in _files()}
    assert {"evtx_fields.tsv", "evtx_fields_cites.tsv"} <= names


@pytest.mark.parametrize("path", _files(), ids=lambda p: p.name)
def test_no_mapping_names_a_barred_source(path):
    assert _barred_lines(path.read_text(encoding="utf-8")) == []


def test_every_row_cite_is_a_listed_key():
    cites = MAPPINGS / "evtx_fields_cites.tsv"
    keys = {line.split("\t")[0] for line in cites.read_text().splitlines()[1:]}
    rows = (MAPPINGS / "evtx_fields.tsv").read_text().splitlines()[1:]
    cited = {key for row in rows for key in row.split("\t")[-1].split()}
    assert cited - keys == set()


@pytest.mark.parametrize(
    "line",
    [
        "WLB\tWinlogbeat\thttps://www.elastic.co/guide/en/beats/winlogbeat/current/x.html",
        "Security\tA\t4624\tuser.name\tTargetUserName\t-\tnone\tMSL4624 WLB",
        "K\tECS\thttps://www.elastic.co/guide/en/beats/x/current/exported-fields-y.html",
    ],
    ids=["key", "row-cite", "page"],
)
def test_a_barred_source_is_found(line):
    assert _barred_lines(f"ok\n{line}\n") == [line]
