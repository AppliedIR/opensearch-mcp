"""Two different memory images never share an evidence unit or a document id.

Each image goes through the real memory ingest (`cmd_ingest_memory`): a plain
file, and each image of an archive that holds two. No default write context
is open (`no_case_dirs`): the ingest opens every unit itself. Volatility is a
stand-in that gives every image the same pslist record, so only the image's
unit can tell their documents apart: two images with one file name included,
and two images of one machine.
The client is a stand-in that keeps what each bulk request sent.
"""

from __future__ import annotations

import argparse
import json
import shutil
import zipfile
from types import SimpleNamespace
from unittest import mock

import pytest
from opensearchpy.serializer import JSONSerializer

from opensearch_mcp import ingest_cli as cli
from opensearch_mcp import ingest_status
from opensearch_mcp import parse_memory as pm
from opensearch_mcp import write_context as wc

pytestmark = pytest.mark.no_case_dirs

RECORD = {
    "PID": 4,
    "PPID": 0,
    "ImageFileName": "System",
    "CreateTime": "2024-03-01T12:00:00+00:00",
}


class _Client:
    transport = SimpleNamespace(serializer=JSONSerializer())

    def __init__(self):
        self.sent: list[tuple[str, dict]] = []  # (_id, document)
        self.indices = SimpleNamespace(
            get_settings=self._no,
            simulate_index_template=self._no,
            get=lambda **kw: {},  # no index from before 0.6.4
        )

    @staticmethod
    def _no(**kw):
        raise RuntimeError("not modelled")

    def bulk(self, *a, body=None, **kw):
        lines = [x for x in body.split("\n") if x]
        items = []
        for meta, source in zip(lines[0::2], lines[1::2]):
            m = json.loads(meta)
            op = next(iter(m))
            self.sent.append((m[op]["_id"], json.loads(source)))
            items.append({op: {"_index": m[op]["_index"], "_id": m[op]["_id"], "status": 201}})
        return {"errors": False, "items": items, "took": 1}


@pytest.fixture
def ingest(tmp_path, monkeypatch):
    """Ingest a path; returns every (_id, vhir.unit) the client was sent for it."""
    assert wc.current() is None  # no unit open before the ingest opens its own
    case = tmp_path / "cases" / "c1"
    case.mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: c1\n")
    monkeypatch.setattr(wc, "case_dir_for", lambda c: case if c == "c1" else None)
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path / "status")
    for name in ("_preflight_shard_capacity", "_ensure_case_active"):
        monkeypatch.setattr(cli, name, mock.MagicMock())
    audit = mock.MagicMock()
    audit.return_value._next_audit_id.return_value = "aid-1"
    monkeypatch.setattr(cli, "AuditWriter", audit)
    monkeypatch.setattr(cli, "_load_case_host_dict", lambda *a, **k: None)
    monkeypatch.setattr(cli, "_resolve_case_id", lambda c: "c1")
    monkeypatch.setattr(pm, "_find_vol3", lambda: "true")
    monkeypatch.setattr(pm, "run_vol3_plugin", lambda *a, **k: [dict(RECORD)])

    def run(path, run_id: str, fields=("vhir.unit",)) -> list[tuple]:
        client = _Client()
        monkeypatch.setattr(cli, "get_client", lambda: client)
        monkeypatch.setenv("VHIR_INGEST_RUN_ID", run_id)
        args = argparse.Namespace(
            path=str(path), case="c1", hostname="h", tier=1, plugins="windows.pslist",
            yes=True, timeout=10,
        )  # fmt: skip
        try:
            cli.cmd_ingest_memory(args)
        finally:
            wc.set_current(None)  # the next ingest starts with no unit open, as a new process
        return [(i, *(d[f] for f in fields)) for i, d in client.sent]

    run.case = case
    return run


def _image(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\0" * 64)
    return path


def test_two_plain_images_with_one_file_name_get_their_own_units_and_ids(ingest, tmp_path):
    (a,) = ingest(_image(tmp_path / "host-a" / "memory.raw"), "two-plain-1")
    (b,) = ingest(_image(tmp_path / "host-b" / "memory.raw"), "two-plain-2")
    assert a[1] != b[1]  # units
    assert a[0] != b[0]  # document ids


def test_two_images_of_one_machine_with_one_file_name_get_their_own_ids(ingest):
    """The first image's run makes its machine; the examiner joins the second
    image's host name to that machine, as the Hosts tab does. One machine key,
    so only each image's unit keeps their ids apart."""
    from sift_common import host_identity as hi

    case = ingest.case
    fields = ("vhir.unit", "vhir.host_key")
    (a,) = ingest(_image(case / "evidence" / "a" / "memory.raw"), "one-host-1", fields)
    (machine,) = hi.load(case).machines.values()
    second = _image(case / "evidence" / "b" / "memory.raw")
    locator = hi.unit_locator(second, case)
    unit = hi.unit_key(locator)
    hi.append_observations(case, [{"kind": "unit", "unit": unit, "locator": locator}])
    hi.append_decision(case, {"action": "confirm", "examiner": "test", "args": {"machines": [
        {"key": machine.keys[0], "canonical": machine.canonical,
         "pairs": [*map(list, machine.pairs), [unit, "h"]]}]}},
        hi.load(case).obs_offset)  # fmt: skip
    (b,) = ingest(second, "one-host-2", fields)
    assert a[2] == b[2] == machine.keys[0]  # one machine
    assert b[1] == unit != a[1]  # two units
    assert a[0] != b[0]  # two document ids


def test_one_image_ingested_again_keeps_its_unit_and_id(ingest, tmp_path):
    image = _image(tmp_path / "host-a" / "memory.raw")
    assert ingest(image, "again-1") == ingest(image, "again-2")


@pytest.mark.skipif(not shutil.which("7z"), reason="needs 7z")
def test_a_plain_image_and_each_image_of_an_archive_get_their_own_units_and_ids(
    ingest, tmp_path, monkeypatch
):
    from opensearch_mcp import ops

    monkeypatch.setattr(ops, "extraction_step", mock.MagicMock())
    archive = tmp_path / "mem.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for name in ("memory.raw", "other.raw"):
            z.writestr(name, b"\0" * 64)
    plain = ingest(_image(tmp_path / "host-a" / "memory.raw"), "mixed-1")
    members = ingest(archive, "mixed-2")
    sent = plain + members
    assert len(sent) == 3  # one record from each of the three images
    assert len({unit for _, unit in sent}) == 3
    assert len({doc_id for doc_id, _ in sent}) == 3
