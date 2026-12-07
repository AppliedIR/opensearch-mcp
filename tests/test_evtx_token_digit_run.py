"""A Security field value of %% and a digit run longer than any message id
is kept whole, as stored, with no <Field>Raw copy, and the file's every
record is sent. Message ids are 32-bit, so a token has at most 10 digits.
Unit test: the reader and the bulk write are stubbed. Values are synthetic."""

import json

import pytest

from opensearch_mcp import parse_evtx
from opensearch_mcp.normalize import normalize_event

# past the 4300 digits int() converts; one past a 32-bit id's 10 digits
LONG = "%%" + "9" * 4301
ELEVEN = "%%" + "1" * 11
N, ODD = 1500, 1200  # the odd record is in the second bulk flush


def _system(eid, i=1):
    return {
        "EventID": eid,
        "Channel": "Security",
        "Computer": "RIG01",
        "EventRecordID": i,
        "TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:00:00Z"}},
        "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
    }


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("DisplayName", LONG),
        ("UserAccountControl", f"%%2080\r\n\t\t{LONG}"),
        ("DisplayName", ELEVEN),
    ],
    ids=["past-int-digits-alone", "past-int-digits-beside-a-known-one", "eleven-digits"],
)
def test_a_digit_run_too_long_for_a_message_id_is_kept_whole(field, value):
    data = {field: value}
    doc = normalize_event({"Event": {"System": _system(4720), "EventData": data}})
    assert (doc["winlog.event_data"][field], doc.get(f"winlog.event_data.{field}Raw"), data) == (
        value, None, {field: value})  # fmt: skip


def _records():
    for i in range(1, N + 1):
        data = {"TargetUserName": "rig", "DisplayName": LONG if i == ODD else "%%1793"}
        event = {"Event": {"System": _system(4720, i), "EventData": data}}
        yield {"data": json.dumps(event), "event_record_id": i, "timestamp": "2024-01-15T10:00:00Z"}


def test_a_file_with_such_a_record_sends_every_record(monkeypatch):
    sent = []
    records = list(_records())
    monkeypatch.setattr(
        parse_evtx,
        "PyEvtxParser",
        lambda path: type("R", (), {"records_json": lambda self: records})(),
    )
    monkeypatch.setattr(
        parse_evtx, "flush_bulk", lambda client, actions: (sent.extend(actions) or len(actions), 0)
    )
    counts = parse_evtx.parse_and_index(
        evtx_path="rig.evtx", client=None, index_name="i", source_file="rig.evtx"
    )
    assert counts == (N, 0, 0)
    docs = {a["_source"]["winlog.record_id"]: a["_source"] for a in sent}
    assert sorted(docs, key=int) == [str(i) for i in range(1, N + 1)]
    assert docs[str(ODD)]["winlog.event_data"]["DisplayName"] == LONG
    assert docs[str(N)]["winlog.event_data"]["DisplayName"] == "<value not set>"
