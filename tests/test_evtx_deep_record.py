"""A record nested deeper than the surrogate walk can recurse, with a \\u escape that
sends it through the walk, is skipped and counted like a record that is not JSON;
every other record in the file is still sent. So is a record nested deeper than
normalize_event or the Data_raw text can recurse, without an escape. Unit test: the
reader and the bulk write are stubbed. Values are synthetic."""

import json
import sys

import pytest

from opensearch_mcp import parse_evtx

N, DEEP = 5, 3
# the deep value's leaf, a lone surrogate last: as json.loads makes it, and as the walk
# writes it, the surrogate as visible text (a backslash, then udcff)
LEAF_RAW = "Jos" + chr(0xE9) + chr(0xDCFF)
LEAF_SHOWN = "Jos" + chr(0xE9) + chr(0x5C) + "udcff"
# a System record's computer name, with the same lone surrogate
HOST_SHOWN = "RIG01" + chr(0x5C) + "udcff"


def _nested(depth, escape=True):
    # \u escapes: the record takes the walk, and its leaf ends in a lone surrogate
    text = '"Jos\\u00e9\\udcff"' if escape else '"rig"'
    return '{"k": ' * depth + text + "}" * depth


# levels of headroom each way: the probe's stack and parse_and_index's differ by a frame
# or two, so the depth is kept this far from where either one stops
SLACK = 25
# a record sent whole stays this far short of where json.loads, the walk or
# normalize_event first stops: on py3.11 normalize_event stopped only 4 levels past
# json.loads (995 and 991, measured outside pytest)
WHOLE_MARGIN = 100


def _stops(where, depth):
    """Which of json.loads and the surrogate walk can't recurse through a record with
    a \\u escape nested `depth` levels deep, json.loads first; None if both can."""
    data = _record(DEEP, where, depth)["data"]
    try:
        data = json.loads(data)
    except RecursionError:
        return "json.loads"
    try:
        parse_evtx._visible_surrogates(data)
    except RecursionError:
        return "the walk"
    return None


def _parsed(where, depth):
    """The record json.loads makes, its deep value built without json, so normalize_event
    can be probed past the depth json.loads stops at."""
    data = json.loads(_record(DEEP, where, 0)["data"])
    value = LEAF_RAW
    for _ in range(depth):
        value = {"k": value}
    if where == "System":
        data["Event"]["System"]["Extra"] = value
    else:
        data["Event"]["EventData"]["Blob"] = value
    return data


def _normalize_stop(where):
    """The shallowest depth normalize_event can't recurse through; None to 20000."""

    def stops(depth):
        try:
            parse_evtx.normalize_event(_parsed(where, depth))
        except RecursionError:
            return True
        return False

    hi = 20000
    if not stops(hi):
        return None
    lo = 0  # a flat record: it gets through
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (lo, mid) if stops(mid) else (mid, hi)
    return hi


def _depth(where):
    """The deep record's nesting, and whether the surrogate walk can recurse through it.
    Probed, not assumed: both limits differ by Python version, and the walk's by
    sift-common too (one frame a level, or two in a py3.11 comprehension), under one
    version number. Where json.loads still parses 2 * SLACK levels past the shallowest
    depth the walk stops at, that depth plus SLACK: parsed, and too deep to walk.
    Otherwise (json.loads stops first, as on py3.11 with a walk of one frame a level,
    or the two stop within 2 * SLACK levels of each other) WHOLE_MARGIN levels short of
    the first of json.loads, the walk and normalize_event to stop: a deep record all
    three get through, sent whole."""
    hi = 20000
    if _stops(where, hi) is not None:
        lo = 0  # a flat record: both get through
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (lo, mid) if _stops(where, mid) else (mid, hi)
        if _stops(where, hi) == "the walk" and _stops(where, hi + 2 * SLACK) == "the walk":
            return hi + SLACK, False
    return min(hi, _normalize_stop(where) or hi) - WHOLE_MARGIN, True


def _record(i, where=None, depth=None, escape=True):
    # a deep System value is not kept: the computer name, which is, holds a lone surrogate
    computer = "RIG01\\udcff" if where == "System" and escape else "RIG01"
    system = (
        '{"EventID": 4688, "Channel": "Security", "Computer": "' + computer + '", '
        f'"EventRecordID": {i}, '
        '"TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:00:00Z"}}, '
        '"Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}}'
    )
    event_data = '{"SubjectUserName": "rig", "NewProcessName": "C:\\\\a.exe"'
    deep = _nested(depth, escape) if where else ""
    if where == "System":
        system += ', "Extra": ' + deep
    if where == "EventData":
        event_data += ', "Blob": ' + deep
    if where == "Data":  # an object-valued EventData.Data: _normalise_data writes Data_raw
        event_data += ', "Data": ' + deep
    data = '{"Event": {"System": ' + system + '}, "EventData": ' + event_data + "}}}"
    return {"data": data, "event_record_id": i, "timestamp": "2024-01-15T10:00:00Z"}


def _send(monkeypatch, records, sources=None):
    """Counts and the record ids sent; each sent document goes to `sources` if given."""
    sent = []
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
    if sources is not None:
        sources.extend(a["_source"] for a in sent)
    return counts, [a["_source"]["winlog.record_id"] for a in sent]


@pytest.mark.parametrize("where", ["System", "EventData"])
def test_a_record_too_deep_for_the_walk_is_skipped_and_the_rest_are_sent(
    monkeypatch, record_property, where
):
    """Where json.loads parses a record the walk can't recurse through, that record is
    skipped and counted (branch A). Where none exists, a deep record json.loads, the
    walk and normalize_event all get through is walked and sent whole, its lone
    surrogate written as the walk writes it (branch B). Either way every other record
    is sent."""
    depth, walkable = _depth(where)
    record_property("branch", "B" if walkable else "A")
    record_property("depth", depth)
    records = [_record(i, where, depth) if i == DEEP else _record(i) for i in range(1, N + 1)]
    assert "\\u" in records[DEEP - 1]["data"]
    sources = []
    counts, ids = _send(monkeypatch, records, sources)
    if not walkable:
        assert counts == (N - 1, 1, 0)
        assert ids == [str(i) for i in range(1, N + 1) if i != DEEP]
    else:
        assert counts == (N, 0, 0)
        assert ids == [str(i) for i in range(1, N + 1)]
        sent = sources[DEEP - 1]
        if where == "EventData":
            value = sent["winlog.event_data"]["Blob"]
            for _ in range(depth):  # level by level: == on it would recurse as deep
                assert list(value) == ["k"]
                value = value["k"]
            assert value == LEAF_SHOWN  # walked: unwalked, it would be LEAF_RAW
        else:
            # walked: the computer name's lone surrogate is written as visible text
            assert sent["host.name"] == HOST_SHOWN
            # normalize_event keeps the System fields it names: the record is sent
            # as the same record without the deep value is
            deep = ', "Extra": ' + _nested(depth)
            twin = dict(records[DEEP - 1], data=records[DEEP - 1]["data"].replace(deep, ""))
            assert deep in records[DEEP - 1]["data"] and "\\u" in twin["data"]
            shallow = []
            _send(monkeypatch, [twin], shallow)
            assert sent == shallow[0]


def _first_to_stop(where, step):
    """The shallowest depth (in steps of 100) that json.loads or `step` can't recurse
    through, and which of the two stops there: the limits differ by Python version,
    so they are probed. A RecursionError from either is a RuntimeError, which
    parse_and_index counts as a skipped record."""
    for depth in range(100, 20001, 100):
        try:
            data = json.loads(_record(DEEP, where, depth, escape=False)["data"])
        except RecursionError:
            return "json.loads", depth
        try:
            step(data)
        except RecursionError:
            return step.__name__, depth
    pytest.fail(f"json.loads and {step.__name__} both parse every depth up to 20000 here")


def _normalise(data):
    parse_evtx._normalise_data(parse_evtx.normalize_event(data))


# Which stops first, by Python: the Data_raw text always stops before json.loads;
# py3.12's json.loads parses deeper than normalize_event recurses, py3.10's and
# py3.11's stop first, so there the deepest record is one json.loads can't parse
NORMALIZE_FIRST = "normalize_event" if sys.version_info >= (3, 12) else "json.loads"


@pytest.mark.parametrize(
    "where, step, first",
    [
        pytest.param("Data", _normalise, "_normalise", id="Data_raw text"),
        pytest.param(
            "EventData", parse_evtx.normalize_event, NORMALIZE_FIRST, id="normalize_event"
        ),
    ],
)
def test_a_record_too_deep_to_normalise_is_skipped_and_the_rest_are_sent(
    monkeypatch, where, step, first
):
    stopped, depth = _first_to_stop(where, step)
    assert stopped == first
    records = [
        _record(i, where, depth, escape=False) if i == DEEP else _record(i)
        for i in range(1, N + 1)
    ]
    assert "\\u" not in records[DEEP - 1]["data"]
    counts, ids = _send(monkeypatch, records)
    assert counts == (N - 1, 1, 0)
    assert ids == [str(i) for i in range(1, N + 1) if i != DEEP]
