"""A row's time becomes @timestamp in one place, the same way in both parsers.

A delimited and a JSON file each turned a time column into @timestamp with
their own code. A value neither understood (a time of day alone, free text, a
US date) went to @timestamp as it was; OpenSearch ignores a malformed date, so
the document was stored without a time and no note said so. A log2timeline
CSV's `time` column (HH:MM:SS) was taken as its time field, so a supertimeline
had no time at all. These rows run the real parsers with only the bulk send
captured; every value is synthetic.

A zone name that doesn't start with a letter or has ".." in it (an l2t
row's, the registry's or the examiner's) is no zone: a file's path, even to a
zone file, is never read, and the POSIX form "<+03>-3" is counted.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import struct
import time
from datetime import datetime, timedelta, timezone

import dateutil.tz
import pytest
from test_hayabusa_timestamp import ROWS as HAYABUSA_ROWS
from test_hayabusa_timestamp import _csv as hayabusa_csv

from opensearch_mcp import (
    discover,
    ingest_cli,
    parse_delimited,
    parse_json,
    parse_transcripts,
    reduced,
)
from opensearch_mcp.paths import (
    L2T_TIME,
    NO_TIME_FIELD,
    TIME_NOT_UNDERSTOOD,
    no_time_field_note,
    resolve_timezone,
)

L2T_HEADER = [
    "date",
    "time",
    "timezone",
    "MACB",
    "source",
    "sourcetype",
    "type",
    "user",
    "host",
    "short",
    "desc",
    "version",
    "filename",
    "inode",
    "notes",
    "format",
    "extra",
]
L2T_NOTE = "values in date+time not understood; not used as the timestamp"


def _l2t_row(i: int, when: datetime, zone: str = "UTC") -> list[str]:
    """One supertimeline row in one of the three shapes psort writes most
    (an event log record, a registry key, a bodyfile entry)."""
    date, clock = when.strftime("%m/%d/%Y"), when.strftime("%H:%M:%S")
    kind = i % 10
    if kind < 7:
        eid = 7000 + i
        short = f"[{eid} / 0x{eid:04x}] Source Name: Synthetic-Svc Strings: ['svc{i}'  'x']"
        desc = (
            f"[{eid} / 0x{eid:04x}] Provider identifier: {{00000000-0000-0000-0000-{i:012d}}} "
            f'Source Name: Synthetic-Svc Message string: "row {i}", stopped, again '
            f"Strings: ['svc{i}'  'x'] Computer Name: HOST-A Record Number: {i}"
        )
        mid = ["...B", "EVT", "WinEVTX", "Creation Time", "-", "HOST-A", short, desc, "2"]
        tail = [f"OS:C:/Synthetic/Logs/System{i % 3}.evtx", "-", "-", "winevtx", "-"]
    elif kind < 9:
        key = f"HKEY_LOCAL_MACHINE\\Software\\Synthetic\\Key{i}"
        mid = ["M...", "REG", "Registry Key", "Content Modification Time", "-", "HOST-A"]
        mid += [f"[{key}] Value{i}: [REG_SZ] x", f"[{key}] Value{i}: [REG_SZ] x", "2"]
        tail = ["OS:C:/Synthetic/Hive/SOFTWARE", "-", "-", "winreg/winreg_default", "-"]
    else:
        mid = ["M...", "FILE", "Bodyfile", "Content Modification Time", "-", "HOST-A"]
        mid += [f"/synthetic/file{i}", f"/synthetic/file{i}", "2"]
        tail = [
            "OS:/synthetic/bodyfile",
            str(1000 + i),
            "-",
            "bodyfile",
            "md5: 0 mode: r/rrwxrwxrwx",
        ]
    return [date, clock, zone, *mid, *tail]


def l2t_rows(n: int = 200) -> list[tuple[list[str], datetime]]:
    """n rows over 2023, every month and days past 12 (so MM/DD order counts)."""
    start = datetime(2023, 1, 1, 0, 0, 37, tzinfo=timezone.utc)
    out = []
    for i in range(n):
        when = start + timedelta(days=i * 1.83, seconds=i * 397)
        out.append((_l2t_row(i, when), when))
    return out


def write_l2t(path, rows) -> None:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(L2T_HEADER)
    w.writerows(rows)
    path.write_text(buf.getvalue())


def _captured(monkeypatch, module) -> list[dict]:
    sent: list[dict] = []

    def capture(client, actions, **kw):
        sent.extend(actions)
        return len(actions), 0

    monkeypatch.setattr(module, "flush_bulk", capture)
    NO_TIME_FIELD.clear()  # this run's notes only, as the CLI starts each run
    TIME_NOT_UNDERSTOOD.clear()
    return sent


def _counted(field: str) -> int:
    return sum(n for _, f, n in TIME_NOT_UNDERSTOOD if f == field)


def _ingest(parser, tmp_path, monkeypatch, value, column="timestamp", sent=1, **kw):
    """One row with `value` in its `column` column (CSV) or key (JSON).
    Returns (@timestamp or None, values counted not understood, what the
    parser returned). `sent`: the documents it must send (0 for a row its window skips)."""
    if parser == "csv":
        captured = _captured(monkeypatch, parse_delimited)
        path = tmp_path / "events.csv"
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\n").writerows([[column, "note"], [value, "x"]])
        path.write_text(buf.getvalue())
        result = parse_delimited.ingest_delimited(path, None, "case-x-delim-h", "h", **kw)
    else:
        captured = _captured(monkeypatch, parse_json)
        path = tmp_path / "events.jsonl"
        path.write_text(json.dumps({column: value, "note": "x"}) + "\n")
        result = parse_json.ingest_json(path, None, "case-x-json-h", "h", **kw)
    docs = [a["_source"] for a in captured]
    assert len(docs) == sent
    for doc in docs:
        assert doc[column] == value  # the raw column is never changed
    stamp = docs[0].get("@timestamp") if docs else None
    return stamp, _counted(column), result


@pytest.fixture(params=["csv", "json"])
def parser(request):
    return request.param


# -- l2t / psort CSV


def test_every_l2t_row_gets_its_date_and_time_in_utc(tmp_path, monkeypatch):
    sent = _captured(monkeypatch, parse_delimited)
    rows = l2t_rows()
    path = tmp_path / "supertimeline.csv"
    write_l2t(path, [r for r, _ in rows])
    count, *_ = parse_delimited.ingest_delimited(path, None, "case-x-delim-supertimeline", "h")
    assert count == 200
    got = [a["_source"].get("@timestamp") for a in sent]
    want = [when.isoformat() for _, when in rows]
    right = sum(g == w for g, w in zip(got, want))
    assert right == 200, f"{right} of 200 right; first: {got[0]!r}, want {want[0]!r}"
    assert [a["_source"]["time"] for a in sent] == [r[1] for r, _ in rows]  # raw kept


def test_an_l2t_zone_is_read_at_its_offset_and_an_unknown_one_is_counted(tmp_path, monkeypatch):
    sent = _captured(monkeypatch, parse_delimited)
    summer = datetime(2023, 7, 15, 12, 0, 0)
    winter = datetime(2023, 1, 15, 12, 0, 0)
    rows = [
        _l2t_row(0, summer, "Europe/Amsterdam"),
        _l2t_row(7, winter, "Europe/Amsterdam"),
        _l2t_row(9, winter, "Mars/Base"),
    ]
    path = tmp_path / "supertimeline.csv"
    write_l2t(path, rows)
    parse_delimited.ingest_delimited(path, None, "case-x-delim-supertimeline", "h")
    got = [a["_source"].get("@timestamp") for a in sent]
    assert got == ["2023-07-15T10:00:00+00:00", "2023-01-15T11:00:00+00:00", None]
    assert f"1 {L2T_NOTE}" in no_time_field_note()
    assert sent[2]["_source"]["timezone"] == "Mars/Base"  # its own column, left alone


# The smallest zone file dateutil reads: the header, one zone type (UTC, no offset), its name
_TZIF = b"TZif" + bytes(16) + struct.pack(">6l", 0, 0, 0, 0, 1, 4) + struct.pack(">lbb", 0, 0, 0)
_TZIF += b"UTC\0"


def _zone_file(tmp_path, kind: str) -> str:
    """An absolute path as a zone name: a real zone file, a file that isn't
    one, or one nobody can read."""
    path = tmp_path / ("zone-" + kind.replace(" ", "-"))  # no space: that alone makes no zone
    path.write_bytes(_TZIF if kind == "a zone file" else b"not a zone file\n")
    if kind == "unreadable":
        path.chmod(0)
    return str(path)


_UP = "../" * 12  # out of any zone folder, to the root

# A zone name that is no zone: (what leads, the file it leads to or None)
NO_ZONE = [
    pytest.param(":", "a zone file", id="colon-zone-file"),
    pytest.param(":", "not a zone file", id="colon-not-zone-file"),
    pytest.param(":", "unreadable", id="colon-unreadable"),
    pytest.param("", "a zone file", id="path-zone-file"),
    pytest.param("", "not a zone file", id="path-not-zone-file"),
    pytest.param("", "unreadable", id="path-unreadable"),
    pytest.param(_UP, "a zone file", id="up-zone-file"),
    pytest.param("Europe/../../x", None, id="dots-inside"),
    pytest.param("<+03>-3", None, id="posix-bracket"),
]

# A zone's name and what 2023-07-14 15:09:26 there is in UTC; None: the
# offset dateutil gives ("UTC+3" has the sign dateutil chooses)
ZONES = [
    pytest.param("Europe/Berlin", "2023-07-14T13:09:26+00:00", id="iana"),
    pytest.param("EST5EDT", "2023-07-14T19:09:26+00:00", id="posix"),
    pytest.param("UTC+3", None, id="posix-offset"),
    pytest.param("EST5EDT,M3.2.0,M11.1.0", "2023-07-14T19:09:26+00:00", id="posix-rules"),
]
_LOCAL = datetime(2023, 7, 14, 15, 9, 26)


def _no_zone(tmp_path, lead: str, kind: str | None) -> str:
    if kind is None:
        return lead
    path = _zone_file(tmp_path, kind)
    return lead + (path.lstrip("/") if lead == _UP else path)


def _l2t_with_zone(tmp_path, monkeypatch, zone: str) -> list:
    """Three l2t rows, the middle one in `zone`: their @timestamps."""
    sent = _captured(monkeypatch, parse_delimited)
    rows = [_l2t_row(i, _LOCAL) for i in range(3)]
    rows[1][2] = zone
    path = tmp_path / "supertimeline.csv"
    write_l2t(path, rows)
    parse_delimited.ingest_delimited(path, None, "case-x-delim-supertimeline", "h")
    return [a["_source"].get("@timestamp") for a in sent]


def _registry_zone(tmp_path, monkeypatch, zone: str) -> tuple:
    vr = tmp_path / "C"
    (vr / "Windows/System32/config").mkdir(parents=True)
    (vr / "Windows/System32/config/SYSTEM").write_bytes(b"")
    monkeypatch.setattr(parse_transcripts, "_read_transcript_config", lambda v: (None, zone))
    host = discover.make_host("HOST1", vr)
    return host.system_timezone, host.timezone_source


def _scan_zone_warning(tmp_path, monkeypatch, capsys, zone: str) -> str:
    """What the scan prints to stderr once its zone is settled."""

    class Stop(Exception):
        pass

    def stop():
        raise Stop  # the zone is settled before the logs are chosen: the scan ends here

    monkeypatch.setattr(ingest_cli, "_resolve_case_id", lambda c: "c1")
    monkeypatch.setattr(ingest_cli, "_ensure_case_active", lambda c: None)
    monkeypatch.setattr(reduced, "load_reduced_logs", stop)
    args = argparse.Namespace(path=str(tmp_path), case="c1", dry_run=True, source_timezone=zone)
    with pytest.raises(Stop):
        ingest_cli.cmd_scan(args)
    return capsys.readouterr().err


@pytest.mark.parametrize("lead,kind", NO_ZONE)
def test_an_l2t_zone_that_is_no_zone_is_counted_and_the_rest_of_the_file_is_sent(
    tmp_path, monkeypatch, lead, kind
):
    got = _l2t_with_zone(tmp_path, monkeypatch, _no_zone(tmp_path, lead, kind))
    utc = _LOCAL.replace(tzinfo=timezone.utc).isoformat()
    assert got == [utc, None, utc]
    assert _counted(L2T_TIME) == 1


@pytest.mark.parametrize("zone,want", ZONES)
def test_an_l2t_zone_by_name_is_read(tmp_path, monkeypatch, zone, want):
    if want is None:
        want = _LOCAL.replace(tzinfo=dateutil.tz.gettz(zone)).astimezone(timezone.utc)
        want = want.isoformat()
    got = _l2t_with_zone(tmp_path, monkeypatch, zone)
    utc = _LOCAL.replace(tzinfo=timezone.utc).isoformat()
    assert got == [utc, want, utc]
    assert _counted(L2T_TIME) == 0


@pytest.mark.parametrize("lead,kind", NO_ZONE)
def test_a_registry_zone_that_is_no_zone_is_none(tmp_path, monkeypatch, lead, kind):
    zone = _no_zone(tmp_path, lead, kind)
    assert _registry_zone(tmp_path, monkeypatch, zone) == (None, "")


@pytest.mark.parametrize("zone,want", ZONES)
def test_a_registry_zone_by_name_is_kept(tmp_path, monkeypatch, zone, want):
    assert _registry_zone(tmp_path, monkeypatch, zone) == (zone, "registry")


@pytest.mark.parametrize("lead,kind", NO_ZONE)
def test_a_source_timezone_that_is_no_zone_is_an_unknown_zone(
    tmp_path, monkeypatch, capsys, lead, kind
):
    zone = _no_zone(tmp_path, lead, kind)
    err = _scan_zone_warning(tmp_path, monkeypatch, capsys, zone)
    assert f"WARNING: Unknown timezone '{zone}'" in err


@pytest.mark.parametrize("zone,want", ZONES)
def test_a_source_timezone_by_name_is_taken(tmp_path, monkeypatch, capsys, zone, want):
    err = _scan_zone_warning(tmp_path, monkeypatch, capsys, zone)
    assert "WARNING: Unknown timezone" not in err


def _ask_spy(monkeypatch) -> list:
    asked: list = []

    def gettz(name):
        asked.append(name)
        return timezone.utc

    monkeypatch.setattr(dateutil.tz, "gettz", gettz)
    return asked


# Each fails one clause of the owner's check: a first character that isn't a
# letter (":", "/", ".", "<"), one that isn't ASCII, or ".." after a letter
NOT_ASKED = [":/x", "/x", "../x", "<+03>-3", "Éurope/Berlin", "Europe/../x"]


@pytest.mark.parametrize("name", NOT_ASKED)
def test_a_name_that_is_no_zone_never_reaches_dateutil(monkeypatch, name):
    asked = _ask_spy(monkeypatch)
    assert resolve_timezone(name) is None
    assert asked == []


def test_a_zones_name_reaches_dateutil(monkeypatch):
    asked = _ask_spy(monkeypatch)
    assert resolve_timezone("Europe/Berlin") == "Europe/Berlin"
    assert asked == ["Europe/Berlin"]


@pytest.mark.parametrize("error", [ValueError, OSError])
def test_a_zone_name_dateutil_raises_on_is_no_zone(monkeypatch, error):
    def gettz(name):
        raise error(name)

    monkeypatch.setattr(dateutil.tz, "gettz", gettz)
    assert resolve_timezone("Mars/Base") is None


def test_an_l2t_row_with_no_date_and_time_is_not_counted_and_one_with_no_such_day_is(
    tmp_path, monkeypatch
):
    sent = _captured(monkeypatch, parse_delimited)
    when = datetime(2023, 3, 14, 15, 9, 26, tzinfo=timezone.utc)
    rows = [_l2t_row(i, when) for i in range(4)]
    rows[1][:2] = ["", ""]
    rows[2][:2] = ["-", "-"]
    rows[3][:2] = ["02/30/2023", "12:00:00"]
    path = tmp_path / "supertimeline.csv"
    write_l2t(path, rows)
    parse_delimited.ingest_delimited(path, None, "case-x-delim-supertimeline", "h")
    got = [a["_source"].get("@timestamp") for a in sent]
    assert got == [when.isoformat(), None, None, None]
    assert _counted(L2T_TIME) == 1
    assert [a["_source"]["date"] for a in sent] == [r[0] for r in rows]  # raw kept


# -- both parsers, one value per row

ACCEPTED = [
    ("2023-01-29T23:57:54Z", "2023-01-29T23:57:54Z"),
    ("2023-01-29T23:57:54+01:00", "2023-01-29T23:57:54+01:00"),
    ("2023-01-29T23:57:54.123456789Z", "2023-01-29T23:57:54.123456789Z"),
    *[(f"2023-01-29T23:57:54.{'123456789'[:n]}Z",) * 2 for n in (1, 2, 4, 5, 7, 8)],
    ("2023-01-29T23:57:54+0000", "2023-01-29T23:57:54+0000"),
    ("2023-01", "2023-01"),
    ("2023-01-29", "2023-01-29"),
    ("1675036674", "2023-01-29T23:57:54+00:00"),
    ("1675036674123", "2023-01-29T23:57:54.123000+00:00"),
    ("1675036674123456", "2023-01-29T23:57:54.123456+00:00"),
    ("2023-01-29 23:57:54.123 +00:00", "2023-01-29T23:57:54.123000+00:00"),
]
ACCEPTED_IDS = [
    "iso z",
    "iso offset",
    "nine-digit fraction",
    *[f"{n}-digit fraction" for n in (1, 2, 4, 5, 7, 8)],
    "offset without colon",
    "year and month",
    "date only",
    "epoch seconds",
    "epoch millis",
    "epoch micros",
    "hayabusa",
]
NOT_UNDERSTOOD = ["23:57:54", "not a time", "01/29/2023", "01/29/2023 11:57:54 PM"]
NO_TIME = ["", "-"]


@pytest.mark.parametrize("value, expected", ACCEPTED, ids=ACCEPTED_IDS)
def test_a_value_the_index_reads_is_written_as_today(
    parser, tmp_path, monkeypatch, value, expected
):
    stamp, counted, _ = _ingest(parser, tmp_path, monkeypatch, value)
    assert (stamp, counted) == (expected, 0)


NOT_UNDERSTOOD_IDS = ["time of day", "free text", "us date", "us text"]


@pytest.mark.parametrize("value", NOT_UNDERSTOOD, ids=NOT_UNDERSTOOD_IDS)
def test_a_value_the_index_cannot_read_is_counted_not_written(
    parser, tmp_path, monkeypatch, value
):
    stamp, counted, _ = _ingest(parser, tmp_path, monkeypatch, value)
    assert (stamp, counted) == (None, 1)


@pytest.mark.parametrize("value", NO_TIME, ids=["empty", "dash"])
def test_no_time_is_neither_written_nor_counted(parser, tmp_path, monkeypatch, value):
    stamp, counted, _ = _ingest(parser, tmp_path, monkeypatch, value)
    assert (stamp, counted) == (None, 0)


def test_a_dash_with_spaces_around_it_is_no_time_like_a_dash(parser, tmp_path, monkeypatch):
    stamp, counted, _ = _ingest(parser, tmp_path, monkeypatch, " - ")
    assert (stamp, counted) == (None, 0)


SIGNED_DIGITS = [
    ("-123", "1969-12-31T23:57:57+00:00"),
    ("0", None),
    ("1675036674123", "2023-01-29T23:57:54.123000+00:00"),
]


@pytest.mark.parametrize("value, expected", SIGNED_DIGITS, ids=["negative", "zero", "13 digits"])
def test_digit_text_is_read_like_the_number_it_is(parser, tmp_path, monkeypatch, value, expected):
    stamp, counted, _ = _ingest(parser, tmp_path, monkeypatch, value)
    assert (stamp, counted) == (expected, 0)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("9999999999", "2286-11-20T17:46:39"),
        ("9999999999999", "2286-11-20T17:46:39"),
        ("9999999999999999", "2286-11-20T17:46:"),
    ],
    ids=["10 digits", "13 digits", "16 digits"],
)
def test_the_widest_epoch_of_each_unit_is_read(parser, tmp_path, monkeypatch, value, expected):
    stamp, counted, _ = _ingest(parser, tmp_path, monkeypatch, value)
    assert stamp.startswith(expected) and stamp.endswith("+00:00")
    assert counted == 0


NO_SUCH_TIME = ["2023-02-30", "2023-01-29T25:00:00Z", "-" + "1" * 5000]


@pytest.mark.parametrize("value", NO_SUCH_TIME, ids=["no such day", "no such hour", "too long"])
def test_a_date_that_does_not_exist_or_digits_too_long_to_read_are_counted(
    parser, tmp_path, monkeypatch, value
):
    stamp, counted, _ = _ingest(parser, tmp_path, monkeypatch, value)
    assert (stamp, counted) == (None, 1)


@pytest.mark.parametrize("value", [True, {"a": 1}, [1]], ids=["bool", "object", "list"])
def test_a_json_value_that_is_not_text_or_a_number_is_counted(tmp_path, monkeypatch, value):
    stamp, counted, _ = _ingest("json", tmp_path, monkeypatch, value)
    assert (stamp, counted) == (None, 1)


# A time field's value, and a row's own @timestamp (left as it is, so its stamp is the value)
COLUMNS = pytest.mark.parametrize("column", ["timestamp", "@timestamp"], ids=["field", "own"])


@COLUMNS
@pytest.mark.parametrize(
    "value, counted",
    [(None, 0), (False, 1), ({}, 1), ([], 1)],
    ids=["null", "false", "empty object", "empty list"],
)
def test_a_json_null_is_no_time_and_false_or_empty_object_or_list_is_counted(
    tmp_path, monkeypatch, value, counted, column
):
    stamp, got, _ = _ingest("json", tmp_path, monkeypatch, value, column=column)
    assert (stamp, got) == (value if column == "@timestamp" else None, counted)


OFFSETS = [
    ("2023-01-29T23:57:54+18:00", "2023-01-29T23:57:54+18:00", 0),
    ("2023-01-29T23:57:54-18:00", "2023-01-29T23:57:54-18:00", 0),
    ("2023-01-29T23:57:54+18:01", None, 1),
    ("2023-01-29T23:57:54-1801", None, 1),
    ("2023-01-29T23:57:54+05:60", None, 1),
]


@COLUMNS
@pytest.mark.parametrize(
    "value, expected, counted",
    OFFSETS,
    ids=["plus 18 h", "minus 18 h", "past 18 h", "past 18 h, no colon", "minute 60"],
)
def test_an_offset_past_18_hours_or_minute_59_is_counted_not_written(
    parser, tmp_path, monkeypatch, value, expected, counted, column
):
    stamp, got, _ = _ingest(parser, tmp_path, monkeypatch, value, column=column)
    assert (stamp, got) == (value if column == "@timestamp" else expected, counted)


OWN_STAMP = [
    ("23:57:54", 1),
    ("not a time", 1),
    ("2023-01-29T23:57:54Z", 0),
    ("1675036674123", 0),
    ("-", 0),
]


@pytest.mark.parametrize(
    "value, counted", OWN_STAMP, ids=["time of day", "free text", "iso", "epoch millis", "dash"]
)
def test_a_rows_own_timestamp_is_left_as_it_is_and_counted_if_the_index_cannot_read_it(
    parser, tmp_path, monkeypatch, value, counted
):
    got = _ingest(parser, tmp_path, monkeypatch, value, column="@timestamp")
    assert got[:2] == (value, counted)


@pytest.mark.parametrize("value, counted", [(1675036674123, 0), (True, 1)], ids=["number", "bool"])
def test_a_json_rows_own_timestamp_that_is_not_text_is_counted_unless_a_number(
    tmp_path, monkeypatch, value, counted
):
    got = _ingest("json", tmp_path, monkeypatch, value, column="@timestamp")
    assert got[:2] == (value, counted)


@pytest.mark.parametrize(
    "value, kept", [(1675036674123, 0), (1e300, 1)], ids=["epoch millis", "past any year"]
)
def test_a_json_rows_own_number_is_windowed_by_its_size_and_kept_if_no_time(
    tmp_path, monkeypatch, value, kept
):
    before = datetime(2023, 1, 1, tzinfo=timezone.utc)
    _, _, result = _ingest(
        "json", tmp_path, monkeypatch, value, column="@timestamp", sent=kept, time_to=before
    )
    assert (result[0], result[1]) == (kept, 1 - kept)


@pytest.fixture
def local_zone():
    """set(name): the process's local zone for the test; put back after."""
    before = os.environ.get("TZ")

    def set_zone(name: str) -> None:
        os.environ["TZ"] = name
        time.tzset()

    yield set_zone
    if before is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = before
    time.tzset()


def test_a_value_with_no_zone_is_read_as_utc_whatever_the_local_zone(
    parser, tmp_path, monkeypatch, local_zone
):
    local_zone("UTC")
    in_utc, _, _ = _ingest(parser, tmp_path, monkeypatch, "2023-01-29T23:57:54")
    local_zone("America/New_York")
    in_new_york, _, _ = _ingest(parser, tmp_path, monkeypatch, "2023-01-29T23:57:54")
    assert in_utc is not None
    assert in_new_york == in_utc


def test_a_nine_digit_fraction_after_time_to_is_skipped(parser, tmp_path, monkeypatch):
    before = datetime(2023, 1, 1, tzinfo=timezone.utc)
    _, _, result = _ingest(
        parser, tmp_path, monkeypatch, "2023-01-29T23:57:54.123456789Z", sent=0, time_to=before
    )
    count, skipped = result[0], result[1]
    assert (count, skipped) == (0, 1)


# The index reads a comma before the fraction as it reads a point (log4j's
# form, and ISO 8601's other separator)
COMMA_FRACTION = "2023-01-29T23:57:54,123Z"


@COLUMNS
def test_a_comma_before_the_fraction_is_written_unchanged_and_not_counted(
    parser, tmp_path, monkeypatch, column
):
    got = _ingest(parser, tmp_path, monkeypatch, COMMA_FRACTION, column=column)
    assert got[:2] == (COMMA_FRACTION, 0)


@COLUMNS
def test_a_comma_fraction_after_time_to_is_skipped(parser, tmp_path, monkeypatch, column):
    before = datetime(2023, 1, 1, tzinfo=timezone.utc)
    _, _, result = _ingest(
        parser, tmp_path, monkeypatch, COMMA_FRACTION, column=column, sent=0, time_to=before
    )
    assert (result[0], result[1]) == (0, 1)


# time_to keeps a row at or before it: a millisecond either side of the comma
# row's own instant decides, so a reader that dropped the fraction keeps both
@COLUMNS
@pytest.mark.parametrize("shift_ms, kept", [(-1, 0), (1, 1)], ids=["before", "after"])
def test_a_comma_fraction_is_kept_or_skipped_by_its_millisecond(
    parser, tmp_path, monkeypatch, column, shift_ms, kept
):
    instant = datetime(2023, 1, 29, 23, 57, 54, 123000, tzinfo=timezone.utc)
    time_to = instant + timedelta(milliseconds=shift_ms)
    _, _, result = _ingest(
        parser, tmp_path, monkeypatch, COMMA_FRACTION, column=column, sent=kept, time_to=time_to
    )
    assert (result[0], result[1]) == (kept, 1 - kept)


ALL_VALUES = [v for v, _ in ACCEPTED] + NOT_UNDERSTOOD + NO_TIME + ["2023-01-29T23:57:54"]


def test_both_parsers_give_the_same_result_on_every_value(tmp_path, monkeypatch):
    differ = {}
    for i, value in enumerate(ALL_VALUES):
        got = []
        for parser in ("csv", "json"):
            d = tmp_path / f"{parser}{i}"
            d.mkdir()
            got.append(_ingest(parser, d, monkeypatch, value)[:2])
        if got[0] != got[1]:
            differ[value] = got
    assert differ == {}


# -- a file whose times were right already


@pytest.mark.parametrize("offset,shift", [("+00:00", 0), ("-05:00", -5)], ids=["UTC", "UTC-5"])
def test_hayabusa_alerts_keep_the_times_they_had(tmp_path, monkeypatch, offset, shift):
    sent = _captured(monkeypatch, parse_delimited)
    path = tmp_path / "alerts.csv"
    path.write_text(hayabusa_csv(offset, shift))
    parse_delimited.ingest_delimited(  # as the Hayabusa batch calls it
        path, None, "case-x-hayabusa-h", "h", time_field="Timestamp"
    )
    assert len(sent) == len(HAYABUSA_ROWS)
    assert sorted(a["_source"]["@timestamp"] for a in sent) == [
        "2022-11-28T18:48:24.526000+00:00",
        "2022-11-28T18:49:29.033000+00:00",
        "2022-11-28T18:50:01+00:00",
    ]
