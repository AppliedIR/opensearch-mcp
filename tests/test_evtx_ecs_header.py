"""The record header's ECS fields, the paramN values, the user data and the
fields derived from others, as OSS Winlogbeat writes them.

The records are synthetic, in the shapes pyevtx-rs gives.
"""

from __future__ import annotations

import pytest

from opensearch_mcp import normalize
from opensearch_mcp.normalize import normalize_event
from opensearch_mcp.parse_evtx import _normalise_data

AUDITING = "Microsoft-Windows-Security-Auditing"
# pyevtx-rs gives a GUID braced and in lower case, as Windows renders it; the
# header writes it, and a GUID in any other form, braced and in upper case
GUID = "{a0c1853b-5c40-4b15-8766-3cf1c58f985a}"
ACTIVITY = "{915b49c3-26de-44e7-bf92-87630a614404}"
RELATED = "6F0E1D2C-3B4A-4596-8778-695A4B3C2D1E"


def _record(eid=4740, data=None, provider=AUDITING, channel="Security", **system):
    head = {
        "EventID": eid,
        "Channel": channel,
        "Computer": "WS01.example.test",
        "TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:30:00Z"}},
        "Provider": {"#attributes": {"Name": provider}},
        **system,
    }
    return {"Event": {"System": head, "EventData": data}}


FULL = _record(
    4624,
    {"TargetUserName": "jdoe"},
    Provider={"#attributes": {"Name": AUDITING, "Guid": GUID}},
    Version=2, Level=0, Task=12544, Opcode=0, Keywords="0x80a0000000000000",
    EventRecordID=12345,
    Correlation={"#attributes": {"ActivityID": ACTIVITY, "RelatedActivityID": RELATED}},
    Execution={"#attributes": {"ProcessID": 676, "ThreadID": 1234}},
)  # fmt: skip
HEADER = {
    "event.provider": AUDITING,
    "event.kind": "event",
    "event.outcome": "success",
    "event.action": "Logon",
    "winlog.task": "Logon",
    "winlog.provider_guid": GUID.upper(),
    "winlog.record_id": "12345",
    "winlog.computer_name": "WS01.example.test",
    "winlog.version": 2,
    "winlog.opcode": "Info",
    "winlog.keywords": ["Audit Success", "Classic"],
    "log.level": "information",
    "winlog.activity_id": ACTIVITY.upper(),
    "winlog.related_activity_id": "{" + RELATED + "}",
    "winlog.process.pid": 676,
    "winlog.process.thread.id": 1234,
}


def test_the_header_fields():
    doc = normalize_event(FULL)
    assert {k: doc.get(k) for k in HEADER} == HEADER


# holds on the code before this change: a GUID-typed and a FILETIME-typed event
# data value are kept as pyevtx-rs gives them, braced lower case and seven decimals
@pytest.mark.parametrize(
    "eid, provider, channel, key, value",
    [(1, "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational",
      "ProcessGuid", "{4cd97b22-0e9a-63b3-1d00-000000001300}"),
     (4616, AUDITING, "Security", "NewTime", "2026-12-02T15:42:00.3560000Z")],
    ids=["guid", "filetime"],
)  # fmt: skip
def test_a_typed_event_data_value_is_kept_as_the_parse_gives_it(
    eid, provider, channel, key, value
):
    doc = normalize_event(_record(eid, {key: value}, provider=provider, channel=channel))
    assert doc["winlog.event_data"][key] == value


def test_a_failure_keyword_is_a_failure_outcome():
    doc = normalize_event(_record(Keywords="0x8090000000000000"))
    assert (doc["event.outcome"], doc["winlog.keywords"]) == (
        "failure",
        ["Audit Failure", "Classic"],
    )


def test_a_minimal_header_leaves_out_what_it_lacks():
    doc = normalize_event(_record())
    absent = ["event.outcome", "winlog.opcode", "winlog.keywords", "winlog.version",
              "winlog.task", "event.action", "winlog.provider_guid", "winlog.record_id",
              "winlog.activity_id", "winlog.process.pid"]  # fmt: skip
    present = (doc["event.kind"], doc["event.provider"])
    assert ([k for k in absent + ["log.level"] if k in doc], present) == ([], ("event", AUDITING))


@pytest.mark.parametrize(
    "system, field",
    [({"Task": 12544}, "winlog.task"), ({"Opcode": 99}, "winlog.opcode"),
     ({"Version": 0}, "winlog.version"), ({"Level": 9}, "log.level")],
    ids=["task-other-provider", "opcode-unknown", "version-zero", "level-unknown"],
)  # fmt: skip
def test_a_code_without_a_name_is_left_out(system, field):
    provider = "Microsoft-Windows-Example" if "Task" in system else AUDITING
    assert field not in normalize_event(_record(provider=provider, **system))


EXAMPLE = "Microsoft-Windows-Example"


def test_a_provider_with_a_tasks_table_names_its_task(monkeypatch):
    monkeypatch.setitem(normalize._TASK_TABLES, EXAMPLE, {1: "Example Task"})
    doc = normalize_event(_record(1, {}, provider=EXAMPLE, channel="Example", Task=1))
    other = normalize_event(_record(1, {}, provider=EXAMPLE, channel="Example", Task=2))
    assert (doc.get("event.action"), doc.get("winlog.task")) == ("Example Task", "Example Task")
    assert ("event.action" in other, "winlog.task" in other) == (False, False)


def test_a_provider_tasks_table_is_read_only_for_its_provider(monkeypatch):
    monkeypatch.setitem(normalize._TASK_TABLES, EXAMPLE, {12544: "Example Task"})
    assert normalize_event(FULL)["winlog.task"] == "Logon"


def test_an_outcome_table_gives_an_id_its_outcome(monkeypatch):
    monkeypatch.setitem(normalize._OUTCOME_TABLES, EXAMPLE, {27: "failure"})
    doc = normalize_event(_record(27, {}, provider=EXAMPLE, channel="Example"))
    other = normalize_event(_record(26, {}, provider=EXAMPLE, channel="Example"))
    assert (doc.get("event.outcome"), "event.outcome" in other) == ("failure", False)


def test_an_outcome_table_never_overrides_the_audit_keywords(monkeypatch):
    monkeypatch.setitem(normalize._OUTCOME_TABLES, AUDITING, {4740: "failure"})
    doc = normalize_event(_record(Keywords="0x8020000000000000"))
    assert doc["event.outcome"] == "success"


SYSMON, SYSMON_CH = "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational"
PS, PS_CH = "Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational"
CLASSIC, CLASSIC_CH = "PowerShell", "Windows PowerShell"


# a task as Windows renders <Task>: its message in the provider's manifest (our
# own captures: Sysmon 15.22 and Windows PowerShell 5.1, wevtutil gp /gm:true).
# Measured: Sysmon 13 record 4097 renders task 13 "Registry value set (rule:
# RegistryEvent)", and Sysmon 12 record 4130 task 12 "Registry object added or
# deleted (rule: RegistryEvent)". The PowerShell rows' task numbers are the <Task>
# their event ids carry in every one of our captured records (4104 2 in 245, 4103 106
# in 93; classic 400 4 in 15, 600 6 in 92, 800 8 in 95; the same in each of the four
# capture runs), not the manifest's event definitions, which give 4104 102 and 4103
# 0 (the classic manifest has none); each row's text is the manifest's message for
# that number. No rendered PowerShell record was captured
@pytest.mark.parametrize(
    "provider, channel, eid, task, text",
    [(SYSMON, SYSMON_CH, 13, 13, "Registry value set (rule: RegistryEvent)"),
     (SYSMON, SYSMON_CH, 12, 12, "Registry object added or deleted (rule: RegistryEvent)"),
     (SYSMON, SYSMON_CH, 1, 1, "Process Create (rule: ProcessCreate)"),
     (SYSMON, SYSMON_CH, 255, 255, "Error report"),
     (PS, PS_CH, 4104, 2, "Execute a Remote Command"),
     (PS, PS_CH, 4103, 106, "Executing Pipeline"),
     (PS, PS_CH, 32784, 0, "None"),
     (PS, PS_CH, 40961, 4, "PowerShell Console Startup"),
     (PS, PS_CH, 53504, 111, "PowerShell Named Pipe IPC"),
     (CLASSIC, CLASSIC_CH, 400, 4, "Engine Lifecycle"),
     (CLASSIC, CLASSIC_CH, 600, 6, "Provider Lifecycle"),
     (CLASSIC, CLASSIC_CH, 800, 8, "Pipeline Execution Details")],
    ids=["sysmon-13-rendered", "sysmon-12-rendered", "sysmon-1", "sysmon-255", "ps-4104",
         "ps-4103", "ps-32784-none", "ps-40961", "ps-53504", "classic-400", "classic-600",
         "classic-800"],
)  # fmt: skip
def test_a_task_is_named_as_windows_renders_it(provider, channel, eid, task, text):
    doc = normalize_event(_record(eid, {}, provider=provider, channel=channel, Task=task))
    assert doc.get("winlog.task") == text


# a PowerShell event's action is its task, as a Security event's is
@pytest.mark.parametrize(
    "provider, channel, eid, task, text",
    [(PS, PS_CH, 4104, 2, "Execute a Remote Command"), (PS, PS_CH, 32784, 0, "None"),
     (CLASSIC, CLASSIC_CH, 800, 8, "Pipeline Execution Details")],
    ids=["ps-4104", "ps-32784-none", "classic-800"],
)  # fmt: skip
def test_a_powershell_events_action_is_its_task(provider, channel, eid, task, text):
    doc = normalize_event(_record(eid, {}, provider=provider, channel=channel, Task=task))
    assert (doc.get("event.action"), doc.get("winlog.task")) == (text, text)


# a PowerShell opcode as Windows renders <Opcode>: its message in the provider's
# captured manifest (wevtutil gp /gm:true). Each number is the <Opcode> its event id
# carries in every one of our captured records (4100 19 in 4, 4103 20 in 93, 4104 15
# in 245, 32784 10 in 8, 40961 1 in 15, 40962 2 in 6, 53504 10 in 15), not the
# manifest's event definitions, which give 4103 19
@pytest.mark.parametrize(
    "eid, opcode, text",
    [(4100, 19, "To be used when an exception is raised"),
     (4103, 20, "To be used when operation is just executing a method"),
     (4104, 15, "On create calls"), (32784, 10, "Open (async)"), (40961, 1, "Start"),
     (40962, 2, "Stop"), (53504, 10, "Open (async)")],
    ids=["4100", "4103", "4104", "32784", "40961", "40962", "53504"],
)  # fmt: skip
def test_a_powershell_opcode_is_named_as_windows_renders_it(eid, opcode, text):
    doc = normalize_event(_record(eid, {}, provider=PS, channel=PS_CH, Opcode=opcode))
    assert doc.get("winlog.opcode") == text


# another provider's opcode keeps the generic names: 10 is not PowerShell's there
def test_another_providers_opcode_keeps_the_generic_names():
    doc = normalize_event(_record(4624, {}, Opcode=10))
    ps = normalize_event(_record(4104, {}, provider=PS, channel=PS_CH, Opcode=0))
    assert ("winlog.opcode" in doc, ps.get("winlog.opcode")) == (False, "Info")


# a Sysmon event's action is its event's title on Microsoft's Sysmon page
# (MS-SYSMON, v15.22), by event id
@pytest.mark.parametrize(
    "eid, action",
    [(1, "Process creation"), (2, "A process changed a file creation time"),
     (12, "RegistryEvent (Object create and delete)"), (13, "RegistryEvent (Value Set)"),
     (22, "DNSEvent (DNS query)"), (24, "ClipboardChange (New content in the clipboard)"),
     (25, "ProcessTampering (Process image change)"), (28, "FileBlockShredding"),
     (255, "Error")],
    ids=["1", "2", "12", "13", "22", "24", "25", "28", "255"],
)  # fmt: skip
def test_a_sysmon_events_action_is_its_title_on_microsofts_page(eid, action):
    doc = normalize_event(_record(eid, {}, provider=SYSMON, channel=SYSMON_CH, Task=eid))
    assert doc.get("event.action") == action


def test_a_sysmon_events_action_comes_from_its_event_id_not_its_task():
    doc = normalize_event(_record(13, {}, provider=SYSMON, channel=SYSMON_CH))
    other = normalize_event(_record(13, {}, provider=SYSMON, channel=SYSMON_CH, Task=1))
    assert (doc.get("event.action"), "winlog.task" in doc) == ("RegistryEvent (Value Set)", False)
    assert (other["event.action"], other["winlog.task"]) == (
        "RegistryEvent (Value Set)",
        "Process Create (rule: ProcessCreate)",
    )


def test_a_sysmon_id_without_a_title_has_no_action():
    doc = normalize_event(_record(30, {}, provider=SYSMON, channel=SYSMON_CH, Task=30))
    assert ("event.action" in doc, "winlog.task" in doc) == (False, False)


def _codes(table) -> list[int]:
    return sorted(normalize.load_constant_table(normalize._MAPPINGS / table, normalize._code))


# each table holds every task its provider's captured manifest names, and the
# Sysmon titles every event id Microsoft's page lists
@pytest.mark.parametrize(
    "table, codes",
    [("evtx_const_sysmon_tasks.tsv", [*range(1, 30), 255]),
     ("evtx_const_powershell_tasks.tsv",
      [*range(10), *range(100, 107), 110, 111, 120, 130]),
     ("evtx_const_classic_powershell_tasks.tsv", [*range(1, 9)]),
     ("evtx_const_sysmon_actions.tsv", [*range(1, 30), 255]),
     ("evtx_const_powershell_opcodes.tsv", [1, 2, *range(10, 26)]),
     ("evtx_const_eventlog_tasks.tsv", [100, 101, 103, 104, 105, 108, 109])],
    ids=["sysmon-tasks", "powershell-tasks", "classic-powershell-tasks", "sysmon-actions",
         "powershell-opcodes", "eventlog-tasks"],
)  # fmt: skip
def test_a_provider_table_holds_every_code_its_source_names(table, codes):
    assert _codes(table) == codes


# a task table cites its provider's captured manifest, the titles Microsoft's page
@pytest.mark.parametrize(
    "table, cite",
    [("evtx_const_sysmon_tasks.tsv", "MAN-SYSMON"),
     ("evtx_const_powershell_tasks.tsv", "MAN-PS"),
     ("evtx_const_classic_powershell_tasks.tsv", "MAN-PS-CLASSIC"),
     ("evtx_const_sysmon_actions.tsv", "MS-SYSMON"),
     ("evtx_const_powershell_opcodes.tsv", "MAN-PS"),
     ("evtx_const_eventlog_tasks.tsv", "MAN-EVENTLOG")],
    ids=["sysmon-tasks", "powershell-tasks", "classic-powershell-tasks", "sysmon-actions",
         "powershell-opcodes", "eventlog-tasks"],
)  # fmt: skip
def test_a_provider_table_cites_its_source_on_every_row(table, cite):
    lines = (normalize._MAPPINGS / table).read_text().splitlines()[1:]
    assert {line.split("\t")[2] for line in lines if line} == {cite}


@pytest.mark.parametrize(
    "value, want",
    [("true", "egress"), ("True", "egress"), ("false", "ingress"), (" FALSE ", "ingress"),
     ("", None), ("-", None), ("1", None)],
)  # fmt: skip
def test_initiated_gives_the_direction_from_the_host(value, want):
    # ECS network.direction: a host-based event's direction from the host's
    # point of view; a connection the host initiated is egress
    assert normalize._transform("direction")(value) == want


@pytest.mark.parametrize("level, want", [(1, "critical"), (2, "error"), (3, "warning"),
                                         (4, "information"), (5, "verbose")])  # fmt: skip
def test_each_level(level, want):
    assert normalize_event(_record(Level=level))["log.level"] == want


# --- the unnamed <Data> values ---------------------------------------------------


def _event_data(data):
    return normalize_event(_record(data=data))["winlog.event_data"]


def test_unnamed_values_are_params_by_position():
    data = {"Data": {"#text": ["a", "", "c\r\nd"]}}
    assert _event_data(data) == {**data, "param1": "a", "param3": "c\nd"}


def test_a_named_param_keeps_its_value():
    assert _event_data({"Data": {"#text": ["a", "b"]}, "param1": "x"})["param1"] == "x"


def test_a_single_value_is_param1():
    assert _event_data({"Data": "only"})["param1"] == "only"


# --- the user data ---------------------------------------------------------------


def test_user_data_keeps_its_strings_and_its_element_name():
    rec = _record(1102, provider="Microsoft-Windows-Eventlog")
    rec["Event"]["UserData"] = {"LogFileCleared": {
        "#attributes": {"xmlns": "http://example.test/ns"}, "SubjectUserName": "jdoe",
        "SubjectDomainName": "EXAMPLE", "SubjectLogonId": "0x1111111", "Empty": "",
        "Nested": {"a": "b"}}}  # fmt: skip
    want = {"SubjectUserName": "jdoe", "SubjectDomainName": "EXAMPLE",
            "SubjectLogonId": "0x1111111", "xml_name": "LogFileCleared"}  # fmt: skip
    assert normalize_event(rec)["winlog.user_data"] == want


def test_user_data_without_a_string_value_gives_no_user_data():
    rec = _record(1102, provider="Microsoft-Windows-Eventlog")
    rec["Event"]["UserData"] = {"LogFileCleared": {
        "#attributes": {}, "Empty": "", "Null": None, "Nested": {"a": "b"},
        "List": ["c"]}}  # fmt: skip
    assert "winlog.user_data" not in normalize_event(rec)


def test_event_data_gives_no_user_data():
    assert "winlog.user_data" not in normalize_event(_record(data={"A": "b"}))


# --- the fields derived from others ------------------------------------------------


def test_a_file_path_gives_its_name_directory_and_extension():
    doc = {"file.path": "C:\\Users\\jdoe\\Desktop\\sample.exe"}
    normalize._derive(doc)
    assert doc == {**doc, "file.name": "sample.exe", "file.directory": "C:\\Users\\jdoe\\Desktop",
                   "file.extension": "exe"}  # fmt: skip


def test_a_file_without_an_extension_has_none():
    doc = {"file.path": "C:\\Windows\\hosts"}
    normalize._derive(doc)
    assert ("file.extension" in doc, doc["file.name"]) == (False, "hosts")


def test_related_values_are_each_named_once():
    doc = {
        "user.name": "jdoe",
        "user.target.name": "jdoe",
        "user.effective.name": "-",
        "source.ip": "192.0.2.10",
        "process.hash.sha256": "ab" * 32,
        "pe.imphash": "cd" * 16,
    }
    normalize._derive(doc)
    assert (doc["related.user"], doc["related.ip"], doc["related.hash"]) == (
        ["jdoe"], ["192.0.2.10"], ["ab" * 32, "cd" * 16])  # fmt: skip


def test_no_related_values_no_related_fields():
    doc = {"user.name": "-"}
    normalize._derive(doc)
    assert [k for k in doc if k.startswith("related.")] == []


# --- which fields own a value: the table's key, the generic lines, the image -------

_CMD = "C:\\Windows\\System32\\cmd.exe"


def test_an_empty_command_line_writes_none_on_an_id_without_rows():
    assert "process.command_line" not in normalize_event(_record(data={"CommandLine": ""}))


@pytest.mark.parametrize("image, exe", [("Image", "process"), ("ParentImage", "process.parent")])
def test_an_empty_image_gives_the_new_process_name(image, exe):
    data = {image: "", "NewProcessName": _CMD, "ParentProcessName": _CMD}
    doc = normalize_event(_record(data=data))
    assert (doc[f"{exe}.executable"], doc[f"{exe}.name"]) == (_CMD, "cmd.exe")


def test_an_absent_image_falls_back_to_the_new_process_name():
    data = {"NewProcessName": _CMD, "ParentProcessName": "C:\\Windows\\explorer.exe"}
    doc = normalize_event(_record(data=data))
    assert (doc["process.name"], doc["process.parent.name"]) == ("cmd.exe", "explorer.exe")


def test_a_keyed_id_takes_the_table_fields_only_from_its_rows():
    """4672 names the account in Subject*: TargetUserName never reaches user.name."""
    data = {"SubjectUserName": "jdoe", "TargetUserName": "asmith", "Image": _CMD}
    doc = normalize_event(_record(4672, data=data))
    popped = [k for k in ("user.effective.name", "process.executable", "process.name") if k in doc]
    assert (doc["user.name"], popped) == ("jdoe", [])


def test_an_object_data_is_kept_and_mirrored_as_text():
    doc = {"winlog.event_data": {"Data": {"#text": ["a", "b"]}, "User": "jdoe"}}
    _normalise_data(doc)
    assert doc["winlog.event_data"] == {"Data": {"#text": ["a", "b"]}, "User": "jdoe",
                                        "Data_raw": "{#text=[a, b]}"}  # fmt: skip
