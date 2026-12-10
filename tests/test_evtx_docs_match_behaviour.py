"""The evtx text in README.md and docs/evtx-ecs-differences.md says what the
code writes: each example the text gives is the code's own output."""

from __future__ import annotations

import re
from pathlib import Path

from opensearch_mcp import normalize

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "evtx-ecs-differences.md").read_text()
README = (ROOT / "README.md").read_text()


def _row(number: str) -> str:
    (row,) = [ln for ln in DOC.splitlines() if ln.startswith(f"| {number} |")]
    return row


def _record(channel: str, provider: str, eid: int, data: dict, **header) -> dict:
    head = {
        "EventID": eid,
        "Channel": channel,
        "TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:30:00.123456Z"}},
        "Provider": {"#attributes": {"Name": provider}},
        **header,
    }
    return normalize.normalize_event({"Event": {"System": head, "EventData": data}})


def _sysmon(eid: int, data: dict, **header) -> dict:
    channel, provider = "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon"
    return _record(channel, provider, eid, data, **header)


def _readme_text() -> str:
    return " ".join(README.split())


def test_the_table_lists_every_recorded_difference():
    """The numbers keep their gaps: a retired number is never reused."""
    retired = {9, 13, 27}
    numbered = re.findall(r"^\| (D\d+) \|", DOC, re.M)
    assert numbered == [f"D{n}" for n in range(1, 38) if n not in retired]


def test_a_security_task_is_named_only_from_the_task_table():
    text = _readme_text()
    assert (
        "In records from the Security-Auditing, Eventlog, Sysmon and PowerShell providers, in any "
        "channel, `winlog.task` is the name of the record's task number from that provider's "
        "task table: for Security-Auditing and Eventlog, the name the provider's manifest gives "
        "the task "
        "(`mappings/evtx_const_security_tasks.tsv` and `mappings/evtx_const_eventlog_tasks.tsv` "
        "hold every task each manifest names, so an Eventlog 1100 in Security gives "
        "`Service shutdown` and an Eventlog 20 in System `Service startup`)" in text
    )
    assert (
        "A task number the table lacks gives no `winlog.task`, and in Security-Auditing, Eventlog "
        "and PowerShell records no `event.action` either." in text
    )
    table = ROOT / "src" / "opensearch_mcp" / "mappings" / "evtx_const_security_tasks.tsv"
    rows = [ln.split("\t") for ln in table.read_text().splitlines()[1:] if ln]
    assert rows
    auditing = "Microsoft-Windows-Security-Auditing"
    for code, name, *_ in rows:
        doc = _record("Security", auditing, 4624, {}, Task=int(code))
        assert (doc.get("winlog.task"), doc.get("event.action")) == (name, name)
    # a File System task (4663), and the manifest's task for an undetermined subcategory
    for eid, task, name in (
        (4663, 12800, "File System"),
        (4624, 65280, "Subcategory could not be determined"),
    ):
        doc = _record("Security", auditing, eid, {}, Task=task)
        assert (doc["winlog.task"], doc["event.action"]) == (name, name)
    # the Eventlog provider's task, by provider, in the Security and System channels
    eventlog = "Microsoft-Windows-Eventlog"
    for channel, eid, task, name in (
        ("Security", 1100, 103, "Service shutdown"),
        ("System", 20, 100, "Service startup"),
    ):
        doc = _record(channel, eventlog, eid, {}, Task=task)
        assert (doc["winlog.task"], doc["event.action"]) == (name, name)
    # 99999 is in no provider's task table; the Eventlog table has no task 0 (6000)
    for channel, provider, eid, task in (
        ("Security", auditing, 4624, 99999),
        ("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", 4104, 99999),
        ("Windows PowerShell", "PowerShell", 400, 99999),
        ("System", eventlog, 6000, 0),
    ):
        doc = _record(channel, provider, eid, {}, Task=task)
        assert ("winlog.task" in doc, "event.action" in doc) == (False, False), provider
    # a Sysmon event's action is its title, by event id, whatever its task
    doc = _sysmon(1, {}, Task=99999)
    assert "winlog.task" not in doc
    assert doc["event.action"] == "Process creation"


def test_the_outcome_by_id_is_sysmon_27_and_28_only():
    assert (
        "`event.outcome` comes from the record's audit keywords, and in a Sysmon 27 or 28 record "
        "without them is `failure`." in _readme_text()
    )
    assert _sysmon(27, {})["event.outcome"] == "failure"
    assert _sysmon(28, {})["event.outcome"] == "failure"
    assert "event.outcome" not in _sysmon(1, {})
    assert normalize._OUTCOME_TABLES["Microsoft-Windows-Sysmon"].keys() == {27, 28}


def test_the_dns_status_names_the_codes_in_our_table():
    row = _row("D32")
    assert "`sysmon.dns.status` names the codes in our status table" in row
    assert "for example `0` is `ERROR_SUCCESS` and `9003` is `DNS_ERROR_RCODE_NAME_ERROR`" in row
    assert "Any other code stays as written in `winlog.event_data.QueryStatus`." in row
    for code, name in (("0", "ERROR_SUCCESS"), ("9003", "DNS_ERROR_RCODE_NAME_ERROR")):
        doc = _sysmon(22, {"QueryName": "example.test", "QueryStatus": code})
        assert doc["sysmon.dns.status"] == name
    # 87 is on Microsoft's 0-499 page but not in our table
    doc = _sysmon(22, {"QueryName": "example.test", "QueryStatus": "87"})
    assert "sysmon.dns.status" not in doc
    assert doc["winlog.event_data"]["QueryStatus"] == "87"


def test_a_script_block_has_its_text_and_no_hash():
    assert _row("D22").startswith(
        "| D22 | 4104 records carry the script block text in "
        "`powershell.file.script_block_text`. No hash of it is written. |"
    )
    data = {"ScriptBlockId": "0f3c2a1e-6b7d-4e8f-9a0b-1c2d3e4f5a6b", "ScriptBlockText": "Get-Date"}
    data |= {"MessageNumber": "1", "MessageTotal": "1"}
    doc = _record(
        "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", 4104, data
    )
    assert doc["powershell.file.script_block_text"] == "Get-Date"
    assert [k for k in doc if k.startswith("powershell.file.") and "hash" in k] == []


def test_the_sysmon_27_outcome_is_one_value():
    assert (
        "Sysmon 27 `event.outcome` is one value: `failure`, or the outcome the record's audit "
        "keywords give." in _row("D34")
    )
    assert _sysmon(27, {})["event.outcome"] == "failure"
    # the Audit Success keyword bit, with the Classic bit
    assert _sysmon(27, {}, Keywords="0x8020000000000000")["event.outcome"] == "success"


def test_the_dns_question_name_is_the_whole_query_name():
    row = _row("D36")
    assert "Sysmon 22 `dns.question.name` is `QueryName` as Sysmon writes it" in row
    for part in ("subdomain", "registered_domain", "top_level_domain"):
        assert f"`dns.question.{part}`" in row
    assert "are not written (D7). |" in row
    assert row.endswith("The other three would bundle a third-party list (D7). |")
    assert "They would bundle a third-party list." in _row("D7")
    name = "Host01.Sub.Example.co.uk"
    doc = _sysmon(22, {"QueryName": name, "QueryStatus": "0"})
    assert doc["dns.question.name"] == name
    assert [k for k in doc if k.startswith("dns.question.")] == ["dns.question.name"]


def test_a_file_in_a_drive_root_has_the_root_as_its_directory():
    assert (
        "For a file in a drive's root, `file.directory` is the root directory with its "
        "backslash (`C:\\`)." in _row("D37")
    )
    doc = _sysmon(11, {"TargetFilename": "C:\\example.txt"})
    assert doc["file.path"] == "C:\\example.txt"
    assert doc["file.directory"] == "C:\\"
    assert doc["file.name"] == "example.txt"
    assert doc["file.extension"] == "txt"


def _note(field: str) -> str:
    (line,) = [ln for ln in DOC.splitlines() if ln.startswith(f"- **`{field}`**")]
    return line


def test_a_ptr_answer_s_host_name_is_a_related_host():
    assert "In a Sysmon 22 record it also holds the host name each PTR answer gives." in _note(
        "related.hosts"
    )
    query = "4.2.0.192.in-addr.arpa"
    doc = _sysmon(22, {"QueryName": query, "QueryResults": "type: 12 host1.example.test;"})
    assert doc["related.hosts"] == [query, "host1.example.test"]


def test_the_network_protocol_falls_back_to_the_source_port_name():
    note = _note("network.protocol")
    assert "the destination port's service name (`DestinationPortName`) in lower case" in note
    assert (
        "when the record names none (`-` or empty), the source port's (`SourcePortName`)" in note
    )
    ports = {"DestinationPortName": "HTTPS", "SourcePortName": "LDAP"}
    assert _sysmon(3, ports)["network.protocol"] == "https"
    for none in ("-", ""):
        doc = _sysmon(3, {**ports, "DestinationPortName": none})
        assert doc["network.protocol"] == "ldap"


def test_the_qword_example_is_the_code_output():
    assert "`QWORD (0x00000001-0x00000002)` is `4294967298`" in _row("D18")
    assert normalize._registry_data("QWORD (0x00000001-0x00000002)") == ["4294967298"]


def test_registry_data_follows_the_value_kind():
    assert "`REG_DWORD`, `REG_QWORD`" in _row("D21")
    assert normalize._registry_type("DWORD (0x00000001)") == "REG_DWORD"
    assert normalize._registry_type("QWORD (0x00000000-0x00000001)") == "REG_QWORD"
    assert normalize._registry_type("example text") is None
    assert normalize._registry_data("example text") == ["example text"]
    assert normalize._registry_type("Binary Data") is None
    assert normalize._registry_data("Binary Data") is None


def test_logon_type_zero_is_named():
    assert "`0` (`System`)" in _row("D16")
    assert _row("D16").startswith("| D16 | In Security 4624, 4625, 4626, 4627 and 4634, ")
    named = normalize._transform("named:logon_types")
    assert named("0") == "System"
    assert named("10") == "RemoteInteractive"
    assert named("99") == "99"


def test_the_readme_sysmon_action_example_is_the_event_title():
    assert "where it is the event's title (for example `Process creation`)" in _readme_text()
    assert normalize._ACTION_TABLES["Microsoft-Windows-Sysmon"][1] == "Process creation"


def test_the_placeholder_examples_are_both_named():
    assert "`-` or `<Anonymous Pipe>`" in _row("D6")
