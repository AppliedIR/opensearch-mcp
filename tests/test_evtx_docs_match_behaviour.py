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


def _sysmon(eid: int, data: dict) -> dict:
    head = {
        "EventID": eid,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:30:00.123456Z"}},
        "Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}},
    }
    return normalize.normalize_event({"Event": {"System": head, "EventData": data}})


def test_the_table_lists_every_recorded_difference():
    numbered = re.findall(r"^\| (D\d+) \|", DOC, re.M)
    expected = [f"D{n}" for n in (*range(1, 27), *range(28, 38))]
    assert [d for d in numbered if d in expected] == expected


def test_the_dns_status_example_is_the_code_output():
    assert "for example `0` is `ERROR_SUCCESS`" in _row("D32")
    status = normalize._transform("code:dns_status")
    assert status("0") == "ERROR_SUCCESS"
    assert "A code the tables lack gives none." in _row("D32")
    assert status("999999") is None


def test_the_sysmon_27_outcome_is_one_value():
    assert "Sysmon 27 `event.outcome` is one value, `failure`" in _row("D34")
    assert normalize._OUTCOME_TABLES["Microsoft-Windows-Sysmon"][27] == "failure"


def test_the_dns_question_name_is_the_whole_query_name():
    row = _row("D36")
    assert "Sysmon 22 `dns.question.name` is `QueryName` as Sysmon writes it" in row
    for part in ("subdomain", "registered_domain", "top_level_domain"):
        assert f"`dns.question.{part}`" in row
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
    assert "where it is the event's title (for example `Process creation`)" in README
    assert normalize._ACTION_TABLES["Microsoft-Windows-Sysmon"][1] == "Process creation"


def test_the_placeholder_examples_are_both_named():
    assert "`-` or `<Anonymous Pipe>`" in _row("D6")
