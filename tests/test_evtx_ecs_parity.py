"""Security, Sysmon and PowerShell records carry the ECS fields OSS Winlogbeat
writes, each from one owner.

The fields table (mappings/evtx_fields.tsv) is the only per-event owner: a row
names, per channel, provider and event id (or `*`, every id), the payload field
and the transform. The record header owns the System block, and the derived
fields are computed from the ECS fields after the table. Constants come from
cited tables, never from code. Raw fields stay as stored.

The records are synthetic, in the shapes pyevtx-rs gives.
"""

from __future__ import annotations

import json
import re
import time
from fnmatch import fnmatchcase
from itertools import dropwhile
from pathlib import Path

import pytest

from opensearch_mcp import normalize
from opensearch_mcp.normalize import normalize_event

SRC = Path(normalize.__file__).resolve().parent / "mappings"
TMAPPINGS = json.loads((SRC / "evtx_ecs_template.json").read_text())["template"]["mappings"]
TPROPS, TDYNAMIC = TMAPPINGS["properties"], TMAPPINGS["dynamic_templates"]


# the dynamic template for raw event data (D1): it declares no computed field
RAW_RULE = "winlog_event_data_strings"


def _mapping(field, raw=False) -> dict | None:
    """The mapping a string field takes: its property, else the first dynamic
    template whose path_match takes it, as OpenSearch tries them in order. The
    raw event-data template counts only with raw."""
    if field in TPROPS:
        return TPROPS[field]
    for entry in TDYNAMIC:
        ((name, rule),) = entry.items()
        if rule.get("match_mapping_type") == "string" and fnmatchcase(field, rule["path_match"]):
            return rule["mapping"] if raw or name != RAW_RULE else None
    return None


def _typed(field) -> str | None:
    return (_mapping(field) or {}).get("type")


AUD = "Microsoft-Windows-Security-Auditing"
SYSMON_CH, SYSMON = "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon"
PS_CH, PS = "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell"
WPS_CH, WPS = "Windows PowerShell", "PowerShell"
# the System block's fields: the record header's, never a row's
HEADER = {"event.code", "winlog.event_id", "winlog.channel", "host.name", "@timestamp",
          "winlog.provider_name", "winlog.user.identifier", "event.provider", "event.kind",
          "event.outcome", "event.action", "winlog.task", "winlog.provider_guid",
          "winlog.record_id", "winlog.computer_name", "winlog.version", "winlog.opcode",
          "winlog.keywords", "log.level", "winlog.activity_id", "winlog.related_activity_id",
          "winlog.process.pid", "winlog.process.thread.id"}  # fmt: skip
# the fields computed from other ECS fields after the table
DERIVED = {"process.name", "process.parent.name", "file.name", "file.directory",
           "file.extension", "registry.hive", "registry.key",
           "process.args", "process.args_count", "process.parent.args",
           "process.parent.args_count", "network.type", "network.protocol",
           "network.community_id", "dns.resolved_ip", "related.user", "related.ip", "related.hash",
           "related.hosts"}  # fmt: skip
# the fields a cited constant table gives and no table row writes (a const
# row's field is the row's: the guard below keeps the two apart)
CONSTANT = {"event.module"}
RAW = {"winlog.event_data", "winlog.user_data"}
# the ECS type each of these fields has
TYPES = {"source.ip": "ip", "destination.ip": "ip", "destination.port": "long",
         "source.port": "long", "process.args_count": "long",
         "process.parent.args_count": "long", "related.ip": "ip", "dns.resolved_ip": "ip",
         "process.pid": "long", "powershell.sequence": "long", "powershell.total": "long",
         "script_block_text": "text",
         "powershell.file.script_block_text": "text", "@timestamp": "date",
         "event.sequence": "long", "powershell.command.invocation_details": "object",
         # declared before 0.6.6.3; pins the template as is
         "process.command_line": "text", "process.parent.pid": "long"}  # fmt: skip


def _rec(eid, channel, provider, data):
    head = {
        "EventID": eid,
        "Channel": channel,
        "Computer": "WS01.example.test",
        "TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:30:00.123456Z"}},
        "Provider": {"#attributes": {"Name": provider}},
        "EventRecordID": 4242,
    }
    return {"Event": {"System": head, "EventData": data}}


def _sec(eid, data):
    return _rec(eid, "Security", AUD, data)


def _sysmon(eid, data):
    return _rec(eid, SYSMON_CH, SYSMON, data)


# 4000 hex digits: a decimal string of it is past Python's 4300-digit limit
_LONG_DWORD = "DWORD (0x" + "f" * 4000 + ")"
# a GUID-typed value as pyevtx-rs gives it: braced and in lower case
_PGUID = "{4cd97b22-0e9a-63b3-1d00-000000001300}"
_NET = {"SourceIp": "192.0.2.15", "DestinationIp": "198.51.100.10", "DestinationPort": "8080"}
_SB = {"ScriptBlockId": "0f3c2a1e-6b7d-4e8f-9a0b-1c2d3e4f5a6b", "ScriptBlockText": "Get-Date",
       "MessageNumber": "1", "MessageTotal": "3"}  # fmt: skip
# a script block's text as Windows stores it: CRLF line ends, blank edges
_SBT = "\r\n  Get-Date\r\nGet-Item x  \r\n\r\n"
_HOST = "\tHostName=ConsoleHost\r\n\tHostVersion=5.1\r\n"
# a Windows PowerShell engine (400, 403) or provider (600) event's third item:
# its detail lines, each key's line starting with a tab, in the measured order
_HID, _RID = "4e1d1c3a-0b6f-4d2e-9a8b-7c6d5e4f3a2b", "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"


def _details(
    head,
    app='powershell.exe -NoProfile -Command "Get-Date"',
    engine="5.1.19041.1",
    runspace=_RID,
    pipeline="",
):
    lines = [*head, "SequenceNumber=13", "HostName=ConsoleHost", "HostVersion=5.1.19041.1",
             f"HostId={_HID}", f"HostApplication={app}", f"EngineVersion={engine}",
             f"RunspaceId={runspace}", f"PipelineId={pipeline}", "CommandName=", "CommandType=",
             "ScriptName=", "CommandPath=", "CommandLine="]  # fmt: skip
    return "".join(f"\t{line}\r\n" for line in lines)


_ENGINE = ["NewEngineState=Available", "PreviousEngineState=None"]
_PROVIDER = ["ProviderName=Registry", "NewProviderState=Started"]


def _wps(eid, details):
    first = details.split("=", 2)[1].split("\r\n")[0]
    return _rec(eid, WPS_CH, WPS, {"Data": [first, "None", details], "Binary": "00"})


_W400 = _wps(400, _details(_ENGINE))
_W403 = _wps(403, _details(["NewEngineState=Stopped", "PreviousEngineState=Available"]))
_W600 = _wps(600, _details(_PROVIDER, pipeline="7"))
_W600_EMPTY = _wps(600, _details(_PROVIDER, engine="", runspace=""))
# a HostApplication that spans lines: its value runs on to the next key's line
_W400_LINES = _wps(400, _details(_ENGINE, app='powershell.exe -Command "a\r\nb"'))
# a command line whose lines look like the block's own keys: they stay its lines
_FAKE_APP = 'powershell.exe -c "x\r\n\tEngineVersion=9.9\r\n\tRunspaceId=r-fake\r\n\tFoo=1"'
_W400_FAKE = _wps(400, _details(_ENGINE, app=_FAKE_APP))


# Windows PowerShell 800: the pipeline's command line, then its context block,
# then its details, as three unnamed items; the context block's keys in the
# order measured on every 800 record, the pipeline's own command line last
def _w800(app='powershell.exe -NoProfile -Command "Get-Date"', command="Get-Date", script="",
          details='CommandInvocation(Get-Date): "Get-Date"\r\n'):  # fmt: skip
    lines = ["DetailSequence=1", "DetailTotal=1", "", "SequenceNumber=33", "",
             "UserId=EXAMPLE\\user", "HostName=ConsoleHost", "HostVersion=5.1.19041.1",
             f"HostId={_HID}", f"HostApplication={app}", "EngineVersion=5.1.19041.1",
             f"RunspaceId={_RID}", "PipelineId=1", f"ScriptName={script}",
             f"CommandLine={command}"]  # fmt: skip
    context = "".join(f"\t{line}\r\n" for line in lines)
    return _rec(800, WPS_CH, WPS, {"Data": [command, context, details], "Binary": "00"})


_W800 = _w800()
# the pipeline's details (800's third item, 4103's Payload): one item each, a kind
# and its command before ": ", a ParameterBinding's name and value, each as
# written; a line of no kind is an object of its own, its value alone (the kinds
# and shapes measured on every 800 and 4103 record: a value over lines, as
# Set-Content's)
_INVOKED = ('CommandInvocation(Set-Content): "Set-Content"\r\n'
            'ParameterBinding(Set-Content): name="LiteralPath"; value="C:\\example"\r\n'
            'ParameterBinding(Set-Content): name="Value"; value="[ZoneTransfer]\r\nZoneId=3"\r\n'
            'TerminatingError(Set-Content): "Cannot find path"\r\n')  # fmt: skip
_INVOKED_LIST = [
    {"type": "CommandInvocation", "related_command": "Set-Content", "value": '"Set-Content"'},
    {"type": "ParameterBinding", "related_command": "Set-Content", "name": '"LiteralPath"',
     "value": '"C:\\example"'},
    {"type": "ParameterBinding", "related_command": "Set-Content", "name": '"Value"',
     "value": '"[ZoneTransfer]'},
    {"value": 'ZoneId=3"'},
    {"type": "TerminatingError", "related_command": "Set-Content",
     "value": '"Cannot find path"'},
]  # fmt: skip
# Microsoft-Windows-PowerShell/Operational records carry the account's SID in their
# header (System/Security@UserID: every captured 4100, 4103, 4104, 32784, 40961,
# 40962 and 53504 record); 4100's and 4103's ContextInfo is a block of
# "Key = Value" lines, eight spaces before each, CRLF ends, its sixteen keys in
# the order measured on every 4100 and 4103 record, Host Application the fifth
_PS_SID = "S-1-5-21-1004336348-1177238915-682003330-1001"
_PS_APP = 'powershell.exe -NoProfile -Command "Get-Item C:\\example"'


def _context(user="EXAMPLE\\user", connected="", script="", app=_PS_APP):
    pairs = [("Severity", "Informational"), ("Host Name", "ConsoleHost"),
             ("Host Version", "5.1.19041.1"), ("Host ID", _HID), ("Host Application", app),
             ("Engine Version", "5.1.19041.1"), ("Runspace ID", _RID), ("Pipeline ID", "4"),
             ("Command Name", "Get-Item"), ("Command Type", "Cmdlet"), ("Script Name", script),
             ("Command Path", ""), ("Sequence Number", "21"), ("User", user),
             ("Connected User", connected), ("Shell ID", "Microsoft.PowerShell")]  # fmt: skip
    return "".join(f"        {k} = {v}\r\n" for k, v in pairs)


def _ps(eid, data, sid=_PS_SID):
    """An Operational record with the account's SID in its header."""
    return _sys(_rec(eid, PS_CH, PS, data), Security={"#attributes": {"UserID": sid}})


def _p4103(payload=_INVOKED, **context):
    return _ps(4103, {"ContextInfo": _context(**context), "UserData": "", "Payload": payload})


# the Kerberos events' readable companions of TicketOptions, TicketEncryptionType, Status
_TOPT = "winlog.event_data.TicketOptionsDescription"
_TENC = "winlog.event_data.TicketEncryptionTypeDescription"
_KSTAT = "winlog.event_data.StatusDescription"
# the SACL Microsoft's 4907 page shows as an example NewSd
_SACL = "S:ARAI(AU;CISA;KA;;;S-1-5-21-3457937927-2839227994-823803824-1104)"


def _gen(data):
    """A record no row is keyed to: it takes the generic rows."""
    return _rec(1, "Application", "Example", data)


def _ud(inner):
    """A generic record whose payload is UserData's one element."""
    rec = _gen(None)
    rec["Event"]["UserData"] = {"Op": inner}
    return rec


def _sys(rec, **system):
    rec["Event"]["System"].update(system)
    return rec


def _guided(rec, guid):
    """The record with its provider's GUID in the header, as pyevtx-rs gives it."""
    rec["Event"]["System"]["Provider"]["#attributes"]["Guid"] = guid
    return rec


_P4103 = _p4103()
# a remote session's command: its Connected User the account that connected
_P4103_REMOTE = _p4103(connected="EXAMPLE\\admin", script="C:\\example\\a.ps1")
_PS_OPERATIONAL = [4100, 4103, 4104, 32784, 40961, 40962, 53504]


# synthetic GUIDs, braced and in lower case as pyevtx-rs gives the System block's
# (measured with evtx 0.15.0 and 0.17.0 on captured Windows 11 binaries, the same
# form as Windows renders them); no binary evtx is committed here, so the records
# are the parse's measured output, not the binary parse itself. The measured
# records (CAPTURE-GUID), each value the same in the parse and in Windows' event XML:
#   Security 4625, record 1722: Provider Guid {54849625-5478-4994-a5ba-3e3b0328c30d},
#     ActivityID {900a6ae3-85f0-0002-676b-0a90f085dd01}
#   Sysmon 13, record 4097: Provider Guid {5770385f-c22a-43e0-bf4c-06f5698ffbd9},
#     ProcessGuid {326e15a7-d96a-6b16-0a01-000000000600}
#   and, in the parse only (no Windows render of it was taken), Security 4616,
#   record 237: NewTime 2026-12-02T15:42:00.3560000Z, seven decimals as SystemTime
# Every GUID in the eight records Windows rendered (wevtutil qe /f:RenderedXml:
# Security 4625 and four 4739, Sysmon 12 twice and 13) is braced and lower case:
# Provider Guid 8 of 8 (5 Security, 3 Sysmon); Correlation ActivityID 5 of 5
# (Security; the Sysmon records' Correlation is empty); Sysmon ProcessGuid 3 of 3.
# None carries a RelatedActivityID, and no PowerShell record was rendered.
# pyevtx-rs gives the same fields, in the same form, for the same eight records.
# The records store these GUIDs as 16 binary bytes, which have no case, so lower
# case is how this render writes them, not part of the record. The ECS GUID fields
# (provider_guid, activity_id, related_activity_id, Sysmon's process.entity_id)
# are written braced and in upper case, the form of Microsoft's 4624 sample event.
# The event data's GUIDs are kept as the parse gives them.
_PROV = "{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}"
_ACT = "{1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f}"
_CORR = {"#attributes": {"ActivityID": _ACT}}


_GROUP_SID = "S-1-5-21-1004336348-1177238915-682003330-1105"
_GROUP = {"TargetUserName": "Sales", "TargetDomainName": "EXAMPLE", "TargetSid": _GROUP_SID}
_MEMBER = {"MemberName": "CN=bob,CN=Users,DC=example,DC=test",
           "MemberSid": "S-1-5-21-1004336348-1177238915-682003330-1106"}  # fmt: skip

# One task of each audit category the captured Security-Auditing manifest (wevtutil gp)
# names, with that manifest's message for it: (row name, carrier id, task, name). Each
# carrier id's Microsoft page shows its task in the page's event XML; 4960 is on the
# event list of Microsoft's Audit IPsec Driver page
_CATEGORY_TASKS = [
    ("ipsec-driver", 4960, 12291, "IPsec Driver"),
    ("group-membership", 4627, 12554, "Group Membership"),
    ("file-system", 4663, 12800, "File System"),
    ("sensitive-privilege", 4673, 13056, "Sensitive Privilege Use"),
    ("dpapi", 4692, 13314, "DPAPI Activity"),
    ("mpssvc-rule", 4946, 13571, "MPSSVC Rule-Level Policy Change"),
    ("computer-account", 4741, 13825, "Computer Account Management"),
    ("ds-access", 4662, 14080, "Directory Service Access"),
    # no documented event carries 14338 (Microsoft's page for it lists none) or
    # 65280 (no Microsoft page): a 4624 record carries them, and the name follows
    # the record's Task alone
    ("lookup-by-code-other-account-logon", 4624, 14338, "Other Account Logon Events"),
    ("lookup-by-code-not-determined", 4624, 65280, "Subcategory could not be determined"),
]
# One event of each task the captured Microsoft-Windows-Eventlog manifest (wevtutil gp)
# names, as that manifest defines the event (id, channel, task), with the manifest's
# message for its task: (id, channel, task, name). 6000 is defined with no task
EVENTLOG = "Microsoft-Windows-Eventlog"
_EVENTLOG_TASKS = [
    (20, "System", "100", "Service startup"),
    (1101, "Security", "101", "Event processing"),
    (1100, "Security", "103", "Service shutdown"),
    (1102, "Security", "104", "Log clear"),
    (1105, "Security", "105", "Log automatic backup"),
    (108, "System", "108", "System Abnormal Shutdown"),
    (200, "Microsoft-Windows-EventLog/Analytic", "109", "Service Usage Audit"),
    (6000, "System", "0", None),
]

# (id, record, field, value)
ROWS = [
    ("module-security", _sec(4624, {}), "event.module", "security"),
    ("module-sysmon", _sysmon(1, {}), "event.module", "sysmon"),
    ("module-powershell", _rec(4104, PS_CH, PS, _SB), "event.module", "powershell"),
    ("module-windows-powershell", _rec(400, WPS_CH, WPS, {"Data": ["Available", "None", _HOST]}),
     "event.module", "powershell"),
    # holds on the code before this change: a channel the table doesn't name has no module
    ("module-other-channel", _rec(7045, "System", "Service Control Manager", {}),
     "event.module", None),
    ("category-is-a-list", _sec(4688, {"NewProcessName": "C:\\x.exe"}), "event.category",
     ["process"]),
    ("logon-id-target", _sec(4624, {"TargetLogonId": "0x17a77b5a"}), "winlog.logon.id",
     "0x17a77b5a"),
    ("logon-id-subject", _sec(4672, {"SubjectLogonId": "0xd4454"}), "winlog.logon.id",
     "0xd4454"),
    ("service-name", _sec(4697, {"ServiceName": "ExampleSvc"}), "service.name", "ExampleSvc"),
    ("realm-name", _sec(4769, {"TargetUserName": "HOST01$@EXAMPLE.TEST"}), "user.name",
     "HOST01$"),
    ("logon-id-logoff", _sec(4634, {"TargetLogonId": "0x29b379"}), "winlog.logon.id",
     "0x29b379"),
    ("logon-id-user-logoff", _sec(4647, {"TargetLogonId": "0x29b379"}), "winlog.logon.id",
     "0x29b379"),
    # a failed logon names only the subject's logon id
    ("logon-id-failed", _sec(4625, {"SubjectLogonId": "0x3e7"}), "winlog.logon.id", "0x3e7"),
    ("logon-id-session", _sec(4778, {"LogonID": "0x3da309b"}), "winlog.logon.id", "0x3da309b"),
    # an id without rows of its own takes its channel and provider's `*` rows
    ("logon-id-no-rows", _sec(4673, {"SubjectLogonId": "0x3e7"}), "winlog.logon.id", "0x3e7"),
    ("logon-id-zero-kept", _sec(4688, {"SubjectLogonId": "0x0"}), "winlog.logon.id", "0x0"),
    # holds on the code before this change: a placeholder is no logon id
    ("logon-id-placeholder", _sec(4624, {"TargetLogonId": "-"}), "winlog.logon.id", None),
    # no event page of their own, but Microsoft's Audit Security Group Management
    # page (MSL-ASGM) makes 4728 and 4756 the same as 4732 in every field, and 4732's
    # page names SubjectLogonId
    ("logon-id-unpaged-4728", _sec(4728, {"SubjectLogonId": "0x3031e"}), "winlog.logon.id",
     "0x3031e"),
    ("logon-id-unpaged-4756", _sec(4756, {"SubjectLogonId": "0x3031e"}), "winlog.logon.id",
     "0x3031e"),
    # no Microsoft Learn event page names the field for this id, but the measured
    # records' Subject carries it (CAPTURE-CRED), so its row reads it
    ("logon-id-unpaged-5379", _sec(5379, {"SubjectLogonId": "0x3031e"}), "winlog.logon.id",
     "0x3031e"),
    ("service-name-tgt", _sec(4768, {"ServiceName": "krbtgt"}), "service.name", "krbtgt"),
    ("service-name-ticket", _sec(4769, {"ServiceName": "HOST01$"}), "service.name", "HOST01$"),
    ("service-name-renew", _sec(4770, {"ServiceName": "krbtgt"}), "service.name", "krbtgt"),
    # only the ids whose Microsoft page names ServiceName give a service
    ("service-name-no-rows", _sec(4673, {"ServiceName": "LsaRegisterLogonProcess()"}),
     "service.name", None),
    ("realm-name-renew", _sec(4770, {"TargetUserName": "HOST01$@EXAMPLE.TEST"}), "user.name",
     "HOST01$"),
    ("realm-domain-renew", _sec(4770, {"TargetDomainName": "EXAMPLE.TEST"}), "user.domain",
     "EXAMPLE.TEST"),
    ("realm-port-renew", _sec(4770, {"IpPort": "49152"}), "source.port", 49152),
    # hold on the code before this change: a bare name passes the realm split as
    # it is, and a renewal keeps its address
    ("realm-bare", _sec(4768, {"TargetUserName": "dadmin"}), "user.name", "dadmin"),
    ("realm-ip-renew", _sec(4770, {"IpAddress": "::ffff:192.0.2.10"}), "source.ip",
     "192.0.2.10"),
    ("sysmon-user-name", _sysmon(1, {"User": "NT AUTHORITY\\SYSTEM", "Image": "C:\\a.exe"}),
     "user.name", "SYSTEM"),
    ("sysmon-user-domain", _sysmon(1, {"User": "NT AUTHORITY\\SYSTEM"}), "user.domain",
     "NT AUTHORITY"),
    # a name without a domain stays the name, and gives no domain
    ("user-name-alone", _sysmon(1, {"User": "SYSTEM"}), "user.name", "SYSTEM"),
    ("user-domain-alone", _sysmon(1, {"User": "SYSTEM"}), "user.domain", None),
    ("target-name-alone", _rec(1, "Application", "Example", {"TargetUserName": "alice"}),
     "user.name", "alice"),
    # a placeholder is not copied into an ECS field (D6)
    ("placeholder-logon-type", _sec(4624, {"LogonType": "-"}), "winlog.logon.type", None),
    ("placeholder-user-name", _gen({"TargetUserName": "-"}), "user.name", None),
    ("placeholder-user-domain", _gen({"User": "-"}), "user.domain", None),
    ("placeholder-user-effective", _gen({"SubjectUserName": "-"}), "user.effective.name", None),
    ("placeholder-source-ip", _gen({"IpAddress": "-", "Address": "192.0.2.7"}), "source.ip",
     "192.0.2.7"),
    ("placeholder-logon-type-generic", _gen({"LogonType": "-"}), "winlog.logon.type", None),
    ("placeholder-executable", _gen({"Image": "-"}), "process.executable", None),
    ("placeholder-command-line", _gen({"CommandLine": "-"}), "process.command_line", None),
    ("placeholder-parent", _gen({"ParentImage": "-"}), "process.parent.executable", None),
    ("placeholder-file-path", _gen({"TargetFilename": "-"}), "file.path", None),
    ("placeholder-script-block", _gen({"ScriptBlockText": "-"}), "script_block_text", None),
    ("placeholder-dns-status", _sysmon(22, {"QueryStatus": "-"}), "sysmon.dns.status", None),
    ("placeholder-registry-type", _sysmon(13, {"Details": "-"}), "registry.data.type", None),
    ("placeholder-registry-strings", _sysmon(13, {"Details": "-"}), "registry.data.strings",
     None),
    # a placeholder half of DOMAIN\name is no value either
    ("placeholder-name-half", _gen({"User": "EXAMPLE\\-"}), "user.name", None),
    ("placeholder-domain-half", _gen({"User": "-\\bob"}), "user.domain", None),
    ("placeholder-domain-half-name", _gen({"User": "-\\bob"}), "user.name", "bob"),
    # a generic row copies a scalar, as text, and skips anything else
    ("generic-nested", _ud({"User": {"Inner": "x"}}), "user.name", None),
    ("generic-nested-executable", _ud({"Image": ["a", "b"]}), "process.executable", None),
    ("generic-number-as-text", _ud({"User": 42}), "user.name", "42"),
    ("generic-number-logon-type", _ud({"LogonType": 3}), "winlog.logon.type", None),
    # a logon type is the name Microsoft's 4624 logon type table gives its code, on
    # the Security ids whose Microsoft pages give a LogonType field with that table's
    # codes (4624, 4625, 4626, 4627, 4634); a code the table lacks, or a value that
    # isn't a code, is kept as written (those rows hold on the code before this change)
    ("logon-type-system", _sec(4624, {"LogonType": "0"}), "winlog.logon.type", "System"),
    ("logon-type-failed", _sec(4625, {"LogonType": "3"}), "winlog.logon.type", "Network"),
    ("logon-type-claims", _sec(4626, {"LogonType": "3"}), "winlog.logon.type", "Network"),
    ("logon-type-groups", _sec(4627, {"LogonType": "10"}), "winlog.logon.type",
     "RemoteInteractive"),
    ("logon-type-logoff", _sec(4634, {"LogonType": "13"}), "winlog.logon.type",
     "CachedUnlock"),
    ("logon-type-unknown", _sec(4624, {"LogonType": "6"}), "winlog.logon.type", "6"),
    ("logon-type-one", _sec(4624, {"LogonType": "1"}), "winlog.logon.type", "1"),
    # no other record writes winlog.logon.type: a LogonType anywhere else, in a
    # Security id Microsoft's page gives none or in another provider's event, stays
    # as written in its event data only
    ("logon-type-security-unlisted", _sec(5058, {"LogonType": "12"}), "winlog.logon.type",
     None),
    ("logon-type-security-locked", _sec(4800, {"LogonType": "2"}), "winlog.logon.type", None),
    ("logon-type-appreadiness",
     _rec(209, "Microsoft-Windows-AppReadiness/Admin", "Microsoft-Windows-AppReadiness",
          {"LogonType": "2"}), "winlog.logon.type", None),
    ("logon-type-appreadiness-op",
     _rec(106, "Microsoft-Windows-AppReadiness/Operational", "Microsoft-Windows-AppReadiness",
          {"LogonType": "11"}), "winlog.logon.type", None),
    ("logon-type-wmi",
     _rec(5859, "Microsoft-Windows-WMI-Activity/Operational", "Microsoft-Windows-WMI-Activity",
          {"LogonType": "5"}), "winlog.logon.type", None),
    ("logon-type-perflib",
     _rec(0, "Microsoft-Windows-Perflib/Operational", "Microsoft-Windows-Perflib",
          {"LogonType": "4"}), "winlog.logon.type", None),
    ("logon-type-generic", _gen({"LogonType": "9"}), "winlog.logon.type", None),
    ("logon-type-generic-word", _gen({"LogonType": "Regular"}), "winlog.logon.type", None),
    ("logon-type-generic-unknown", _ud({"LogonType": 6}), "winlog.logon.type", None),
    # a level the record doesn't give, or doesn't give as a number, is no level
    ("level-missing", _sec(4624, {}), "log.level", None),
    ("level-not-a-number", _sys(_sec(4624, {}), Level="high"), "log.level", None),
    ("level-zero", _sys(_sec(4624, {}), Level="0"), "log.level", "information"),
    # Microsoft's standard keyword bits and opcodes, as the cited pages list them
    # bit 49 (WdiContext): Windows renders no name for it (its metadata's display
    # name is empty, measured), so none is written
    ("keyword-wdi-context", _sys(_sec(4624, {}), Keywords="0x2000000000000"),
     "winlog.keywords", None),
    ("keyword-wdi-context-with-success",
     _sys(_sec(4624, {}), Keywords="0x22000000000000"), "winlog.keywords", ["Audit Success"]),
    # holds on the code before this change: bit 52 is Audit Failure alone
    ("keyword-audit-failure-alone", _sys(_sec(4625, {}), Keywords="0x10000000000000"),
     "winlog.keywords", ["Audit Failure"]),
    # holds on the code before this change: bit 54 alone is Correlation Hint alone,
    # and a provider's own bit (0-47) alone names nothing
    ("keyword-correlation-hint-alone", _sys(_sec(4624, {}), Keywords="0x40000000000000"),
     "winlog.keywords", ["Correlation Hint"]),
    ("keyword-provider-bit-alone", _sys(_sec(4624, {}), Keywords="0x1"), "winlog.keywords",
     None),
    ("opcode-receive", _sys(_sec(4624, {}), Opcode="240"), "winlog.opcode", "Receive"),
    ("entity-id", _sysmon(1, {"ProcessGuid": _PGUID}), "process.entity_id", _PGUID.upper()),
    ("entity-id-bare-lower", _sysmon(1, {"ProcessGuid": _PGUID.strip("{}")}),
     "process.entity_id", _PGUID.upper()),
    ("entity-id-braced-upper", _sysmon(1, {"ProcessGuid": _PGUID.upper()}),
     "process.entity_id", _PGUID.upper()),
    # a created process's parent: Sysmon 1's ParentProcessGuid (the captured
    # Sysmon manifest's event 1 names it), the same GUID form
    ("parent-entity-id", _sysmon(1, {"ParentProcessGuid": _PGUID}),
     "process.parent.entity_id", _PGUID.upper()),
    ("parent-entity-id-bare-lower", _sysmon(1, {"ParentProcessGuid": _PGUID.strip("{}")}),
     "process.parent.entity_id", _PGUID.upper()),
    ("parent-entity-id-placeholder", _sysmon(1, {"ParentProcessGuid": "-"}),
     "process.parent.entity_id", None),
    # Sysmon 8 (CreateRemoteThread) and 10 (ProcessAccess) name no ProcessGuid:
    # process.* is the source process, its GUID SourceProcessGuid on 8 and
    # SourceProcessGUID on 10, as the captured Sysmon manifest spells them
    ("entity-id-remote-thread", _sysmon(8, {"SourceProcessGuid": _PGUID}),
     "process.entity_id", _PGUID.upper()),
    ("entity-id-process-access", _sysmon(10, {"SourceProcessGUID": _PGUID}),
     "process.entity_id", _PGUID.upper()),
    ("entity-id-process-access-not-target",
     _sysmon(10, {"SourceProcessGUID": _PGUID, "TargetProcessGUID": _ACT}),
     "process.entity_id", _PGUID.upper()),
    ("pid", _sysmon(1, {"ProcessId": "12732"}), "process.pid", 12732),
    ("md5", _sysmon(1, {"Hashes": "MD5=12BBD805189F0097AC8014343A02BCEF,SHA256=AA"}),
     "process.hash.md5", "12bbd805189f0097ac8014343a02bcef"),
    ("rule-name", _sysmon(1, {"RuleName": "technique_id=T1059"}), "rule.name",
     "technique_id=T1059"),
    ("args", _sysmon(1, {"CommandLine": "svchost.exe -k netsvcs"}), "process.args",
     ["svchost.exe", "-k", "netsvcs"]),
    # a line that starts with a space starts an empty program, as Windows splits it
    ("args-leading-space", _sysmon(1, {"CommandLine": "   exe a"}), "process.args",
     ["", "exe", "a"]),
    ("destination-ip", _sysmon(3, _NET), "destination.ip", "198.51.100.10"),
    ("destination-port", _sysmon(3, _NET), "destination.port", 8080),
    ("source-ip", _sysmon(3, _NET), "source.ip", "192.0.2.15"),
    ("registry-path", _sysmon(13, {"TargetObject": "HKLM\\Software\\Example\\v"}),
     "registry.path", "HKLM\\Software\\Example\\v"),
    # a Sysmon registry event (12, 13; 14 by the same rule, reasoned): registry.value
    # is the path's last part, and registry.key the path after its hive with that
    # last part kept, as measured on captured records (Sysmon 13: HKLM and HKU)
    ("registry-value", _sysmon(13, {"TargetObject": "HKLM\\Software\\Example\\Run\\v"}),
     "registry.value", "v"),
    ("registry-key-value-set", _sysmon(13, {"TargetObject": "HKLM\\Software\\Example\\Run\\v"}),
     "registry.key", "Software\\Example\\Run\\v"),
    ("registry-key-value-set-hku",
     _sysmon(13, {"TargetObject": "HKU\\S-1-5-18\\Software\\Run\\v"}), "registry.key",
     "S-1-5-18\\Software\\Run\\v"),
    # HKCR: not measured, the same rule (reasoned)
    ("registry-key-value-set-hkcr", _sysmon(13, {"TargetObject": "HKCR\\.example\\v"}),
     "registry.key", ".example\\v"),
    ("registry-hive-value-set-hkcr", _sysmon(13, {"TargetObject": "HKCR\\.example\\v"}),
     "registry.hive", "HKCR"),
    ("registry-hive-value-set", _sysmon(13, {"TargetObject": "HKLM\\Software\\Example\\Run\\v"}),
     "registry.hive", "HKLM"),
    ("registry-value-app-hive",
     _sysmon(13, {"TargetObject": "\\REGISTRY\\A\\{0f1e2d3c}\\Root\\v"}), "registry.value", "v"),
    ("registry-key-app-hive-value-set",
     _sysmon(13, {"TargetObject": "\\REGISTRY\\A\\{0f1e2d3c}\\Root\\v"}), "registry.key", None),
    ("entity-id-value-set", _sysmon(13, {"ProcessGuid": _PGUID}), "process.entity_id",
     _PGUID.upper()),
    ("pid-value-set", _sysmon(13, {"ProcessId": "4242"}), "process.pid", 4242),
    ("rule-name-value-set", _sysmon(13, {"RuleName": "technique_id=T1547"}), "rule.name",
     "technique_id=T1547"),
    ("rule-name-placeholder-value-set", _sysmon(13, {"RuleName": "-"}), "rule.name", None),
    ("rule-name-file", _sysmon(11, {"RuleName": "technique_id=T1105"}), "rule.name",
     "technique_id=T1105"),
    # Sysmon 12 names keys and values alike and isn't split by EventType (the
    # reference parser: DeleteKey and DeleteValue the same)
    ("registry-path-object", _sysmon(12, {"TargetObject": "HKLM\\Software\\Example"}),
     "registry.path", "HKLM\\Software\\Example"),
    ("registry-key-object", _sysmon(12, {"TargetObject": "HKLM\\Software\\Example"}),
     "registry.key", "Software\\Example"),
    ("registry-value-object", _sysmon(12, {"TargetObject": "HKLM\\Software\\Example"}),
     "registry.value", "Example"),
    ("registry-key-delete-value",
     _sysmon(12, {"EventType": "DeleteValue", "TargetObject": "HKLM\\Software\\Example\\Run\\v"}),
     "registry.key", "Software\\Example\\Run\\v"),
    ("registry-value-delete-value",
     _sysmon(12, {"EventType": "DeleteValue", "TargetObject": "HKLM\\Software\\Example\\Run\\v"}),
     "registry.value", "v"),
    ("registry-key-delete-key",
     _sysmon(12, {"EventType": "DeleteKey", "TargetObject": "HKU\\S-1-5-18\\Software\\k"}),
     "registry.key", "S-1-5-18\\Software\\k"),
    ("registry-value-delete-key",
     _sysmon(12, {"EventType": "DeleteKey", "TargetObject": "HKU\\S-1-5-18\\Software\\k"}),
     "registry.value", "k"),
    # Sysmon 14 (a rename): no reference parser output; the same rule (reasoned). Its
    # NewName is not mapped (a named limit)
    ("registry-key-rename", _sysmon(14, {"TargetObject": "HKLM\\Software\\Example\\v",
                                          "NewName": "HKLM\\Software\\Example\\w"}),
     "registry.key", "Software\\Example\\v"),
    ("registry-value-rename", _sysmon(14, {"TargetObject": "HKLM\\Software\\Example\\v",
                                            "NewName": "HKLM\\Software\\Example\\w"}),
     "registry.value", "v"),
    # every row of the Sysmon and PowerShell channels skips a nested value
    ("nested-script-block-text", _rec(4104, PS_CH, PS, {"ScriptBlockText": {"Inner": "x"}}),
     "powershell.file.script_block_text", None),
    ("nested-script-block-id", _rec(4104, PS_CH, PS, {"ScriptBlockId": ["a", "b"]}),
     "powershell.file.script_block_id", None),
    ("nested-dns-question", _sysmon(22, {"QueryName": {"Inner": "x"}}), "dns.question.name",
     None),
    ("nested-entity-id", _sysmon(3, {"ProcessGuid": {"Inner": "x"}}), "process.entity_id",
     None),
    ("nested-registry-path", _sysmon(13, {"TargetObject": {"Inner": "x"}}), "registry.path",
     None),
    ("nested-rule-name", _sysmon(11, {"RuleName": ["a"]}), "rule.name", None),
    ("nested-pid", _sysmon(3, {"ProcessId": {"Inner": "1"}}), "process.pid", None),
    ("number-sequence", _rec(4104, PS_CH, PS, {"MessageNumber": 2}), "powershell.sequence", 2),
    # a Sysmon id's copy of a generic row copies a scalar, as text, and skips anything else
    ("keyed-generic-nested", _sysmon(1, {"Image": {"Inner": "x"}}), "process.executable", None),
    ("keyed-generic-nested-value-set", _sysmon(13, {"Image": ["a", "b"]}), "process.executable",
     None),
    ("keyed-generic-number", _sysmon(13, {"User": 42}), "user.name", "42"),
    ("dns-question", _sysmon(22, {"QueryName": "dc01.example.test"}), "dns.question.name",
     "dc01.example.test"),
    ("script-block-id", _rec(4104, PS_CH, PS, _SB), "powershell.file.script_block_id",
     _SB["ScriptBlockId"]),
    ("script-block-text", _rec(4104, PS_CH, PS, _SB), "powershell.file.script_block_text",
     "Get-Date"),
    ("script-block-text-kept", _rec(4104, PS_CH, PS, _SB), "script_block_text", "Get-Date"),
    ("sequence", _rec(4104, PS_CH, PS, _SB), "powershell.sequence", 1),
    ("total", _rec(4104, PS_CH, PS, _SB), "powershell.total", 3),
    # Hashes is the process's own in Sysmon 1 only; each algorithm it lists
    ("sha256", _sysmon(1, {"Hashes": "MD5=12BBD805189F0097AC8014343A02BCEF,SHA256=AA"}),
     "process.hash.sha256", "aa"),
    ("imphash", _sysmon(1, {"Hashes": "MD5=12BBD805189F0097AC8014343A02BCEF,IMPHASH=0C68"}),
     "process.pe.imphash", "0c68"),
    ("hash-not-process", _sysmon(7, {"Hashes": "MD5=12BBD805189F0097AC8014343A02BCEF"}),
     "process.hash.md5", None),
    ("imphash-not-process", _sysmon(7, {"Hashes": "IMPHASH=0C68"}), "process.pe.imphash", None),
    # the process a Sysmon event is about, in any of its events
    ("entity-id-network", _sysmon(3, {"ProcessGuid": _PGUID}), "process.entity_id",
     _PGUID.upper()),
    ("pid-network", _sysmon(3, {"ProcessId": "4"}), "process.pid", 4),
    ("rule-name-registry", _sysmon(13, {"RuleName": "technique_id=T1112"}), "rule.name",
     "technique_id=T1112"),
    ("source-ip-generic-kept", _sysmon(3, {"IpAddress": "192.0.2.7"}), "source.ip", "192.0.2.7"),
    ("host-title-stop", _rec(403, WPS_CH, WPS, {"Data": ["Stopped", "Available", _HOST]}),
     "process.title", "ConsoleHost"),
    ("host-title-provider", _rec(600, WPS_CH, WPS, {"Data": ["Registry", "Started", _HOST]}),
     "process.title", "ConsoleHost"),
    # the engine and provider events' other detail lines, each to its field
    ("engine-new-state", _W400, "powershell.engine.new_state", "Available"),
    ("engine-previous-state", _W400, "powershell.engine.previous_state", "None"),
    ("engine-new-state-stop", _W403, "powershell.engine.new_state", "Stopped"),
    ("provider-new-state", _W600, "powershell.provider.new_state", "Started"),
    ("engine-version", _W400, "powershell.engine.version", "5.1.19041.1"),
    ("engine-version-provider", _W600, "powershell.engine.version", "5.1.19041.1"),
    ("executable-version", _W403, "powershell.process.executable_version", "5.1.19041.1"),
    ("runspace-id", _W400, "powershell.runspace_id", _RID),
    ("pipeline-id", _W600, "powershell.pipeline_id", "7"),
    ("host-command-line", _W400, "process.command_line",
     "powershell.exe -NoProfile -Command \"Get-Date\""),
    ("host-command-line-stop", _W403, "process.command_line",
     "powershell.exe -NoProfile -Command \"Get-Date\""),
    ("host-args", _W600, "process.args", ["powershell.exe", "-NoProfile", "-Command", "Get-Date"]),
    ("host-args-count", _W400, "process.args_count", 4),
    ("host-entity-id", _W400, "process.entity_id", _HID),
    ("host-entity-id-provider", _W600, "process.entity_id", _HID),
    # an empty detail line writes nothing
    ("engine-version-empty", _W600_EMPTY, "powershell.engine.version", None),
    ("runspace-id-empty", _W600_EMPTY, "powershell.runspace_id", None),
    ("pipeline-id-empty", _W400, "powershell.pipeline_id", None),
    # a HostApplication that spans lines is whole, and the next key keeps its own value
    # (an unnamed item's CR LF is LF, as Winlogbeat reads it: normalize._params)
    ("host-command-line-lines", _W400_LINES, "process.command_line",
     "powershell.exe -Command \"a\nb\""),
    ("host-args-lines", _W400_LINES, "process.args", ["powershell.exe", "-Command", "a\nb"]),
    ("host-args-count-lines", _W400_LINES, "process.args_count", 3),
    ("engine-version-after-lines", _W400_LINES, "powershell.engine.version", "5.1.19041.1"),
    ("host-command-line-key-like", _W400_FAKE, "process.command_line",
     _FAKE_APP.replace("\r\n", "\n")),
    ("engine-version-key-like", _W400_FAKE, "powershell.engine.version", "5.1.19041.1"),
    # Windows PowerShell 800's context block: the same keys as 400/403/600's
    ("host-title-800", _W800, "process.title", "ConsoleHost"),
    ("host-version-800", _W800, "powershell.process.executable_version", "5.1.19041.1"),
    ("host-id-800", _W800, "process.entity_id", _HID),
    ("host-command-line-800", _W800, "process.command_line",
     'powershell.exe -NoProfile -Command "Get-Date"'),
    ("engine-version-800", _W800, "powershell.engine.version", "5.1.19041.1"),
    ("runspace-id-800", _W800, "powershell.runspace_id", _RID),
    ("pipeline-id-800", _W800, "powershell.pipeline_id", "1"),
    ("runspace-id-key-like", _W400_FAKE, "powershell.runspace_id", _RID),
    ("host-title", _rec(400, WPS_CH, WPS, {"Data": ["Available", "None", _HOST]}),
     "process.title", "ConsoleHost"),
    ("provider-name", _rec(600, WPS_CH, WPS, {"Data": ["Registry", "Started", _HOST]}),
     "powershell.provider.name", "Registry"),
    # a code's text comes from the table Microsoft's event page gives
    ("failure-status", _sec(4625, {"Status": "0xc000006d"}), "winlog.logon.failure.status",
     "This is either due to a bad username or authentication information"),
    ("failure-sub-status", _sec(4625, {"SubStatus": "0xc000006a"}),
     "winlog.logon.failure.sub_status", "User logon with misspelled or bad password"),
    # the reason's text, from the token's message (msobjs.dll)
    ("failure-reason", _sec(4625, {"FailureReason": "%%2313"}), "winlog.logon.failure.reason",
     "Unknown user name or bad password."),
    ("service-type", _sec(4697, {"ServiceType": "0x10"}), "service.type", "Win32 Own Process"),
    # holds on the code before this change: a code the table lacks gives no text
    ("failure-status-unknown", _sec(4625, {"Status": "0x0"}), "winlog.logon.failure.status",
     None),
    ("service-type-unknown", _sec(4697, {"ServiceType": "0x0"}), "service.type", None),
    # a flags value gives the names of its set bits, in the table's order
    ("uac-list-created", _sec(4720, {"NewUacValue": "0x15"}),
     "winlog.event_data.NewUACList",
     ["USER_ACCOUNT_DISABLED", "USER_PASSWORD_NOT_REQUIRED", "USER_NORMAL_ACCOUNT"]),
    ("uac-list-changed", _sec(4738, {"NewUacValue": "0x210"}),
     "winlog.event_data.NewUACList", ["USER_NORMAL_ACCOUNT", "USER_DONT_EXPIRE_PASSWORD"]),
    # holds on the code before this change: no bit set gives no list
    ("uac-list-none", _sec(4720, {"NewUacValue": "0x0"}), "winlog.event_data.NewUACList",
     None),
    # a Kerberos request's ticket options give the names of their set flags, numbered
    # from the left (MSB 0) as the event pages number them, in the pages' order
    ("ticket-options-tgt", _sec(4768, {"TicketOptions": "0x40810010"}), _TOPT,
     ["Forwardable", "Renewable", "Name-canonicalize", "Renewable-ok"]),
    ("ticket-options-service", _sec(4769, {"TicketOptions": "0x60810010"}), _TOPT,
     ["Forwardable", "Forwarded", "Renewable", "Name-canonicalize", "Renewable-ok"]),
    ("ticket-options-preauth", _sec(4771, {"TicketOptions": "0x40810010"}), _TOPT,
     ["Forwardable", "Renewable", "Name-canonicalize", "Renewable-ok"]),
    ("ticket-options-last-bit", _sec(4769, {"TicketOptions": "0x1"}), _TOPT, ["Validate"]),
    ("ticket-options-renewal", _sec(4770, {"TicketOptions": "0x2"}), _TOPT, ["Renew"]),
    # holds on the code before this change: a reserved or unused bit gives no name
    ("ticket-options-unused", _sec(4768, {"TicketOptions": "0x80000004"}), _TOPT, None),
    # a ticket's encryption type is the suite name its page gives
    ("ticket-encryption", _sec(4769, {"TicketEncryptionType": "0x12"}), _TENC,
     "AES256-CTS-HMAC-SHA1-96"),
    ("ticket-encryption-rc4", _sec(4768, {"TicketEncryptionType": "0x17"}), _TENC, "RC4-HMAC"),
    ("ticket-encryption-renewal", _sec(4770, {"TicketEncryptionType": "0x12"}), _TENC,
     "AES256-CTS-HMAC-SHA1-96"),
    # holds on the code before this change: a failure's 0xffffffff names no suite
    ("ticket-encryption-failure", _sec(4768, {"TicketEncryptionType": "0xffffffff"}), _TENC,
     None),
    # a ticket request's result code is the code name its page's table gives
    ("kerberos-status-none", _sec(4768, {"Status": "0x0"}), _KSTAT, "KDC_ERR_NONE"),
    ("kerberos-status-tgt", _sec(4768, {"Status": "0x1D"}), _KSTAT, "KDC_ERR_SVC_UNAVAILABLE"),
    ("kerberos-status-service", _sec(4769, {"Status": "0x1b"}), _KSTAT,
     "KDC_ERR_MUST_USE_USER2USER"),
    # RFC 4120's name and code where a page's differ: its spelling, its 0x42 and
    # 0x45, and the codes a page leaves out
    ("kerberos-status-etype", _sec(4769, {"Status": "0xe"}), _KSTAT, "KDC_ERR_ETYPE_NOSUPP"),
    ("kerberos-status-tgt-0x42", _sec(4768, {"Status": "0x42"}), _KSTAT,
     "KDC_ERR_CERTIFICATE_MISMATCH"),
    ("kerberos-status-service-0x45", _sec(4769, {"Status": "0x45"}), _KSTAT,
     "KRB_AP_ERR_USER_TO_USER_REQUIRED"),
    ("kerberos-status-tgt-user2user", _sec(4768, {"Status": "0x1B"}), _KSTAT,
     "KDC_ERR_MUST_USE_USER2USER"),
    ("kerberos-status-service-svc", _sec(4769, {"Status": "0x1D"}), _KSTAT,
     "KDC_ERR_SVC_UNAVAILABLE"),
    # a pre-authentication failure's code takes 4771's own table, RFC 4120's too
    ("kerberos-status-preauth", _sec(4771, {"Status": "0x18"}), _KSTAT,
     "KDC_ERR_PREAUTH_FAILED"),
    ("kerberos-status-preauth-etype", _sec(4771, {"Status": "0xe"}), _KSTAT,
     "KDC_ERR_ETYPE_NOSUPP"),
    # holds on the code before this change: a code the table lacks gives no text
    ("kerberos-status-unknown", _sec(4769, {"Status": "0x99"}), _KSTAT, None),
    # an NTLM credential check's error code is its NTSTATUS name, for the codes
    # 4776's page lists
    ("ntlm-status-locked", _sec(4776, {"Status": "0xc0000234"}), _KSTAT,
     "STATUS_ACCOUNT_LOCKED_OUT"),
    ("ntlm-status-success", _sec(4776, {"Status": "0x0"}), _KSTAT, "STATUS_SUCCESS"),
    ("ntlm-status-no-secrets", _sec(4776, {"Status": "0xC0000371"}), _KSTAT,
     "STATUS_NO_SECRETS"),
    # holds on the code before this change: a code 4776's page doesn't list gives no text
    ("ntlm-status-unlisted", _sec(4776, {"Status": "0xC0000073"}), _KSTAT, None),
    # a distribution group's events name the group in Target*, as the security ones do
    ("group-distribution-created", _sec(4749, _GROUP), "group.name", "Sales"),
    ("group-distribution-changed", _sec(4750, _GROUP), "group.domain", "EXAMPLE"),
    ("group-distribution-deleted", _sec(4753, _GROUP), "group.id", _GROUP_SID),
    ("group-distribution-member", _sec(4751, {**_GROUP, **_MEMBER}), "group.name", "Sales"),
    ("member-distribution-added", _sec(4751, {**_GROUP, **_MEMBER}), "user.target.id",
     _MEMBER["MemberSid"]),
    ("member-distribution-removed", _sec(4752, {**_GROUP, **_MEMBER}), "user.target.id",
     _MEMBER["MemberSid"]),
    # a member added or removed is the account acted on, and the group its group
    ("target-group-added", _sec(4732, {**_GROUP, **_MEMBER}), "user.target.group.name", "Sales"),
    ("target-group-removed", _sec(4733, {**_GROUP, **_MEMBER}), "user.target.group.domain",
     "EXAMPLE"),
    ("target-group-distribution-added", _sec(4751, {**_GROUP, **_MEMBER}),
     "user.target.group.id", _GROUP_SID),
    ("target-group-distribution-removed", _sec(4752, {**_GROUP, **_MEMBER}),
     "user.target.group.name", "Sales"),
    # in a distribution group's events the account that acted is Subject*, as in the
    # security group events, and they are iam group events
    ("group-distribution-subject", _sec(4751, {**_GROUP, **_MEMBER, "SubjectUserName": "alice"}),
     "user.name", "alice"),
    ("group-distribution-category", _sec(4749, _GROUP), "event.category", ["iam"]),
    ("group-distribution-type-created", _sec(4749, _GROUP), "event.type", ["group", "creation"]),
    ("group-distribution-type-changed", _sec(4752, _GROUP), "event.type", ["group", "change"]),
    ("group-distribution-type-deleted", _sec(4753, _GROUP), "event.type", ["group", "deletion"]),
    # holds on the code before this change: the subject's logon id
    ("group-distribution-logon-id", _sec(4750, {**_GROUP, "SubjectLogonId": "0x3e7"}),
     "winlog.logon.id", "0x3e7"),
    # a domain or universal group's events have the fields of their counterpart's page:
    # only the group's type differs (the subcategory pages)
    ("group-global-created", _sec(4727, _GROUP), "event.type", ["group", "creation"]),
    ("group-global-subject", _sec(4727, {**_GROUP, "SubjectUserName": "alice"}), "user.name",
     "alice"),
    ("group-universal-changed", _sec(4755, _GROUP), "group.name", "Sales"),
    ("group-global-deleted", _sec(4730, _GROUP), "event.type", ["group", "deletion"]),
    ("member-global-added", _sec(4728, {**_GROUP, **_MEMBER}), "user.target.group.name", "Sales"),
    ("member-global-logon-id", _sec(4728, {**_GROUP, **_MEMBER, "SubjectLogonId": "0x3e7"}),
     "winlog.logon.id", "0x3e7"),
    ("member-universal-removed", _sec(4757, {**_GROUP, **_MEMBER}), "user.target.group.id",
     _GROUP_SID),
    ("member-global-removed", _sec(4729, {**_GROUP, **_MEMBER}), "user.target.id",
     _MEMBER["MemberSid"]),
    ("group-distribution-local-created", _sec(4744, _GROUP), "group.name", "Sales"),
    ("group-distribution-universal-changed", _sec(4760, {**_GROUP, "SubjectUserName": "alice"}),
     "user.name", "alice"),
    ("group-distribution-local-deleted", _sec(4748, _GROUP), "event.type", ["group", "deletion"]),
    ("member-distribution-local-added", _sec(4746, {**_GROUP, **_MEMBER}),
     "user.target.group.name", "Sales"),
    ("member-distribution-universal-removed", _sec(4762, {**_GROUP, **_MEMBER}), "user.target.id",
     _MEMBER["MemberSid"]),
    ("group-distribution-universal-category", _sec(4759, _GROUP), "event.category", ["iam"]),
    # holds on the code before this change: a group change names no member
    ("target-group-no-member", _sec(4735, _GROUP), "user.target.group.name", None),
    # a command line gives its arguments, split as Windows splits them, and their count:
    # one backslash before a quote is a literal quote, and the quoted part stays open
    ("args-4688", _sec(4688, {"CommandLine": "cmd.exe /c \"dir C:\\\""}), "process.args",
     ["cmd.exe", "/c", 'dir C:"']),
    ("args-count-4688", _sec(4688, {"CommandLine": "cmd.exe /c whoami"}),
     "process.args_count", 3),
    ("args-count-sysmon", _sysmon(1, {"CommandLine": "svchost.exe -k netsvcs"}),
     "process.args_count", 3),
    # holds on the code before this change: no command line gives no arguments
    ("args-none", _sec(4688, {"NewProcessName": "C:\\x.exe"}), "process.args", None),
    ("args-count-none", _sec(4688, {"NewProcessName": "C:\\x.exe"}), "process.args_count",
     None),
    # a DNS query's status is the name Microsoft's System Error Codes pages give its code
    ("dns-status-success", _sysmon(22, {"QueryStatus": "0"}), "sysmon.dns.status",
     "ERROR_SUCCESS"),
    ("dns-status-timeout", _sysmon(22, {"QueryStatus": "1460"}), "sysmon.dns.status",
     "ERROR_TIMEOUT"),
    ("dns-status-name-error", _sysmon(22, {"QueryStatus": "9003"}), "sysmon.dns.status",
     "DNS_ERROR_RCODE_NAME_ERROR"),
    ("dns-status-no-records", _sysmon(22, {"QueryStatus": "9501"}), "sysmon.dns.status",
     "DNS_INFO_NO_RECORDS"),
    # 123, a status captured Sysmon DNS queries carry, is on the 0-499 page
    ("dns-status-invalid-name", _sysmon(22, {"QueryStatus": "123"}), "sysmon.dns.status",
     "ERROR_INVALID_NAME"),
    # holds on the code before this change: a code the table lacks, or no status, gives none
    ("dns-status-unknown", _sysmon(22, {"QueryStatus": "8999"}), "sysmon.dns.status", None),
    ("dns-status-none", _sysmon(22, {"QueryName": "dc01.example.test"}), "sysmon.dns.status",
     None),
    # a registry value's type is Microsoft's name for the type its details name, and a
    # number's data is its decimal string
    ("registry-type-dword", _sysmon(13, {"Details": "DWORD (0x00000001)"}),
     "registry.data.type", "REG_DWORD"),
    ("registry-strings-dword", _sysmon(13, {"Details": "DWORD (0x00000001)"}),
     "registry.data.strings", ["1"]),
    ("registry-strings-dword-ffff", _sysmon(13, {"Details": "DWORD (0x0000ffff)"}),
     "registry.data.strings", ["65535"]),
    # DWORD data it can't read (more than 16 hex digits, or no number) keeps its raw
    # text, and never stops the record
    ("registry-strings-dword-long", _sysmon(13, {"Details": _LONG_DWORD}),
     "registry.data.strings", [_LONG_DWORD]),
    ("registry-type-dword-long", _sysmon(13, {"Details": _LONG_DWORD}),
     "registry.data.type", "REG_DWORD"),
    ("registry-strings-dword-17", _sysmon(13, {"Details": "DWORD (0x00000000000000001)"}),
     "registry.data.strings", ["DWORD (0x00000000000000001)"]),
    ("registry-strings-dword-no-number", _sysmon(13, {"Details": "DWORD (0xZZ)"}),
     "registry.data.strings", ["DWORD (0xZZ)"]),
    ("registry-type-qword", _sysmon(13, {"Details": "QWORD (0x00000001-0x00000002)"}),
     "registry.data.type", "REG_QWORD"),
    # measured (CAPTURE-REG, Sysmon 15.22): REG_QWORD 0x100000001 is written
    # "QWORD (0x00000001-0x00000001)", and 0x100000002 (read back as 4294967298)
    # "QWORD (0x00000001-0x00000002)": the high half comes first
    ("registry-strings-qword", _sysmon(13, {"Details": "QWORD (0x00000001-0x00000001)"}),
     "registry.data.strings", ["4294967297"]),
    ("registry-strings-qword-half-order",
     _sysmon(13, {"Details": "QWORD (0x00000001-0x00000002)"}), "registry.data.strings",
     ["4294967298"]),
    ("registry-strings-qword-one-half", _sysmon(13, {"Details": "QWORD (0x00000001)"}),
     "registry.data.strings", ["QWORD (0x00000001)"]),
    ("registry-strings-qword-wide-half",
     _sysmon(13, {"Details": "QWORD (0x100000000-0x00000001)"}), "registry.data.strings",
     ["QWORD (0x100000000-0x00000001)"]),
    # holds on the code before this change: a string value names no number type
    ("registry-type-string", _sysmon(13, {"Details": "C:\\Example\\a.exe"}),
     "registry.data.type", None),
    # measured (CAPTURE-REG, Sysmon 15.22): a REG_SZ value's details are its string,
    # and a REG_MULTI_SZ value's are "Binary Data". Neither form names its type: a
    # string is its own data, with no type, and "Binary Data" is no data and no type
    # (its rows hold on the code before this change)
    ("registry-strings-string", _sysmon(13, {"Details": "example text"}),
     "registry.data.strings", ["example text"]),
    ("registry-strings-path", _sysmon(13, {"Details": "C:\\Example\\a.exe"}),
     "registry.data.strings", ["C:\\Example\\a.exe"]),
    ("registry-type-binary-data", _sysmon(13, {"Details": "Binary Data"}),
     "registry.data.type", None),
    ("registry-strings-binary-data", _sysmon(13, {"Details": "Binary Data"}),
     "registry.data.strings", None),
    # the details of REG_EXPAND_SZ, REG_BINARY and REG_NONE values are not in
    # CAPTURE-REG: any details other than a number or exactly "Binary Data" are kept as
    # written, with no type, an unexpanded %variable% included
    ("registry-strings-expand-form",
     _sysmon(13, {"Details": "%SystemRoot%\\System32\\example.dll"}),
     "registry.data.strings", ["%SystemRoot%\\System32\\example.dll"]),
    ("registry-type-expand-form",
     _sysmon(13, {"Details": "%SystemRoot%\\System32\\example.dll"}),
     "registry.data.type", None),
    ("registry-strings-binary-data-lower", _sysmon(13, {"Details": "binary data"}),
     "registry.data.strings", ["binary data"]),
    # a number's details with no closing parenthesis keep their raw text, and their
    # type is still the one their prefix names
    ("registry-strings-dword-unclosed", _sysmon(13, {"Details": "DWORD (0x2a"}),
     "registry.data.strings", ["DWORD (0x2a"]),
    ("registry-type-dword-unclosed", _sysmon(13, {"Details": "DWORD (0x2a"}),
     "registry.data.type", "REG_DWORD"),
    ("registry-strings-qword-unclosed",
     _sysmon(13, {"Details": "QWORD (0x00000001-0x00000002"}), "registry.data.strings",
     ["QWORD (0x00000001-0x00000002"]),
    # a SACL gives one string per ACE, in a field numbered by the ACE's place: each
    # field's tokens by Microsoft's constant names, in the ACE string's field order
    ("sacl-new", _sec(4907, {"OldSd": "S:AI", "NewSd": _SACL}),
     "winlog.event_data.NewSdSacl0Description",
     "SYSTEM_AUDIT_ACE_TYPE; CONTAINER_INHERIT_ACE | SUCCESSFUL_ACCESS_ACE_FLAG; "
     "KEY_ALL_ACCESS; ; ; S-1-5-21-3457937927-2839227994-823803824-1104"),
    ("sacl-second-ace",
     _sec(4907, {"OldSd": "S:AI", "NewSd": _SACL + "(AU;SAFA;DCLCRPCRSDWDWO;;;WD)"}),
     "winlog.event_data.NewSdSacl1Description",
     "SYSTEM_AUDIT_ACE_TYPE; SUCCESSFUL_ACCESS_ACE_FLAG | FAILED_ACCESS_ACE_FLAG; "
     "ADS_RIGHT_DS_DELETE_CHILD | ADS_RIGHT_ACTRL_DS_LIST | ADS_RIGHT_DS_READ_PROP | "
     "ADS_RIGHT_DS_CONTROL_ACCESS | DELETE | WRITE_DAC | WRITE_OWNER; ; ; SDDL_EVERYONE"),
    ("sacl-hex-rights", _sec(4907, {"OldSd": "S:AI", "NewSd": "S:(AU;FA;0x1200a9;;;WD)"}),
     "winlog.event_data.NewSdSacl0Description",
     "SYSTEM_AUDIT_ACE_TYPE; FAILED_ACCESS_ACE_FLAG; 0x1200a9; ; ; SDDL_EVERYONE"),
    ("sacl-old", _sec(4907, {"OldSd": _SACL, "NewSd": "S:AI"}),
     "winlog.event_data.OldSdSacl0Description",
     "SYSTEM_AUDIT_ACE_TYPE; CONTAINER_INHERIT_ACE | SUCCESSFUL_ACCESS_ACE_FLAG; "
     "KEY_ALL_ACCESS; ; ; S-1-5-21-3457937927-2839227994-823803824-1104"),
    # holds on the code before this change: a SACL with no ACE gives no line
    ("sacl-no-ace", _sec(4907, {"OldSd": "S:AI", "NewSd": _SACL}),
     "winlog.event_data.OldSdSacl0Description", None),
    # the record header's fields on each channel: a GUID braced and in upper case,
    # a standard opcode or keyword bit by its name, a Security-Auditing task by
    # its name (as task and action), the record number as text
    ("provider-guid-security", _guided(_sec(4624, {}), _PROV), "winlog.provider_guid",
     _PROV.upper()),
    ("provider-guid-sysmon", _guided(_sysmon(1, {}), _PROV), "winlog.provider_guid",
     _PROV.upper()),
    ("provider-guid-powershell", _guided(_rec(4104, PS_CH, PS, _SB), _PROV),
     "winlog.provider_guid", _PROV.upper()),
    ("provider-guid-bare-upper", _guided(_sec(4624, {}), _PROV.strip("{}").upper()),
     "winlog.provider_guid", _PROV.upper()),
    ("provider-guid-bare-lower", _guided(_sec(4624, {}), _PROV.strip("{}")),
     "winlog.provider_guid", _PROV.upper()),
    ("provider-guid-braced-upper", _guided(_sec(4624, {}), _PROV.upper()),
     "winlog.provider_guid", _PROV.upper()),
    ("activity-id-security", _sys(_sec(4624, {}), Correlation=_CORR), "winlog.activity_id",
     _ACT.upper()),
    ("activity-id-powershell", _sys(_rec(4104, PS_CH, PS, _SB), Correlation=_CORR),
     "winlog.activity_id", _ACT.upper()),
    ("activity-id-bare-lower",
     _sys(_sec(4624, {}), Correlation={"#attributes": {"ActivityID": _ACT.strip("{}")}}),
     "winlog.activity_id", _ACT.upper()),
    ("related-activity-id-braced-lower",
     _sys(_sec(4624, {}), Correlation={"#attributes": {"RelatedActivityID": _ACT}}),
     "winlog.related_activity_id", _ACT.upper()),
    # a value that is not a GUID is kept as it is
    ("provider-guid-not-a-guid", _guided(_sec(4624, {}), "not-a-guid"),
     "winlog.provider_guid", "not-a-guid"),
    ("opcode-powershell", _sys(_rec(4104, PS_CH, PS, _SB), Opcode="1"), "winlog.opcode",
     "Start"),
    ("keyword-powershell", _sys(_rec(4104, PS_CH, PS, _SB), Keywords="0x40000000000000"),
     "winlog.keywords", ["Correlation Hint"]),
    ("task-security", _sys(_sec(4624, {}), Task="12544"), "winlog.task", "Logon"),
    ("action-security", _sys(_sec(4624, {}), Task="12544"), "event.action", "Logon"),
    # the task names the captured Security-Auditing manifest gives (wevtutil gp):
    # 13568 is Audit Policy Change there, with its leading "Audit "
    ("task-audit-policy-4719", _sys(_sec(4719, {}), Task="13568"), "winlog.task",
     "Audit Policy Change"),
    ("action-audit-policy-4902", _sys(_sec(4902, {}), Task="13568"), "event.action",
     "Audit Policy Change"),
    ("task-audit-policy-4907", _sys(_sec(4907, {}), Task="13568"), "winlog.task",
     "Audit Policy Change"),
    ("task-system-integrity-5061", _sys(_sec(5061, {}), Task="12290"), "winlog.task",
     "System Integrity"),
    ("action-system-integrity-6417", _sys(_sec(6417, {}), Task="12290"), "event.action",
     "System Integrity"),
    ("task-other-system-5024", _sys(_sec(5024, {}), Task="12292"), "winlog.task",
     "Other System Events"),
    ("action-other-system-5058", _sys(_sec(5058, {}), Task="12292"), "event.action",
     "Other System Events"),
    ("task-other-policy-4826", _sys(_sec(4826, {}), Task="13573"), "winlog.task",
     "Other Policy Change Events"),
    ("action-other-policy-4826", _sys(_sec(4826, {}), Task="13573"), "event.action",
     "Other Policy Change Events"),
    *[(f"{field.split('.')[1]}-{name}-{eid}", _sys(_sec(eid, {}), Task=str(task)), field, text)
      for name, eid, task, text in _CATEGORY_TASKS for field in ("winlog.task", "event.action")],
    *[(f"{field.split('.')[1]}-eventlog-{eid}", _sys(_rec(eid, channel, EVENTLOG, {}), Task=task),
       field, text)
      for eid, channel, task, text in _EVENTLOG_TASKS
      for field in ("winlog.task", "event.action")],
    ("record-id-security", _sec(4624, {}), "winlog.record_id", "4242"),
    # the Security fields each id's Microsoft page names, as the table copies them
    ("user-id-subject", _sec(4688, {"SubjectUserSid": "S-1-5-18"}), "user.id", "S-1-5-18"),
    ("event-type-logon", _sec(4624, {}), "event.type", ["start"]),
    ("pid-logon-hex", _sec(4624, {"ProcessId": "0x2bc"}), "process.pid", 700),
    ("executable-logon", _sec(4624, {"ProcessName": "C:\\Windows\\System32\\lsass.exe"}),
     "process.executable", "C:\\Windows\\System32\\lsass.exe"),
    ("effective-id-4688", _sec(4688, {"TargetUserSid": _MEMBER["MemberSid"]}),
     "user.effective.id", _MEMBER["MemberSid"]),
    # the NULL SID is a SID as written: only "-" is no value
    ("effective-id-null-sid", _sec(4688, {"TargetUserSid": "S-1-0-0"}), "user.effective.id",
     "S-1-0-0"),
    ("target-name-created", _sec(4720, {"TargetUserName": "bob"}), "user.target.name", "bob"),
    ("target-domain-created", _sec(4720, {"TargetDomainName": "EXAMPLE"}),
     "user.target.domain", "EXAMPLE"),
    # a renamed account: the old name is the account acted on, the new one its change
    ("renamed-target", _sec(4781, {"OldTargetUserName": "bob", "NewTargetUserName": "robert"}),
     "user.target.name", "bob"),
    ("renamed-changes", _sec(4781, {"OldTargetUserName": "bob", "NewTargetUserName": "robert"}),
     "user.changes.name", "robert"),
    ("related-user-renamed",
     _sec(4781, {"SubjectUserName": "alice", "OldTargetUserName": "bob",
                 "NewTargetUserName": "robert"}),
     "related.user", ["alice", "bob", "robert"]),
    # holds on the code before this change: "-", Windows' placeholder for no value, is no
    # user to pivot on, so a 4688 whose every name is "-" has no related.user
    ("related-user-placeholder",
     _sec(4688, {"SubjectUserSid": "S-1-5-18", "SubjectUserName": "-",
                 "SubjectDomainName": "-", "TargetUserSid": "S-1-0-0", "TargetUserName": "-",
                 "TargetDomainName": "-", "NewProcessName": "C:\\x.exe"}),
     "related.user", None),
    # holds on the code before this change: the rows above are not vacuous
    ("process-name", _sec(4688, {"NewProcessName": "C:\\x.exe"}), "process.name", "x.exe"),
    # 4739 (MSL4739): a domain policy change, in task 13569, which Microsoft's
    # 4739 page's event XML shows and the provider names Authentication Policy Change
    ("policy-category-4739", _sec(4739, {}), "event.category", ["configuration"]),
    ("policy-type-4739", _sec(4739, {}), "event.type", ["change"]),
    ("policy-action-4739", _sys(_sec(4739, {}), Task="13569"), "event.action",
     "Authentication Policy Change"),
    ("policy-task-4739", _sys(_sec(4739, {}), Task="13569"), "winlog.task",
     "Authentication Policy Change"),
    # port 0 beside an address is the port Windows wrote (MSL4624: 0 for an
    # interactive logon); without an address it stays no port
    ("port-zero-with-address-4624", _sec(4624, {"IpAddress": "127.0.0.1", "IpPort": "0"}),
     "source.port", 0),
    ("port-zero-with-address-4648", _sec(4648, {"IpAddress": "192.0.2.7", "IpPort": "0"}),
     "source.port", 0),
    ("port-zero-no-address", _sec(4624, {"IpAddress": "-", "IpPort": "0"}), "source.port",
     None),
    ("port-zero-address-absent", _sec(4648, {"IpPort": "0"}), "source.port", None),
    ("port-with-address", _sec(4624, {"IpAddress": "192.0.2.7", "IpPort": "49152"}),
     "source.port", 49152),
    # Sysmon's UtcTime is when the event happened (MS-SYSMON); the record's
    # time is the fallback
    ("sysmon-timestamp-utctime", _sysmon(1, {"UtcTime": "2026-12-07 16:06:02.206"}),
     "@timestamp", "2026-12-07T16:06:02.206Z"),
    ("sysmon-timestamp-utctime-13", _sysmon(13, {"UtcTime": "2026-12-07 16:06:02.206"}),
     "@timestamp", "2026-12-07T16:06:02.206Z"),
    ("sysmon-timestamp-fallback", _sysmon(1, {}), "@timestamp", "2024-01-15T10:30:00.123456Z"),
    ("sysmon-timestamp-placeholder", _sysmon(1, {"UtcTime": "-"}), "@timestamp",
     "2024-01-15T10:30:00.123456Z"),
    ("sysmon-timestamp-unparsed", _sysmon(1, {"UtcTime": "not a time"}), "@timestamp",
     "2024-01-15T10:30:00.123456Z"),
    # only the exact form stands: anything else a date parser would still take
    # (spacing, unpadded fields, other digits, trailing text) gives the record time
    *[(f"sysmon-timestamp-{name}", _sysmon(1, {"UtcTime": value}), "@timestamp",
       "2024-01-15T10:30:00.123456Z") for name, value in (
        ("two-spaces", "2026-12-07  16:06:02.206"),
        ("unpadded", "2026-1-7 1:6:2.2"),
        ("unpadded-day", "2026-12-7 16:06:02.206"),
        ("tab", "2026-12-07\t16:06:02.206"),
        ("wide-digits", "２０２６-12-07 16:06:02.206"),
        ("trailing-text", "2026-12-07 16:06:02.206 x"),
        ("leading-space", " 2026-12-07 16:06:02.206"),
        ("no-fraction", "2026-12-07 16:06:02"),
        ("seven-digit-fraction", "2026-12-07 16:06:02.2060000"),
        # the exact form, but no real time; a line end after it; not a string
        ("february-30", "2026-02-30 16:06:02.206"),
        ("month-13", "2026-13-07 16:06:02.206"),
        ("hour-24", "2026-12-07 24:06:02.206"),
        ("trailing-newline", "2026-12-07 16:06:02.206\n"),
        ("an-int", 20261207160602),
        ("bytes", b"2026-12-07 16:06:02.206"),
    )],
    ("sysmon-timestamp-utctime-6-digit", _sysmon(1, {"UtcTime": "2026-12-07 16:06:02.206123"}),
     "@timestamp", "2026-12-07T16:06:02.206123Z"),
    ("security-timestamp-record", _sec(4624, {"UtcTime": "2026-12-07 16:06:02.206"}),
     "@timestamp", "2024-01-15T10:30:00.123456Z"),
    # a script block's text with its line ends as LF and no blank edges
    ("script-block-text-lines", _rec(4104, PS_CH, PS, {**_SB, "ScriptBlockText": _SBT}),
     "powershell.file.script_block_text", "Get-Date\nGet-Item x"),
]  # fmt: skip

# PowerShell's categories and types, by event id (MAN-PS and the captures): a
# console's start (400) and end (403), every other measured id information
ROWS += [(f"ps-{eid}-{f}", _ps(eid, {}), f, [want]) for eid in _PS_OPERATIONAL
         for f, want in (("event.category", "process"), ("event.type", "info"))]  # fmt: skip
ROWS += [(f"classic-{eid}-{f}", rec, f, [want])
         for eid, rec, kind in ((400, _W400, "start"), (403, _W403, "end"), (600, _W600, "info"),
                                (800, _W800, "info"))
         for f, want in (("event.category", "process"), ("event.type", kind))]  # fmt: skip
# the account's SID from the Operational header (System/Security@UserID), never
# from an event-data item of that name, and not on an id no row is keyed to
ROWS += [(f"ps-{eid}-user.id", _ps(eid, {}), "user.id", _PS_SID) for eid in _PS_OPERATIONAL]
ROWS += [
    ("ps-user-id-not-an-item",
     _rec(4104, PS_CH, PS, {**_SB, "System/Security@UserID": "S-1-5-18"}), "user.id", None),
    ("ps-user-id-no-header", _rec(4104, PS_CH, PS, _SB), "user.id", None),
    ("ps-unkeyed-user-id", _ps(4105, _SB), "user.id", None),
    ("ps-unkeyed-category", _ps(4105, _SB), "event.category", None),
]  # fmt: skip
# an Operational id no row is keyed to keeps the channel's `*` rows
ROWS += [(f"ps-unkeyed-{f}", _ps(4105, _SB), f, want) for f, want in (
    ("powershell.file.script_block_id", _SB["ScriptBlockId"]),
    ("powershell.file.script_block_text", "Get-Date"), ("powershell.sequence", 1),
    ("powershell.total", 3), ("script_block_text", "Get-Date"))]  # fmt: skip
# 4103: its ContextInfo's lines, each to its field (MAN-PS, the captures), the
# User a DOMAIN\name split; its Payload's lines as a list (_INVOKED)
_P4103_WANT = {
    "process.title": "ConsoleHost", "powershell.process.executable_version": "5.1.19041.1",
    "process.entity_id": _HID, "process.command_line": _PS_APP,
    "powershell.engine.version": "5.1.19041.1", "powershell.runspace_id": _RID,
    "powershell.pipeline_id": "4", "powershell.command.name": "Get-Item",
    "powershell.command.type": "Cmdlet", "event.sequence": 21,
    "powershell.id": "Microsoft.PowerShell", "user.name": "user", "user.domain": "EXAMPLE",
    "user.id": _PS_SID, "related.user": ["user"],
    "powershell.command.invocation_details": _INVOKED_LIST,
}  # fmt: skip
ROWS += [(f"ps-4103-{f}", _P4103, f, want) for f, want in _P4103_WANT.items()]
# a remote session's command: the Connected User is the source, the User the
# destination; a local one has neither, and no Script Name no file
_P4103_REMOTE_WANT = {
    "file.path": "C:\\example\\a.ps1", "file.name": "a.ps1", "source.user.name": "admin",
    "source.user.domain": "EXAMPLE", "destination.user.name": "user",
    "destination.user.domain": "EXAMPLE", "related.user": ["user", "admin"],
}  # fmt: skip
ROWS += [(f"ps-4103-remote-{f}", _P4103_REMOTE, f, want) for f, want in _P4103_REMOTE_WANT.items()]
ROWS += [(f"ps-4103-local-{f}", _P4103, f, None) for f in _P4103_REMOTE_WANT
         if f != "related.user"]  # fmt: skip
ROWS += [
    # 4100's ContextInfo is not read
    ("ps-4100-context-unread", _ps(4100, {"ContextInfo": _context(), "UserData": "",
                                          "Payload": "Error Message = x"}), "process.title", None),
    ("ps-4100-no-user", _ps(4100, {"ContextInfo": _context()}), "user.name", None),
    # 4104's Path is the script's file
    ("ps-4104-file-path", _ps(4104, {**_SB, "Path": "C:\\example\\a.ps1"}), "file.path",
     "C:\\example\\a.ps1"),
    ("ps-4104-file-name", _ps(4104, {**_SB, "Path": "C:\\example\\a.ps1"}), "file.name", "a.ps1"),
    ("ps-4104-no-path", _ps(4104, {**_SB, "Path": ""}), "file.path", None),
    ("ps-4104-script-block-id", _ps(4104, _SB), "powershell.file.script_block_id",
     _SB["ScriptBlockId"]),
    # the classic events' SequenceNumber (400, 403, 600's details, 800's context)
    ("classic-400-sequence", _W400, "event.sequence", 13),
    ("classic-403-sequence", _W403, "event.sequence", 13),
    ("classic-600-sequence", _W600, "event.sequence", 13),
    ("classic-800-sequence", _W800, "event.sequence", 33),
    # 800's context: the account (UserId, a DOMAIN\name split), the script, its
    # detail lines' number and total; its first item the command, its third the
    # details as a list
    ("classic-800-user-name", _W800, "user.name", "user"),
    ("classic-800-user-domain", _W800, "user.domain", "EXAMPLE"),
    ("classic-800-related-user", _W800, "related.user", ["user"]),
    ("classic-800-detail-sequence", _W800, "powershell.sequence", 1),
    ("classic-800-detail-total", _W800, "powershell.total", 1),
    ("classic-800-command-value", _W800, "powershell.command.value", "Get-Date"),
    ("classic-800-no-script", _W800, "file.path", None),
    ("classic-800-script", _w800(script="C:\\example\\b.ps1"), "file.path", "C:\\example\\b.ps1"),
    ("classic-800-details", _w800(details=_INVOKED), "powershell.command.invocation_details",
     _INVOKED_LIST),
    ("classic-800-details-one", _W800, "powershell.command.invocation_details",
     [{"type": "CommandInvocation", "related_command": "Get-Date", "value": '"Get-Date"'}]),
    # the command's text keeps its leading whitespace, its line ends as LF
    ("classic-800-command-lead", _w800(command="  Get-Date\r\n  | Out-Null\r\n"),
     "powershell.command.value", "  Get-Date\n  | Out-Null"),
]  # fmt: skip
# the details' lines of no kind, as the captures write them after a binding (a
# file stream's second line; a type's source over lines) or before any item, and
# blank lines inside the details: each line is an object of its own, in order
_CI_GET_DATE = {"type": "CommandInvocation", "related_command": "Get-Date", "value": '"Get-Date"'}
_CI_OUT_NULL = {"type": "CommandInvocation", "related_command": "Out-Null", "value": '"Out-Null"'}
_DETAIL_SHAPES = [
    ("binding-then-one-line",
     'CommandInvocation(Set-Content): "Set-Content"\r\n'
     'ParameterBinding(Set-Content): name="Value"; value="[ZoneTransfer]\r\nZoneId=3"\r\n',
     [{"type": "CommandInvocation", "related_command": "Set-Content", "value": '"Set-Content"'},
      {"type": "ParameterBinding", "related_command": "Set-Content", "name": '"Value"',
       "value": '"[ZoneTransfer]'},
      {"value": 'ZoneId=3"'}]),
    ("binding-then-two-lines",
     'CommandInvocation(Add-Type): "Add-Type"\r\n'
     'ParameterBinding(Add-Type): name="MemberDefinition"; value="\r\n'
     "    public static extern bool Foo(int bar);\r\n"
     'Foo(bar): baz"\r\n'
     'ParameterBinding(Add-Type): name="Name"; value="Win32"\r\n',
     [{"type": "CommandInvocation", "related_command": "Add-Type", "value": '"Add-Type"'},
      {"type": "ParameterBinding", "related_command": "Add-Type",
       "name": '"MemberDefinition"', "value": '"'},
      {"value": "    public static extern bool Foo(int bar);"},
      {"value": 'Foo(bar): baz"'},
      {"type": "ParameterBinding", "related_command": "Add-Type", "name": '"Name"',
       "value": '"Win32"'}]),
    ("line-first", 'x = 1\r\nCommandInvocation(Get-Date): "Get-Date"\r\n',
     [{"value": "x = 1"}, _CI_GET_DATE]),
    ("two-lines-first", '  a\r\nb\r\nCommandInvocation(Get-Date): "Get-Date"\r\n',
     [{"value": "  a"}, {"value": "b"}, _CI_GET_DATE]),
    ("blank-between-items",
     'CommandInvocation(Get-Date): "Get-Date"\r\n\r\nCommandInvocation(Out-Null): "Out-Null"\r\n',
     [_CI_GET_DATE, {"value": ""}, _CI_OUT_NULL]),
    ("blank-after-binding",
     'ParameterBinding(Write-Host): name="Object"; value="a"\r\n\r\n'
     'CommandInvocation(Out-Null): "Out-Null"\r\n',
     [{"type": "ParameterBinding", "related_command": "Write-Host", "name": '"Object"',
       "value": '"a"'},
      {"value": ""}, _CI_OUT_NULL]),
]  # fmt: skip
ROWS += [
    (f"{eid}-details-{shape}", rec(text), "powershell.command.invocation_details", want)
    for shape, text, want in _DETAIL_SHAPES
    for eid, rec in (("ps-4103", lambda t: _p4103(payload=t)),
                     ("classic-800", lambda t: _w800(details=t)))
]  # fmt: skip
# 4103's ContextInfo lines after the command line give their fields only from a
# whole block: its last eleven lines the eleven keys, one each, in the measured
# order. Any other block (a key missing, two swapped, a key no block writes, the
# block's own User line missing and its command line ending in one, or no
# command line at all) gives none of those fields, and its command line runs to
# the block's end. The lines before the command line give only their own keys,
# never one of the eleven; the header's SID and the Payload are read as ever.
# Each block names a script and a Connected User, so every field they make
# (file.*, source.user.*, destination.user.*) is seen absent
_CTX_FULL = _context(connected="EXAMPLE\\admin", script="C:\\example\\a.ps1")
_CTX_MISSING = _CTX_FULL.replace("        Command Name = Get-Item\r\n", "")
_CTX_SWAPPED = (_CTX_FULL.replace("Pipeline ID = 4", "@")
                .replace("Shell ID = Microsoft.PowerShell", "Pipeline ID = 4")
                .replace("@", "Shell ID = Microsoft.PowerShell"))  # fmt: skip
_CTX_EXTRA = (_CTX_FULL.replace("        Pipeline ID", "        Foo = 1\r\n        Pipeline ID")
              + "        Bar Baz = 2\r\n")  # fmt: skip
_CTX_USER_DROP = (_context(connected="EXAMPLE\\admin", script="C:\\example\\a.ps1",
                           app=_PS_APP + "\r\n        User = evil")
                  .replace("        User = EXAMPLE\\user\r\n", ""))  # fmt: skip
_CTX_NO_APP = _CTX_FULL.replace(f"        Host Application = {_PS_APP}\r\n", "")
_CTX_TAIL_FIELDS = {"powershell.engine.version", "powershell.runspace_id",
                    "powershell.pipeline_id", "powershell.command.name",
                    "powershell.command.type", "event.sequence", "powershell.id", "user.name",
                    "user.domain", "related.user", *_P4103_REMOTE_WANT}  # fmt: skip
# a User line before the command line in a block missing one of the eleven
_CTX_HEAD_USER_MISSING = _CTX_MISSING.replace(
    "        Host ID", "        User = EVIL\\x\r\n        Host ID"
)
_CTX_VARIED = {"missing": _CTX_MISSING, "swapped": _CTX_SWAPPED, "extra": _CTX_EXTRA,
               "user-drop": _CTX_USER_DROP, "no-app": _CTX_NO_APP,
               "head-user-missing": _CTX_HEAD_USER_MISSING}  # fmt: skip
for _name, _ctx in _CTX_VARIED.items():
    _rec4103 = _ps(4103, {"ContextInfo": _ctx, "UserData": "", "Payload": _INVOKED})
    _rest = _ctx.replace("\r\n", "\n").rstrip().partition("Host Application = ")[2] or None
    ROWS += [(f"ps-4103-ctx-{_name}-{f}", _rec4103, f,
              None if f in _CTX_TAIL_FIELDS else _rest if f == "process.command_line" else want)
             for f, want in {**_P4103_WANT, **_P4103_REMOTE_WANT}.items()]  # fmt: skip
# a whole block whose lines before the command line name one of the eleven: the
# block's own line gives it
_CTX_HEAD_USER = _CTX_FULL.replace("        Host ID", "        User = EVIL\\x\r\n        Host ID")
_REC_HEAD_USER = _ps(4103, {"ContextInfo": _CTX_HEAD_USER, "UserData": "", "Payload": _INVOKED})
ROWS += [(f"ps-4103-ctx-head-user-{f}", _REC_HEAD_USER, f, want)
         for f, want in {**_P4103_WANT, **_P4103_REMOTE_WANT}.items()]  # fmt: skip
# a whole block whose command line holds lines naming two of the eleven: each
# field from the block's own line, those lines the command line's
_CTX_WHOLE_APP = _PS_APP + "\r\n        User = evil\r\n        Shell ID = evil"
_REC_WHOLE = _p4103(app=_CTX_WHOLE_APP)
ROWS += [(f"ps-4103-ctx-whole-{f}", _REC_WHOLE, f, want) for f, want in _P4103_WANT.items()
         if f != "process.command_line"]  # fmt: skip
ROWS += [("ps-4103-ctx-whole-process.command_line", _REC_WHOLE, "process.command_line",
          _CTX_WHOLE_APP.replace("\r\n", "\n"))]  # fmt: skip

# The actor of 4717, 4718 and 5382 is the Subject (MSL4717, MSL4718, CAPTURE-VAULT):
# user.*, never user.effective.*. 5058, 5059 and 5061 name no user.* at all, and
# an event with no row naming user.effective.* has none
_SUBJ = {"SubjectUserSid": "S-1-5-18", "SubjectUserName": "DC01$",
         "SubjectDomainName": "EXAMPLE", "SubjectLogonId": "0x3e7"}  # fmt: skip
ROWS += [(f"subject-{f}-{eid}", _sec(eid, _SUBJ), f, want) for eid in (4717, 4718, 5382)
         for f, want in (("user.name", "DC01$"), ("user.domain", "EXAMPLE"),
                         ("user.id", "S-1-5-18"), ("winlog.logon.id", "0x3e7"),
                         ("user.effective.name", None))]  # fmt: skip
# 5379's rows are its own, so its Subject's logon id needs one of them
# (CAPTURE-CRED: the Subject block's Logon ID)
ROWS += [("subject-winlog.logon.id-5379", _sec(5379, _SUBJ), "winlog.logon.id", "0x3e7")]
_ACTED = {**_SUBJ, "TargetUserName": "bob", "User": "EXAMPLE\\bob"}
ROWS += [(f"no-user-{f}-{eid}", _sec(eid, _ACTED), f, None) for eid in (5058, 5059, 5061)
         for f in ("user.name", "user.domain", "user.id", "user.effective.name")]  # fmt: skip
ROWS += [
    ("no-effective-generic", _gen({"SubjectUserName": "bob"}), "user.effective.name", None),
    ("no-effective-unrowed-security", _sec(4662, _SUBJ), "user.effective.name", None),
    ("no-effective-sysmon-1", _sysmon(1, {"SubjectUserName": "bob"}), "user.effective.name",
     None),
    # holds on the code before this change: the ids whose rows name it keep it
    ("effective-name-4648", _sec(4648, {"TargetUserName": "bob"}), "user.effective.name",
     "bob"),
]  # fmt: skip

# every source a Sysmon id without rows of its own reads (its channel's `*` rows
# and the generic rows), once; no Sysmon event has a LogonType, and no generic
# row reads one
_BASE_DATA = {"QueryStatus": "0", "Details": "DWORD (0x00000001)", "User": "EXAMPLE\\alice",
              "SubjectUserName": "bob", "IpAddress": "192.0.2.7",
              "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami",
              "ParentImage": "C:\\Windows\\explorer.exe", "TargetFilename": "C:\\Temp\\a.txt",
              "ScriptBlockText": "Get-Date"}  # fmt: skip
# the fields those rows write from it, and the fields derived from those, as
# written before any Sysmon id had rows of its own
_BASE_ROWS = {"sysmon.dns.status": "ERROR_SUCCESS", "registry.data.type": "REG_DWORD",
              "registry.data.strings": ["1"], "user.name": "alice", "user.domain": "EXAMPLE",
              "source.ip": "192.0.2.7",
              "process.executable": "C:\\Windows\\System32\\cmd.exe",
              "process.command_line": "cmd.exe /c whoami",
              "process.parent.executable": "C:\\Windows\\explorer.exe",
              "file.path": "C:\\Temp\\a.txt", "script_block_text": "Get-Date"}  # fmt: skip
_BASE_DERIVED = {"process.name": "cmd.exe", "process.parent.name": "explorer.exe",
                 "process.args": ["cmd.exe", "/c", "whoami"], "process.args_count": 3,
                 "file.name": "a.txt", "file.directory": "C:\\Temp", "file.extension": "txt",
                 "related.user": ["alice"], "related.ip": ["192.0.2.7"]}  # fmt: skip
# a Sysmon id given rows of its own repeats each row it took before (a keyed id
# takes no wider row), but for the SubjectUserName row no Sysmon id keeps: each
# still writes its field from the same source
ROWS += [(f"sysmon-kept-{field}", _sysmon(1, _BASE_DATA), field, want)
         for field, want in _BASE_ROWS.items()]  # fmt: skip
ROWS += [(f"sysmon-13-kept-{field}", _sysmon(13, _BASE_DATA), field, want)
         for field, want in _BASE_ROWS.items()]  # fmt: skip
# and an id without rows of its own still takes them from the channel's `*` rows
ROWS += [(f"sysmon-3-kept-{field}", _sysmon(3, _BASE_DATA), field, want)
         for field, want in _BASE_ROWS.items()]  # fmt: skip

# Ids whose payload has a field a generic row reads, but in another sense
# (measured records): each id repeats every generic row except the one that
# misreads it, and maps its own fields. Every source a generic row reads, once:
_EVERY = {"User": "EXAMPLE\\alice", "SubjectUserName": "bob", "IpAddress": "192.0.2.7",
          "LogonType": "2", "Image": "C:\\Windows\\System32\\cmd.exe",
          "CommandLine": "cmd.exe /c whoami", "ParentImage": "C:\\Windows\\explorer.exe",
          "TargetFilename": "C:\\Temp\\a.txt", "ScriptBlockText": "Get-Date"}  # fmt: skip
_APPR = "Microsoft-Windows-AppReadiness"
_WMI = "Microsoft-Windows-WMI-Activity"
_SHELL = "Microsoft-Windows-Shell-Core"
_DEF = "Microsoft-Windows-Windows Defender"
_PERF = "Microsoft-Windows-Perflib"
_ACCOUNT = "S-1-5-21-1111111111-2222222222-3333333333-1001"
_EXPLICIT = {"NamespaceName": "//./root/CIMV2", "Query": "SELECT * FROM Win32_Process",
             "User": "S-1-5-32-544", "Processid": "1234", "Provider": "ExampleProvider",
             "queryid": "0", "PossibleCause": "Permanent"}  # fmt: skip
_SCAN = {"Product Name": "Microsoft Defender Antivirus", "Scan ID": "{0}",
         "Scan Type": "Antimalware", "Domain": "NT AUTHORITY", "User": "SYSTEM",
         "SID": "S-1-5-18"}  # fmt: skip
# (id, channel, provider, event id, payload, the sources no row of the id reads,
# the fields its own rows write, whether the payload is UserData's element)
OWN = [
    *[(f"appreadiness-{eid}", f"{_APPR}/Admin", _APPR, eid, {"User": _ACCOUNT}, ("User",),
       {}, False) for eid in (209, 211, 240, 241)],
    *[(f"appreadiness-{eid}", f"{_APPR}/Operational", _APPR, eid, {"User": "S-1-5-18"},
       ("User",), {}, False) for eid in (106, 107)],
    ("wmi-5859", f"{_WMI}/Operational", _WMI, 5859, _EXPLICIT, ("User",), {}, True),
    *[(f"shell-core-{eid}", f"{_SHELL}/Operational", _SHELL, eid,
       {"LogonType": "2100227", "TaskName": "Example"}, ("LogonType",), {}, False)
      for eid in (62170, 62171)],
    ("user-profile-67", "Microsoft-Windows-User Profile Service/Operational",
     "Microsoft-Windows-User Profiles Service", 67,
     {"LogonType": "Regular", "LocalPath": "C:\\Users\\alice", "ProfileType": "0"},
     ("LogonType",), {}, False),
    *[(f"defender-{eid}", f"{_DEF}/Operational", _DEF, eid, _SCAN, (), {}, False)
      for eid in (1000, 1001)],
    ("perflib-0", f"{_PERF}/Operational", _PERF, 0, {"CommandLine": "xx WmiApRpl", "Quiet": "0"},
     ("Image", "CommandLine", "ParentImage"), {}, False),
]  # fmt: skip


def _own_rec(rec, data, user_data):
    """`rec` with `data` as its payload: EventData, or UserData's element."""
    if user_data:
        rec["Event"]["EventData"] = None
        rec["Event"]["UserData"] = {"Operation_EssStarted": data}
    else:
        rec["Event"]["EventData"] = data
    return rec


def _own_want(data, dropped, new, user_data) -> dict:
    """What the generic rows write from the payload without the sources the
    id's rows don't read, with the id's own fields."""
    kept = {k: v for k, v in data.items() if k not in dropped}
    doc = normalize_event(_own_rec(_gen(None), kept, user_data))
    return {**{f: v for f, v in doc.items() if f not in HEADER | CONSTANT | RAW}, **new}


OWN_CASES = [(name, _own_rec(_rec(eid, channel, provider, None), {**_EVERY, **data}, ud),
               _own_want({**_EVERY, **data}, dropped, new, ud))
              for name, channel, provider, eid, data, dropped, new, ud in OWN]  # fmt: skip
ROWS += [(f"{name}-{field}", rec, field, want)
         for name, rec, want in OWN_CASES for field, want in want.items()]  # fmt: skip
# none of them names the account a process ran as or whose credentials were
# used: no user.effective.* (only 4688's and 4648's rows write it)
ROWS += [(f"{name}-no-{field}", rec, field, None) for name, rec, _ in OWN_CASES
         for field in ("user.effective.name", "user.effective.domain", "user.effective.id")
         ]  # fmt: skip

# the NULL SID is a SID as written, kept by every row that reads a SID: only "-"
# is no value (one id from each such row)
ROWS += [(f"null-sid-{field}-{eid}", _rec(eid, "Security", provider, {source: "S-1-0-0"}),
          field, "S-1-0-0") for eid, provider, source, field in (
    (4688, AUD, "TargetUserSid", "user.effective.id"),
    (4611, AUD, "SubjectUserSid", "user.id"),
    (4648, AUD, "SubjectUserSid", "user.id"),
    (4781, AUD, "SubjectUserSid", "user.id"),
    (4625, AUD, "TargetUserSid", "user.id"),
    (4771, AUD, "TargetSid", "user.id"),
    (1102, "Microsoft-Windows-Eventlog", "SubjectUserSid", "user.id"),
    (4720, AUD, "TargetSid", "user.target.id"),
    (4798, AUD, "TargetSid", "user.target.id"),
    (4727, AUD, "TargetSid", "group.id"),
    (4764, AUD, "TargetSid", "group.id"),
    (4728, AUD, "MemberSid", "user.target.id"),
    (4762, AUD, "MemberSid", "user.target.id"),
    (4728, AUD, "TargetSid", "user.target.group.id"),
    (4762, AUD, "TargetSid", "user.target.group.id"),
)]  # fmt: skip

# Security ids whose only rows of their own are message token rows (4826, 5058,
# 5059, 5061), or their logon type row (4626, 4627), repeat each row they took
# before: the channel's `*` row and the generic rows, each writing its field from
# the same source, but for the SubjectUserName row no id keeps, and the user rows
# only 4626, 4627 and 4826 keep (4800 has no rows of its own)
_SEC_KEPT = {"winlog.logon.id": "0x3e7", "source.ip": "192.0.2.7",
             "process.executable": "C:\\Windows\\System32\\cmd.exe",
             "process.command_line": "cmd.exe /c whoami",
             "process.parent.executable": "C:\\Windows\\explorer.exe",
             "file.path": "C:\\Temp\\a.txt", "script_block_text": "Get-Date"}  # fmt: skip
_SEC_USER = {"user.name": "alice", "user.domain": "EXAMPLE"}
_SEC_IDS = (4626, 4627, 4826, 5058, 5059, 5061, 4800)
ROWS += [(f"security-{eid}-kept-{field}", _sec(eid, {**_EVERY, "SubjectLogonId": "0x3e7"}),
          field, want) for eid in _SEC_IDS
         for field, want in {**_SEC_KEPT,
                             **(_SEC_USER if eid in (4626, 4627, 4826, 4800) else {})}.items()
         ]  # fmt: skip
# of them only 4626 and 4627, whose Microsoft pages give the LogonType field,
# write a logon type
ROWS += [(f"security-{eid}-logon-type", _sec(eid, _EVERY), "winlog.logon.type",
          "Interactive" if eid in (4626, 4627) else None) for eid in _SEC_IDS]  # fmt: skip
IDS = [r[0] for r in ROWS]


@pytest.mark.parametrize("rec, field, want", [r[1:] for r in ROWS], ids=IDS)
def test_the_ecs_field(rec, field, want):
    assert normalize_event(rec).get(field) == want


# every task the Security-Auditing table holds (the provider manifest's 61): a
# Security record with that Task gives the row's name as its task and action;
# Task 0 and a number no row holds give neither
_SEC_TASK_TSV = (SRC / "evtx_const_security_tasks.tsv").read_text().splitlines()
_SEC_TASK_ROWS = [line.split("\t")[:2] for line in _SEC_TASK_TSV[1:] if line]


def test_the_security_task_table_holds_the_manifests_tasks():
    assert len(_SEC_TASK_ROWS) == 61
    assert len({code for code, _ in _SEC_TASK_ROWS}) == 61


@pytest.mark.parametrize(
    "task, want", [*_SEC_TASK_ROWS, ("0", None), ("12293", None)],
    ids=[*(code for code, _ in _SEC_TASK_ROWS), "task-0", "unknown-12293"],
)  # fmt: skip
def test_a_security_task_gives_its_name(task, want):
    out = normalize_event(_sys(_sec(4624, {}), Task=task))
    assert (out.get("winlog.task"), out.get("event.action")) == (want, want)


# a record's LogonType stays in its event data as written, whether or not a row
# names it
@pytest.mark.parametrize(
    "rec",
    [_sec(4624, {"LogonType": "3"}), _sec(4800, {"LogonType": "3"}), _gen({"LogonType": "3"})],
    ids=["4624", "4800", "generic"],
)
def test_a_logon_type_stays_as_written_in_the_event_data(rec):
    assert normalize_event(rec)["winlog.event_data"]["LogonType"] == "3"


def test_a_script_blocks_raw_text_stays_as_stored():
    doc = normalize_event(_rec(4104, PS_CH, PS, {**_SB, "ScriptBlockText": _SBT}))
    assert doc["winlog.event_data"]["ScriptBlockText"] == _SBT


# the Sysmon ids with rows of their own write every field they wrote before,
# with the same value, and no other from a record their new rows don't read
@pytest.mark.parametrize("eid", [1, 3, 13])
def test_a_sysmon_id_given_rows_writes_what_it_wrote_before(eid):
    doc = normalize_event(_sysmon(eid, _BASE_DATA))
    got = {
        f: v
        for f, v in doc.items()
        if f not in HEADER | CONSTANT | RAW | {"event.category", "event.type"}
    }
    assert got == {**_BASE_ROWS, **_BASE_DERIVED}


# an id given rows of its own writes what the generic rows wrote, but for the
# fields the misread source gave, and its own fields: nothing else
@pytest.mark.parametrize("rec, want", [c[1:] for c in OWN_CASES], ids=[c[0] for c in OWN_CASES])
def test_an_id_given_rows_drops_only_the_misread_field(rec, want):
    doc = normalize_event(rec)
    assert {f: v for f, v in doc.items() if f not in HEADER | CONSTANT | RAW} == want


# Windows PowerShell 400, 403 and 600 name no <Data> item (measured), so no
# generic row, each of which reads a named field, wrote any field from them:
# their own rows are all they write
_HOSTED = {"process.title": "ConsoleHost", "powershell.process.executable_version": "5.1",
           "event.category": ["process"]}  # fmt: skip


@pytest.mark.parametrize("eid, first, want", [
    (400, "Available", {**_HOSTED, "event.type": ["start"]}),
    (403, "Stopped", {**_HOSTED, "event.type": ["end"]}),
    (600, "Registry", {**_HOSTED, "powershell.provider.name": "Registry", "event.type": ["info"]}),
])  # fmt: skip
def test_a_windows_powershell_id_given_rows_writes_only_them(eid, first, want):
    doc = normalize_event(_rec(eid, WPS_CH, WPS, {"Data": [first, "None", _HOST], "Binary": "00"}))
    assert {f: v for f, v in doc.items() if f not in HEADER | CONSTANT | RAW} == want


# a command line line naming the command line's own key, or a known key its
# event's block doesn't carry, stays in the command line: only the keys the
# block writes after it end it
_PLANTS = [(eid, head, key) for eid, head, keys in (
    (400, _ENGINE, ["HostApplication", "NewProviderState", "ProviderName"]),
    (403, _ENGINE, ["HostApplication", "NewProviderState", "ProviderName"]),
    (600, _PROVIDER, ["HostApplication", "NewEngineState", "PreviousEngineState"]),
) for key in keys]  # fmt: skip


@pytest.mark.parametrize(("eid", "head", "key"), _PLANTS,
                         ids=[f"{e}-{k}" for e, _, k in _PLANTS])  # fmt: skip
def test_a_planted_key_line_stays_in_the_command_line(eid, head, key):
    app = f'powershell.exe -c "x\r\n\t{key}=planted\r\n\ty z"'
    doc = normalize_event(_wps(eid, _details(head, app=app)))
    script = f"x\n\t{key}=planted\n\ty z"
    assert (doc.get("process.command_line"), doc.get("process.args")) == (
        f'powershell.exe -c "{script}"',
        ["powershell.exe", "-c", script],
    )


# a command line is the record's writer's text: a 30 KB line of a letter and
# spaces with no "=" costs the detail rows linear time, not quadratic
def test_a_long_key_like_command_line_line_normalizes_in_linear_time():
    app = "powershell.exe -c x\r\nA" + " " * 30000 + "!"
    record = _wps(400, _details(_ENGINE, app=app))
    start = time.perf_counter()
    doc = normalize_event(record)
    assert time.perf_counter() - start < 0.5
    assert doc["powershell.engine.version"] == "5.1.19041.1"


_W800_COMMON = {
    "process.title": "ConsoleHost",
    "powershell.process.executable_version": "5.1.19041.1",
    "process.entity_id": _HID,
    "powershell.engine.version": "5.1.19041.1",
    "powershell.runspace_id": _RID,
    "powershell.pipeline_id": "1",
    "process.command_line": 'powershell.exe -NoProfile -Command "Get-Date"',
    "process.args": ["powershell.exe", "-NoProfile", "-Command", "Get-Date"],
    "process.args_count": 4,
    "event.category": ["process"],
    "event.type": ["info"],
    "event.sequence": 33,
    "user.name": "user",
    "user.domain": "EXAMPLE",
    "related.user": ["user"],
    "powershell.sequence": 1,
    "powershell.total": 1,
    "powershell.command.value": "Get-Date",
    "powershell.command.invocation_details": [
        {"type": "CommandInvocation", "related_command": "Get-Date", "value": '"Get-Date"'}
    ],
}


# the fields of 4103 in a remote session: each ContextInfo line's, the split
# User and Connected User, the script's file and the Payload's lines; nothing else
def test_a_powershell_4103_record_writes_each_field():
    doc = normalize_event(_P4103_REMOTE)
    want = {**_P4103_WANT, **_P4103_REMOTE_WANT, "file.directory": "C:\\example",
            "file.extension": "ps1", "event.category": ["process"], "event.type": ["info"],
            "process.args": ["powershell.exe", "-NoProfile", "-Command", "Get-Item C:\\example"],
            "process.args_count": 4}  # fmt: skip
    assert {f: v for f, v in doc.items() if f not in HEADER | CONSTANT | RAW} == want


# its context block's host and engine lines, as 400/403/600's detail block gives
# them (the same keys; reasoned, as no 800 output was matched), and nothing else
def test_a_windows_powershell_800_context_block_writes_each_line_once():
    doc = normalize_event(_w800())
    assert {f: v for f, v in doc.items() if f not in HEADER | CONSTANT | RAW} == _W800_COMMON


# the pipeline's command line, after PipelineId, can span lines; nothing in it
# is read as a key, whatever key a line names
_PLANTED_COMMAND = ("x\r\n\tPipelineId=9\r\n\tEngineVersion=9.9\r\n\tRunspaceId=r-fake\r\n"
                    "\tHostApplication=evil\r\n\tHostName=evil\r\n\tCommandLine=y")  # fmt: skip


def test_a_windows_powershell_800_command_text_names_no_key():
    doc = normalize_event(_w800(command=_PLANTED_COMMAND))
    want = {**_W800_COMMON, "powershell.command.value": _PLANTED_COMMAND.replace("\r\n", "\n")}
    assert {f: v for f, v in doc.items() if f not in HEADER | CONSTANT | RAW} == want


# key lines inside the host's command line are its own: they end nothing and
# supply no field, whatever keys they name
_PLANTED_APPS = {
    "all-keys": 'powershell.exe -Command "<#\r\n\tEngineVersion=9.9\r\n\tRunspaceId=r-fake\r\n'
                '\tPipelineId=9\r\n\tScriptName=s\r\n\tCommandLine=c\r\n#> Get-Date"',
    "pipeline-and-command-line": 'powershell.exe -Command "<#\r\n\tPipelineId=9\r\n'
                                 '\tCommandLine=c\r\n#> Get-Date"',
}  # fmt: skip


@pytest.mark.parametrize("app", _PLANTED_APPS.values(), ids=_PLANTED_APPS.keys())
def test_a_windows_powershell_800_host_command_line_names_no_key(app):
    doc = normalize_event(_w800(app=app))
    line = app.replace("\r\n", "\n")
    want = {**_W800_COMMON, "process.command_line": line,
            "process.args": ["powershell.exe", "-Command", line.split('"', 1)[1][:-1]],
            "process.args_count": 3}  # fmt: skip
    assert {f: v for f, v in doc.items() if f not in HEADER | CONSTANT | RAW} == want


# records captured on our own test machine (Windows PowerShell 5.1): their
# items as written; the 800's machine, account and folder names are replaced
_CAPTURED_COMMAND = (
    "powershell.exe -ExecutionPolicy Restricted -Command Write-Host 'Final result: 1';"
)
_CAPTURED_HOST = ("\r\n\r\n\tHostName=ConsoleHost\r\n\tHostVersion=5.1.26100.9444\r\n"
                  "\tHostId=6f7cddc2-70fb-4f11-b7b7-e19023f8b156\r\n"
                  f"\tHostApplication={_CAPTURED_COMMAND}\r\n")  # fmt: skip
_CAPTURED_END = ("\tPipelineId=\r\n\tCommandName=\r\n\tCommandType=\r\n\tScriptName=\r\n"
                 "\tCommandPath=\r\n\tCommandLine=")  # fmt: skip
_CAPTURED = {
    600: ["Registry", "Started", "\tProviderName=Registry\r\n\tNewProviderState=Started\r\n"
          "\r\n\tSequenceNumber=1" + _CAPTURED_HOST + "\tEngineVersion=\r\n\tRunspaceId=\r\n"
          + _CAPTURED_END],
    400: ["Available", "None", "\tNewEngineState=Available\r\n\tPreviousEngineState=None\r\n"
          "\r\n\tSequenceNumber=13" + _CAPTURED_HOST + "\tEngineVersion=5.1.26100.9444\r\n"
          "\tRunspaceId=2087e40d-3a34-40b0-af59-933a67fb429e\r\n" + _CAPTURED_END],
    800: ["Get-Item -LiteralPath C:\\example | Out-Null\r\n",
          "\tDetailSequence=1\r\n\tDetailTotal=1\r\n\r\n\tSequenceNumber=15\r\n\r\n"
          "\tUserId=EXAMPLE\\user\r\n\tHostName=ConsoleHost\r\n\tHostVersion=5.1.26100.9444\r\n"
          "\tHostId=845ccbbd-c280-47e5-9905-8c7896289e89\r\n\tHostApplication=C:\\WINDOWS\\"
          "System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive"
          " -ExecutionPolicy Bypass -File C:\\example\\gen\\big.ps1\r\n"
          "\tEngineVersion=5.1.26100.9444\r\n\tRunspaceId=507c62ce-33c4-4ba3-b5a9-925dd48a61bd\r\n"
          "\tPipelineId=1\r\n\tScriptName=C:\\example\\gen\\big.ps1\r\n"
          "\tCommandLine=Get-Item -LiteralPath C:\\example | Out-Null\r\n",
          "CommandInvocation(Get-Item): \"Get-Item\"\r\nParameterBinding(Get-Item): "
          "name=\"LiteralPath\"; value=\"C:\\example\"\r\nCommandInvocation(Out-Null): "
          "\"Out-Null\"\r\n"],
}  # fmt: skip
_CAPTURED_ARGS = ["powershell.exe", "-ExecutionPolicy", "Restricted", "-Command", "Write-Host",
                  "'Final", "result:", "1';"]  # fmt: skip
_CAPTURED_HOSTED = {"process.title": "ConsoleHost",
                    "powershell.process.executable_version": "5.1.26100.9444",
                    "process.entity_id": "6f7cddc2-70fb-4f11-b7b7-e19023f8b156",
                    "process.command_line": _CAPTURED_COMMAND, "process.args": _CAPTURED_ARGS,
                    "process.args_count": 8}  # fmt: skip
_APP_800 = ("C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile "
            "-NonInteractive -ExecutionPolicy Bypass -File C:\\example\\gen\\big.ps1")  # fmt: skip


_PROCESS = {"event.category": ["process"]}


@pytest.mark.parametrize("eid, want", [
    (600, {**_CAPTURED_HOSTED, "powershell.provider.name": "Registry",
           "powershell.provider.new_state": "Started", **_PROCESS, "event.type": ["info"],
           "event.sequence": 1}),
    (400, {**_CAPTURED_HOSTED, "powershell.engine.new_state": "Available",
           "powershell.engine.previous_state": "None",
           "powershell.engine.version": "5.1.26100.9444",
           "powershell.runspace_id": "2087e40d-3a34-40b0-af59-933a67fb429e",
           **_PROCESS, "event.type": ["start"], "event.sequence": 13}),
    (800, {"process.title": "ConsoleHost",
           "powershell.process.executable_version": "5.1.26100.9444",
           "process.entity_id": "845ccbbd-c280-47e5-9905-8c7896289e89",
           "process.command_line": _APP_800, "process.args": _APP_800.split(),
           "process.args_count": 7, "powershell.engine.version": "5.1.26100.9444",
           "powershell.runspace_id": "507c62ce-33c4-4ba3-b5a9-925dd48a61bd",
           "powershell.pipeline_id": "1", **_PROCESS, "event.type": ["info"],
           "event.sequence": 15, "user.name": "user", "user.domain": "EXAMPLE",
           "related.user": ["user"], "file.path": "C:\\example\\gen\\big.ps1",
           "file.name": "big.ps1", "file.directory": "C:\\example\\gen", "file.extension": "ps1",
           "powershell.sequence": 1, "powershell.total": 1,
           "powershell.command.value": "Get-Item -LiteralPath C:\\example | Out-Null",
           "powershell.command.invocation_details": [
               {"type": "CommandInvocation", "related_command": "Get-Item",
                "value": '"Get-Item"'},
               {"type": "ParameterBinding", "related_command": "Get-Item",
                "name": '"LiteralPath"', "value": '"C:\\example"'},
               {"type": "CommandInvocation", "related_command": "Out-Null",
                "value": '"Out-Null"'}]}),
], ids=["600", "400", "800"])  # fmt: skip
def test_a_captured_windows_powershell_record_writes_each_field(eid, want):
    doc = normalize_event(_rec(eid, WPS_CH, WPS, {"Data": _CAPTURED[eid]}))
    assert {f: v for f, v in doc.items() if f not in HEADER | CONSTANT | RAW} == want


# a detail block that doesn't end with its eight lines (a key missing, repeated
# or out of order) splits nothing: the command line is the rest of the block,
# and the engine version, runspace ID and pipeline ID are not written
_NOT_ENDING = {
    # the block lacks PipelineId, and the command line holds a PipelineId line
    "missing-key-and-planted-line": (600, _details(
        _PROVIDER, app='powershell.exe -c "x\r\n\tPipelineId=9"', pipeline="7",
    ).replace("\tPipelineId=7\r\n", "", 1)),
    # the block's end names RunspaceId twice (in CommandType's place)
    "repeated-key": (400, _details(_ENGINE, app="powershell.exe -c x").replace(
        "\tCommandType=\r\n", "\tRunspaceId=r-fake\r\n", 1)),
}  # fmt: skip


@pytest.mark.parametrize("eid, block", _NOT_ENDING.values(), ids=_NOT_ENDING.keys())
def test_a_detail_block_not_ending_in_its_eight_lines_splits_nothing(eid, block):
    doc = normalize_event(_wps(eid, block))
    rest = block.replace("\r\n", "\n").rstrip().split("HostApplication=", 1)[1].strip()
    assert (doc.get("process.command_line"), doc.get("powershell.engine.version"),
            doc.get("powershell.runspace_id"), doc.get("powershell.pipeline_id")) == (
        rest, None, None, None)  # fmt: skip


# a Security id's own row skips a nested value too: the record is kept, without
# that field, and the value stays raw in its event data
def test_a_nested_value_on_a_security_keyed_row_is_skipped_and_kept_raw():
    doc = normalize_event(_sec(4624, {"TargetUserName": {"Inner": "x"}, "IpPort": "445"}))
    raw = doc["winlog.event_data"].get("TargetUserName")
    assert ("user.name" in doc, doc.get("source.port"), raw) == (False, 445, {"Inner": "x"})


# 800's block is read in linear time too: 30 KB of key lines in each command line
def test_a_long_800_context_block_normalizes_in_linear_time():
    many = "\r\n\tPipelineId=9\r\n\tCommandLine=c" * 1000
    record = _w800(app="powershell.exe -c x" + many, command="y" + many)
    start = time.perf_counter()
    doc = normalize_event(record)
    assert time.perf_counter() - start < 0.5
    assert doc["powershell.pipeline_id"] == "1"


# the host's command line in the context block can span lines too, as in 400
def test_a_windows_powershell_800_host_command_line_spans_lines():
    doc = normalize_event(_w800(app='powershell.exe -Command "a\r\n\tEngineVersion=2"'))
    assert (doc["process.command_line"], doc["powershell.engine.version"]) == (
        'powershell.exe -Command "a\n\tEngineVersion=2"',
        "5.1.19041.1",
    )


# a full detail block: each of its lines to its field, and the command line split
@pytest.mark.parametrize("record, want", [
    (_W400, {"powershell.engine.new_state": "Available",
             "powershell.engine.previous_state": "None", "event.type": ["start"]}),
    (_W600, {"powershell.provider.name": "Registry", "powershell.provider.new_state": "Started",
             "powershell.pipeline_id": "7", "event.type": ["info"]}),
], ids=["400", "600"])  # fmt: skip
def test_a_windows_powershell_detail_block_writes_each_line_once(record, want):
    doc = normalize_event(record)
    common = {
        "process.title": "ConsoleHost",
        "powershell.process.executable_version": "5.1.19041.1",
        "process.entity_id": _HID,
        "powershell.engine.version": "5.1.19041.1",
        "powershell.runspace_id": _RID,
        "process.command_line": 'powershell.exe -NoProfile -Command "Get-Date"',
        "process.args": ["powershell.exe", "-NoProfile", "-Command", "Get-Date"],
        "process.args_count": 4,
        "event.category": ["process"],
        "event.sequence": 13,
    }
    assert {f: v for f, v in doc.items() if f not in HEADER | CONSTANT | RAW} == {**common, **want}


# holds on the code before this change: an element child's scalar, non-empty values
# are in winlog.user_data and winlog.event_data; any other UserData only in the latter
@pytest.mark.parametrize(
    "rec, user_data, event_data",
    [(_ud({"Name": "x"}), {"Name": "x", "xml_name": "Op"}, {"Name": "x"}),
     (_ud("s"), None, {"Op": "s"}),
     (_ud({"Name": ""}), None, {"Name": ""})],
    ids=["element-child", "not-an-element", "empty-value"],
)  # fmt: skip
def test_where_a_user_data_payload_is_stored(rec, user_data, event_data):
    doc = normalize_event(rec)
    assert (doc.get("winlog.user_data"), doc.get("winlog.event_data")) == (user_data, event_data)


def _row_targets(system) -> set[str]:
    """The targets of the rows normalize takes for a record's channel, provider and id."""
    provider = system["Provider"]["#attributes"]["Name"]
    rows, _ = normalize._rows_for(system["Channel"], provider, system["EventID"])
    return {r[0] for r in rows}


def _owns(owner: set[str], field: str) -> bool:
    """Whether an owner names the field, a {n} target naming each index."""
    return field in owner or any(
        "{n}" in t and re.fullmatch(re.escape(t).replace(r"\{n\}", r"\d+"), field) for t in owner
    )


def _owner_faults(rec) -> dict[str, int]:
    """Each field the record's document holds that has no owner or more than one."""
    doc = normalize_event(rec)
    owners = (HEADER, DERIVED, CONSTANT, RAW, _row_targets(rec["Event"]["System"]))
    counts = {f: sum(_owns(o, f) for o in owners) for f in doc}
    return {f: n for f, n in counts.items() if n != 1}


@pytest.mark.parametrize("rec", [r[1] for r in ROWS], ids=IDS)
def test_every_field_has_one_owner(rec):
    assert _owner_faults(rec) == {}


def test_a_constant_field_is_no_table_rows_target():
    targets = {row[0] for rows in normalize._FIELDS.values() for row in rows}
    assert sorted(CONSTANT & targets) == []


def test_a_field_written_without_an_owner_is_a_fault(monkeypatch):
    derive = normalize._derive

    def planted(doc, *names):
        derive(doc, *names)
        doc["planted.field"] = "x"

    monkeypatch.setattr(normalize, "_derive", planted)
    assert _owner_faults(_sysmon(1, {"Image": "C:\\a.exe"})) == {"planted.field": 0}


def test_a_field_two_owners_write_is_a_fault(monkeypatch):
    rows_for = normalize._rows_for

    def planted(channel, provider, eid):
        rows, claimed = rows_for(channel, provider, eid)
        return rows + [("event.code", ["Image"], {""}, str)], claimed

    monkeypatch.setattr(normalize, "_rows_for", planted)
    assert _owner_faults(_sysmon(1, {"Image": "C:\\a.exe"})) == {"event.code": 2}


@pytest.mark.parametrize("rec", [r[1] for r in ROWS], ids=IDS)
def test_every_field_written_is_declared_with_its_type(rec):
    doc = normalize_event(rec)
    types = {f: _typed(f) for f in doc if f not in RAW}
    want = {f: TYPES.get(f, types[f] if _mapping(f) else "declared") for f in types}
    assert types == want


@pytest.mark.parametrize("field", [r[2] for r in ROWS], ids=IDS)
def test_the_field_is_declared_with_its_type(field):
    assert _typed(field) == TYPES.get(field, "keyword")


# an ip row keeps text that isn't an address as it is (normalize._clean_ip), so
# the field it writes leaves a malformed value out of the index, not the record
_IP_TARGETS = sorted({
    line.split("\t")[3] for line in (SRC / "evtx_fields.tsv").read_text().splitlines()[1:]
    if line and line.split("\t")[6] == "ip"
})  # fmt: skip


@pytest.mark.parametrize("field", _IP_TARGETS)
def test_an_ip_row_field_ignores_a_malformed_value(field):
    assert _mapping(field) == {"type": "ip", "ignore_malformed": True}


def test_a_record_with_a_destination_ip_that_is_no_address_keeps_it_as_text():
    doc = normalize_event(_sysmon(3, {"DestinationIp": "not-an-ip"}))
    assert doc.get("destination.ip") == "not-an-ip"


_ANSWERS = [{"type": "CNAME", "data": "a.example.test"}, {"type": "A", "data": "192.0.2.4"},
            {"type": "AAAA", "data": "2001:db8::4"}]  # fmt: skip
_DNS = {"dns.question.name": "dc01.example.test", "dns.answers": _ANSWERS}


def _flow(transport, src, sport, dst, dport, drop=()):
    """A connection's 5-tuple as ECS fields, less the fields named in `drop`."""
    flow = {"network.transport": transport, "source.ip": src, "source.port": sport,
            "destination.ip": dst, "destination.port": dport}  # fmt: skip
    return {k: v for k, v in flow.items() if k not in drop}


_V4 = ("1.2.3.4", 1122, "5.6.7.8", 3344)
_V4_BACK = ("5.6.7.8", 3344, "1.2.3.4", 1122)
_V6 = ("2001:470:e5bf:dead:4957:2174:e82c:4887", 63943, "2607:f8b0:400c:c03::1a", 25)

# The fields ECS derives from other ECS fields, each from the ECS page that
# defines it. (id, the document before the derivation, field, value)
DERIVE_ROWS = [
    ("parent-args", {"process.parent.command_line": "C:\\p.exe -x \"a b\""},
     "process.parent.args", ["C:\\p.exe", "-x", "a b"]),
    ("parent-args-count", {"process.parent.command_line": "C:\\p.exe -x \"a b\""},
     "process.parent.args_count", 3),
    # a registry path is the hive, then the key: the rest, a value's name kept
    # (a reference parser's form, Sysmon 12 and 13; ECS 8.17's wording drops it)
    ("registry-hive", {"registry.path": "HKLM\\Software\\Example"}, "registry.hive", "HKLM"),
    ("registry-key", {"registry.path": "HKLM\\Software\\Example"}, "registry.key",
     "Software\\Example"),
    ("registry-key-of-a-value", {"registry.path": "HKU\\S-1-5-18\\Run\\v", "registry.value": "v"},
     "registry.key", "S-1-5-18\\Run\\v"),
    # holds on the code before this change: a path that is only a hive names no key
    ("registry-key-hive-only", {"registry.path": "HKLM"}, "registry.key", None),
    # an application hive's path (\REGISTRY\A\...) has no abbreviated hive: it
    # keeps its path and value, with no hive and no key
    ("registry-key-app-hive", {"registry.path": "\\REGISTRY\\A\\{0f1e2d3c}\\Root\\k\\v",
                               "registry.value": "v"}, "registry.key", None),
    ("registry-hive-app-hive", {"registry.path": "\\REGISTRY\\A\\{0f1e2d3c}\\Root\\k\\v",
                                "registry.value": "v"}, "registry.hive", None),
    # holds on the code before this change: any other path that starts with a
    # backslash is split as before (an unmeasured form: it changes only after
    # its own reference-parser check)
    ("registry-key-native-path", {"registry.path": "\\REGISTRY\\MACHINE\\SOFTWARE\\Example"},
     "registry.key", "REGISTRY\\MACHINE\\SOFTWARE\\Example"),
    ("registry-hive-native-path", {"registry.path": "\\REGISTRY\\MACHINE\\SOFTWARE\\Example"},
     "registry.hive", None),
    # a connection's network layer is its addresses' IP version
    ("network-type-ipv4", {"network.transport": "tcp", "source.ip": "192.0.2.15",
                           "destination.ip": "198.51.100.10"}, "network.type", "ipv4"),
    ("network-type-ipv6", {"network.transport": "udp", "source.ip": "2001:db8::15"},
     "network.type", "ipv6"),
    # holds on the code before this change: an address alone is no connection
    ("network-type-no-connection", {"source.ip": "192.0.2.15"}, "network.type", None),
    # a connection's Community ID is the Community ID spec's v1 hash of its
    # 5-tuple, default seed, the same from either end: the values are the spec's
    # baseline tables and baseline_deflt.json
    ("community-id-tcp", _flow("tcp", *_V4), "network.community_id",
     "1:wCb3OG7yAFWelaUydu0D+125CLM="),
    ("community-id-tcp-back", _flow("tcp", *_V4_BACK), "network.community_id",
     "1:wCb3OG7yAFWelaUydu0D+125CLM="),
    ("community-id-udp", _flow("udp", *_V4), "network.community_id",
     "1:0Mu9InQx6z4ZiCZM/7HXi2WMhOg="),
    ("community-id-udp-back", _flow("udp", *_V4_BACK), "network.community_id",
     "1:0Mu9InQx6z4ZiCZM/7HXi2WMhOg="),
    ("community-id-sctp", _flow("sctp", *_V4), "network.community_id",
     "1:EKt4MsxuyaE6mL+hmrEkQ9csDD8="),
    ("community-id-udp-dns", _flow("udp", "192.168.1.52", 54585, "8.8.8.8", 53),
     "network.community_id", "1:d/FP5EW3wiY1vCndhwleRRKHowQ="),
    ("community-id-same-port", _flow("sctp", "192.168.170.56", 7, "192.168.170.8", 7),
     "network.community_id", "1:MP2EtRCAUIZvTw6MxJHLV7N7JDs="),
    ("community-id-tcp-ipv6", _flow("tcp", *_V6), "network.community_id",
     "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4="),
    ("community-id-tcp-ipv6-back", _flow("tcp", *_V6[2:], *_V6[:2]), "network.community_id",
     "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4="),
    # holds on the code before this change: no hash without the whole 5-tuple,
    # an address that isn't one, or a transport the spec hashes with ports
    ("community-id-no-transport", _flow("tcp", *_V4, drop={"network.transport"}),
     "network.community_id", None),
    ("community-id-no-port", _flow("tcp", *_V4, drop={"destination.port"}),
     "network.community_id", None),
    ("community-id-no-address", _flow("tcp", *_V4, drop={"source.ip"}),
     "network.community_id", None),
    ("community-id-not-an-address", _flow("tcp", "1.2.3.4", 1122, "not-an-ip", 3344),
     "network.community_id", None),
    ("community-id-icmp", _flow("icmp", "1.2.3.4", 8, "5.6.7.8", 0),
     "network.community_id", None),
    # a DNS question is the DNS application protocol
    ("network-protocol-dns", {"dns.question.name": "dc01.example.test"}, "network.protocol",
     "dns"),
    # the answers' IPs, in their order
    ("resolved-ip", dict(_DNS), "dns.resolved_ip", ["192.0.2.4", "2001:db8::4"]),
    ("related-ip-resolved", {**_DNS, "source.ip": "192.0.2.15"}, "related.ip",
     ["192.0.2.15", "192.0.2.4", "2001:db8::4"]),
    ("related-hosts", dict(_DNS), "related.hosts", ["dc01.example.test"]),
    # the connection's domains too: source, destination, then the DNS question
    ("related-hosts-domains", {"source.domain": "ws01.example.test",
                               "destination.domain": "dc02.example.test"}, "related.hosts",
     ["ws01.example.test", "dc02.example.test"]),
    ("related-hosts-all", {**_DNS, "source.domain": "ws01.example.test",
                           "destination.domain": "dc02.example.test"}, "related.hosts",
     ["ws01.example.test", "dc02.example.test", "dc01.example.test"]),
    # holds on the code before this change: no answer that is an IP gives none
    ("resolved-ip-none", {"dns.answers": _ANSWERS[:1]}, "dns.resolved_ip", None),
    ("related-ip-kept", {"source.ip": "192.0.2.15", "destination.ip": "198.51.100.10"},
     "related.ip", ["192.0.2.15", "198.51.100.10"]),
]  # fmt: skip
DERIVE_IDS = [r[0] for r in DERIVE_ROWS]


@pytest.mark.parametrize("doc, field, want", [r[1:] for r in DERIVE_ROWS], ids=DERIVE_IDS)
def test_the_derived_field(doc, field, want):
    doc = dict(doc)
    normalize._derive(doc)
    assert doc.get(field) == want


@pytest.mark.parametrize("doc", [r[1] for r in DERIVE_ROWS], ids=DERIVE_IDS)
def test_a_derivation_writes_only_derived_fields(doc):
    before = dict(doc)
    normalize._derive(doc)
    assert sorted(f for f in doc if f not in before and f not in DERIVED) == []


@pytest.mark.parametrize("field", sorted({r[2] for r in DERIVE_ROWS}))
def test_the_derived_field_is_declared_with_its_type(field):
    assert _typed(field) == TYPES.get(field, "keyword")


def _computed_event_data_names() -> set[str]:
    """The winlog.event_data names a table row writes that are none of its own
    sources: a value computed from the raw data, not the raw data."""
    return {
        target.removeprefix("winlog.event_data.")
        for rows in normalize._FIELDS.values()
        for target, sources, *_ in rows
        if target.startswith("winlog.event_data.")
        and target.removeprefix("winlog.event_data.") not in sources
    }


def test_a_computed_event_data_name_is_no_raw_data_name():
    raw = {s for rows in normalize._FIELDS.values() for _, sources, *_ in rows for s in sources}
    assert sorted(_computed_event_data_names() & raw) == []


def test_a_computed_event_data_field_is_kept_out_of_the_raw_catch_all():
    # the catch-all is for raw values (D1): a computed field has its own
    # mapping, the event-data rule's limit without its copy_to
    # mapping (a {n} name's fields, by the first index and a later one: a template)
    names = _computed_event_data_names()
    fields = {n.replace("{n}", i) for n in names for i in ("0", "12")}
    props = {f: _mapping(f"winlog.event_data.{f}") for f in sorted(fields)}
    want = {"type": "keyword", "ignore_above": 8191}
    assert ("NewUACList" in names, props) == (True, dict.fromkeys(props, want))


_COMPANION = {"type": "keyword", "ignore_above": 8191}


def test_a_sacl_companion_takes_its_own_narrow_template_first():
    first = [next(iter(e.values()))["path_match"] for e in TDYNAMIC[:2]]
    got = {f: _mapping(f"winlog.event_data.{f}") for f in
           ("NewSdSacl0Description", "NewSdSacl12Description", "OldSdSacl0Description",
            "OldSdSacl12Description")}  # fmt: skip
    assert (first, got) == (
        ["winlog.event_data.NewSdSacl*Description", "winlog.event_data.OldSdSacl*Description"],
        dict.fromkeys(got, _COMPANION),
    )


# holds on the code before this change: a raw name like a companion's stays in the catch-all
@pytest.mark.parametrize(
    "name", ["NewSdSomethingSacl0Description", "NewSdSacl0", "SdSacl0Description"]
)
def test_a_name_like_a_sacl_companion_stays_in_the_raw_catch_all(name):
    raw = next(e[RAW_RULE] for e in TDYNAMIC if RAW_RULE in e)
    assert _mapping(f"winlog.event_data.{name}", raw=True) == raw["mapping"]


def test_every_cite_the_fields_table_names_is_in_the_cites_file():
    lines = (SRC / "evtx_fields.tsv").read_text().splitlines()[1:]
    named = {c for line in lines if line for c in line.split("\t")[7].split()}
    cites = (SRC / "evtx_fields_cites.tsv").read_text().splitlines()
    cites = {line.split("\t")[0] for line in cites}
    assert sorted(named - cites) == []


def test_every_cite_a_generic_row_names_has_its_source_and_page():
    lines = (SRC / "evtx_fields.tsv").read_text().splitlines()[1:]
    cells = [line.split("\t") for line in lines if line]
    named = {c for r in cells if r[:3] == ["*", "*", "*"] for c in r[7].split()}
    rows = [line.split("\t") for line in (SRC / "evtx_fields_cites.tsv").read_text().splitlines()]
    full = {r[0] for r in rows if len(r) == 3 and r[1] and r[2].startswith("https://")}
    assert sorted(named - full) == []


CONSTANTS = ["levels", "opcodes", "keywords", "security_tasks", "modules",
             "logon_failure_status", "service_types", "samr_user_account",
             "dns_status", "ace_types", "ace_flags", "ace_rights", "sid_aliases",
             "kerberos_ticket_options", "kerberos_encryption_types", "kerberos_tgt_status",
             "kerberos_service_ticket_status", "kerberos_preauth_status",
             "ntlm_status", "msobjs", "logon_types", "sysmon_tasks", "powershell_tasks",
             "classic_powershell_tasks", "sysmon_actions", "sysmon_outcomes",
             "powershell_opcodes", "eventlog_tasks"]  # fmt: skip


def _lines(path) -> list[str]:
    """A table's lines, less blank ones and the comment lines before its header."""
    lines = [line for line in Path(path).read_text().splitlines() if line]
    return list(dropwhile(lambda line: line.startswith("#"), lines))


@pytest.mark.parametrize("name", CONSTANTS)
def test_a_constant_table_is_cited(name):
    path = SRC / f"evtx_const_{name}.tsv"
    cites = {
        line.split("\t")[0] for line in (SRC / "evtx_fields_cites.tsv").read_text().splitlines()
    }
    rows = [line.split("\t") for line in _lines(path)]
    bad = [r for r in rows[1:] if len(r) != 3 or not r[2] or set(r[2].split()) - cites]
    assert (rows[0], bad, len(rows) > 1) == (["code", "text", "cite"], [], True)


# the cites no row may name: the EvtxECmd map is no Microsoft or ECS page, and a
# constant never comes from Winlogbeat's tables
NOT_A_SOURCE = {"ECM"}
NOT_A_CONSTANT_SOURCE = NOT_A_SOURCE | {"WLB"}


def _bad_cites(rows, banned) -> list[list[str]]:
    """The rows whose last cell names a banned cite."""
    return [r for r in rows if set(r[-1].split()) & banned]


def _tsv(name) -> list[list[str]]:
    return [line.split("\t") for line in _lines(SRC / name)[1:]]


def test_no_row_cites_the_evtxecmd_map():
    cites = {r[0] for r in _tsv("evtx_fields_cites.tsv")}
    assert (_bad_cites(_tsv("evtx_fields.tsv"), NOT_A_SOURCE), cites & NOT_A_SOURCE) == ([], set())


def test_no_const_row_cites_evtxecmd_or_winlogbeat():
    rows = [r for r in _tsv("evtx_fields.tsv") if r[6] == "const"]
    assert _bad_cites(rows, NOT_A_CONSTANT_SOURCE) == []


@pytest.mark.parametrize("name", CONSTANTS)
def test_a_constant_table_cites_no_evtxecmd_or_winlogbeat(name):
    assert _bad_cites(_tsv(f"evtx_const_{name}.tsv"), NOT_A_CONSTANT_SOURCE) == []


# RFC 4120 section 7.5.9's error codes, each with its name there
RFC4120 = ("https://www.rfc-editor.org/rfc/rfc4120", dict(zip(*[iter("""
    0x0 KDC_ERR_NONE 0x1 KDC_ERR_NAME_EXP 0x2 KDC_ERR_SERVICE_EXP
    0x3 KDC_ERR_BAD_PVNO 0x4 KDC_ERR_C_OLD_MAST_KVNO 0x5 KDC_ERR_S_OLD_MAST_KVNO
    0x6 KDC_ERR_C_PRINCIPAL_UNKNOWN 0x7 KDC_ERR_S_PRINCIPAL_UNKNOWN
    0x8 KDC_ERR_PRINCIPAL_NOT_UNIQUE
    0x9 KDC_ERR_NULL_KEY 0xA KDC_ERR_CANNOT_POSTDATE 0xB KDC_ERR_NEVER_VALID
    0xC KDC_ERR_POLICY 0xD KDC_ERR_BADOPTION 0xE KDC_ERR_ETYPE_NOSUPP
    0xF KDC_ERR_SUMTYPE_NOSUPP 0x10 KDC_ERR_PADATA_TYPE_NOSUPP 0x11 KDC_ERR_TRTYPE_NOSUPP
    0x12 KDC_ERR_CLIENT_REVOKED 0x13 KDC_ERR_SERVICE_REVOKED 0x14 KDC_ERR_TGT_REVOKED
    0x15 KDC_ERR_CLIENT_NOTYET 0x16 KDC_ERR_SERVICE_NOTYET 0x17 KDC_ERR_KEY_EXPIRED
    0x18 KDC_ERR_PREAUTH_FAILED 0x19 KDC_ERR_PREAUTH_REQUIRED 0x1A KDC_ERR_SERVER_NOMATCH
    0x1B KDC_ERR_MUST_USE_USER2USER 0x1C KDC_ERR_PATH_NOT_ACCEPTED 0x1D KDC_ERR_SVC_UNAVAILABLE
    0x1F KRB_AP_ERR_BAD_INTEGRITY 0x20 KRB_AP_ERR_TKT_EXPIRED 0x21 KRB_AP_ERR_TKT_NYV
    0x22 KRB_AP_ERR_REPEAT 0x23 KRB_AP_ERR_NOT_US 0x24 KRB_AP_ERR_BADMATCH
    0x25 KRB_AP_ERR_SKEW 0x26 KRB_AP_ERR_BADADDR 0x27 KRB_AP_ERR_BADVERSION
    0x28 KRB_AP_ERR_MSG_TYPE 0x29 KRB_AP_ERR_MODIFIED 0x2A KRB_AP_ERR_BADORDER
    0x2C KRB_AP_ERR_BADKEYVER 0x2D KRB_AP_ERR_NOKEY 0x2E KRB_AP_ERR_MUT_FAIL
    0x2F KRB_AP_ERR_BADDIRECTION 0x30 KRB_AP_ERR_METHOD 0x31 KRB_AP_ERR_BADSEQ
    0x32 KRB_AP_ERR_INAPP_CKSUM 0x33 KRB_AP_PATH_NOT_ACCEPTED 0x34 KRB_ERR_RESPONSE_TOO_BIG
    0x3C KRB_ERR_GENERIC 0x3D KRB_ERR_FIELD_TOOLONG 0x3E KDC_ERROR_CLIENT_NOT_TRUSTED
    0x3F KDC_ERROR_KDC_NOT_TRUSTED 0x40 KDC_ERROR_INVALID_SIG 0x41 KDC_ERR_KEY_TOO_WEAK
    0x42 KDC_ERR_CERTIFICATE_MISMATCH 0x43 KRB_AP_ERR_NO_TGT 0x44 KDC_ERR_WRONG_REALM
    0x45 KRB_AP_ERR_USER_TO_USER_REQUIRED 0x46 KDC_ERR_CANT_VERIFY_CERTIFICATE
    0x47 KDC_ERR_INVALID_CERTIFICATE 0x48 KDC_ERR_REVOKED_CERTIFICATE
    0x49 KDC_ERR_REVOCATION_STATUS_UNKNOWN 0x4A KDC_ERR_REVOCATION_STATUS_UNAVAILABLE
    0x4B KDC_ERR_CLIENT_NAME_MISMATCH 0x4C KDC_ERR_KDC_NAME_MISMATCH
""".split())] * 2)))  # fmt: skip

# the codes whose name or presence on 4768's and 4769's pages differs from RFC 4120:
# there the RFC is the source; every other row keeps its page's name and cite
RFC_OVER_PAGE = {
    "kerberos_tgt_status": ("MSL4768", {"0xE", "0x11", "0x3E", "0x3F", "0x40", "0x42",
                                        "0x1B", "0x1C", "0x45", "0x46", "0x47", "0x48",
                                        "0x49", "0x4A", "0x4B", "0x4C"}),
    "kerberos_service_ticket_status": ("MSL4769", {"0xE", "0x11", "0x3E", "0x3F", "0x40",
                                                   "0x42", "0x1C", "0x1D", "0x45", "0x46",
                                                   "0x47", "0x48", "0x49", "0x4A", "0x4B",
                                                   "0x4C"}),
    "kerberos_preauth_status": ("MSL4771", set()),
}  # fmt: skip


@pytest.mark.parametrize("name", sorted(RFC_OVER_PAGE))
def test_a_kerberos_status_table_names_rfc_4120s_codes(name):
    page, from_rfc = RFC_OVER_PAGE[name]
    url, codes = RFC4120
    want = {c: (t, "RFC4120" if c in from_rfc else page) for c, t in codes.items()}
    got = {c: (t, cite) for c, t, cite in _tsv(f"evtx_const_{name}.tsv")}
    cites = {r[0]: r[1:] for r in _tsv("evtx_fields_cites.tsv")} if from_rfc else {}
    assert (got, cites.get("RFC4120")) == (want, ["IETF", url] if from_rfc else None)


# Microsoft's 4624 page, "Logon types and descriptions": each code and its Logon Title
LOGON_TYPES = {"0": "System", "2": "Interactive", "3": "Network", "4": "Batch",
               "5": "Service", "7": "Unlock", "8": "NetworkCleartext", "9": "NewCredentials",
               "10": "RemoteInteractive", "11": "CachedInteractive",
               "12": "CachedRemoteInteractive", "13": "CachedUnlock"}  # fmt: skip


def test_the_logon_type_table_is_microsofts_4624_table():
    got = {c: (t, cite) for c, t, cite in _tsv("evtx_const_logon_types.tsv")}
    assert got == {c: (t, "MSL4624") for c, t in LOGON_TYPES.items()}


# the one logon type row: the Security ids whose Microsoft pages give a LogonType
# field with the 4624 table's codes, each page cited
def test_only_the_security_ids_microsoft_documents_name_a_logon_type():
    rows = [r for r in _tsv("evtx_fields.tsv") if r[3] == "winlog.logon.type"]
    ids = ["4624", "4625", "4626", "4627", "4634"]
    row = ["Security", AUD, ",".join(ids), "winlog.logon.type", "LogonType", "-"]
    assert rows == [[*row, "named:logon_types", " ".join(f"MSL{i}" for i in ids)]]


def test_the_kerberos_status_tables_give_a_code_one_name():
    tables = [{c: t for c, t, _ in _tsv(f"evtx_const_{n}.tsv")} for n in sorted(RFC_OVER_PAGE)]
    names = {c: {t[c] for t in tables if c in t} for c in set().union(*tables)}
    assert {c: n for c, n in names.items() if len(n) > 1} == {}


# Microsoft's FilterHashtable page lists each standard keyword bit by its enum
# name and decimal value; a row's text is the display string Windows shows
# (Event Viewer), measured, not the page's name
FILTERHASH = (
    "PS-FILTERHASH",
    "Microsoft Learn",
    "https://learn.microsoft.com/powershell/scripting/samples/"
    "creating-get-winevent-queries-with-filterhashtable?view=powershell-7.6"
    "#using-enumerated-values-in-a-hash-table",
)
KEYWORDS = {
    "ResponseTime": (281474976710656, "Response Time"),
    # WdiContext (562949953421312): no row, as Windows renders no name for it
    "WdiDiagnostic": (1125899906842624, "WDI Diag"),
    "Sqm": (2251799813685248, "SQM"),
    "AuditFailure": (4503599627370496, "Audit Failure"),
    "AuditSuccess": (9007199254740992, "Audit Success"),
    "CorrelationHint2": (18014398509481984, "Correlation Hint"),
    "EventLogClassic": (36028797018963968, "Classic"),
}


def test_each_keyword_bit_cites_the_page_that_lists_its_enum_name_and_value():
    key, source, url = FILTERHASH
    rows = {int(code, 0): (text, cite) for code, text, cite in _tsv("evtx_const_keywords.tsv")}
    cites = {r[0]: r[1:] for r in _tsv("evtx_fields_cites.tsv")}
    want = {value: (text, key) for value, text in KEYWORDS.values()}
    assert (rows, cites.get(key), normalize._KEYWORD_NAMES) == (
        want,
        [source, url],
        {value: text for value, text in KEYWORDS.values()},
    )


@pytest.mark.parametrize("cite", ["ECM", "WLB", "MSL4624 ECM"])
def test_a_banned_cite_is_found(cite):
    assert _bad_cites([["1", "x", cite]], NOT_A_CONSTANT_SOURCE) == [["1", "x", cite]]


@pytest.mark.parametrize("name", ["_KEYWORDS", "_LEVELS", "_OPCODES", "_TASKS",
                                  "_AUDIT_FAILURE", "_AUDIT_SUCCESS"])  # fmt: skip
def test_a_constant_lives_in_its_table_not_in_python(name):
    assert not hasattr(normalize, name)


@pytest.mark.parametrize(
    "text",
    ["code\ttext\n1\ta\n", "code\ttext\tcite\n", "code\ttext\tcite\n1\ta\n",
     "code\ttext\tcite\n1\ta\t\n", "code\ttext\tcite\n1\t\tX\n",
     "code\ttext\tcite\n1\ta\tX\n1\tb\tX\n", "code\ttext\tcite\nx\ta\tX\n"],
    ids=["header", "no-rows", "two-cells", "no-cite", "no-text", "code-repeated",
         "code-not-a-number"],
)  # fmt: skip
def test_a_constant_table_it_cannot_trust_raises(tmp_path, text):
    path = tmp_path / "evtx_const_t.tsv"
    path.write_text(text)
    with pytest.raises(ValueError):
        normalize.load_constant_table(path, normalize._code)


_ROW = "Security\tMicrosoft-Windows-Security-Auditing\t4697\tservice.type\tServiceType\t-\t{}\tX\n"
_HEAD = "channel\tprovider\tevent_id\ttarget\tsources\tskip\ttransform\tcite\n"


@pytest.mark.parametrize(
    "transform", ["code:service_types", "flags:samr_user_account", "tokens:msobjs"]
)
def test_a_row_names_a_constant_table(tmp_path, transform):
    path = tmp_path / "evtx_fields.tsv"
    path.write_text(_HEAD + _ROW.format(transform))
    assert list(normalize.load_fields_table(path)) == [("Security", AUD, 4697)]


# holds on the code before this change: a table that isn't there fails the load
@pytest.mark.parametrize(
    "transform", ["code:no_such_table", "flags:no_such_table", "code:", "tokens:no_such_table"]
)
def test_a_row_naming_no_constant_table_raises(tmp_path, transform):
    path = tmp_path / "evtx_fields.tsv"
    path.write_text(_HEAD + _ROW.format(transform))
    with pytest.raises(ValueError):
        normalize.load_fields_table(path)


def test_a_constant_table_keeps_its_file_order(tmp_path):
    path = tmp_path / "evtx_const_t.tsv"
    path.write_text("code\ttext\tcite\n0x2\tb\tX\n1\ta\tX\n")
    table = normalize.load_constant_table(path, normalize._code)
    assert list(table.items()) == [(2, "b"), (1, "a")]


# each ACE of a three-ACE SACL, and the string its numbered companion holds
_ACES = [
    ("(AU;CISA;KA;;;S-1-5-21-3457937927-2839227994-823803824-1104)",
     "SYSTEM_AUDIT_ACE_TYPE; CONTAINER_INHERIT_ACE | SUCCESSFUL_ACCESS_ACE_FLAG; "
     "KEY_ALL_ACCESS; ; ; S-1-5-21-3457937927-2839227994-823803824-1104"),
    ("(AU;SAFA;DCLCRPCRSDWDWO;;;WD)",
     "SYSTEM_AUDIT_ACE_TYPE; SUCCESSFUL_ACCESS_ACE_FLAG | FAILED_ACCESS_ACE_FLAG; "
     "ADS_RIGHT_DS_DELETE_CHILD | ADS_RIGHT_ACTRL_DS_LIST | ADS_RIGHT_DS_READ_PROP | "
     "ADS_RIGHT_DS_CONTROL_ACCESS | DELETE | WRITE_DAC | WRITE_OWNER; ; ; SDDL_EVERYONE"),
    ("(AU;FA;0x1200a9;;;SY)",
     "SYSTEM_AUDIT_ACE_TYPE; FAILED_ACCESS_ACE_FLAG; 0x1200a9; ; ; SDDL_LOCAL_SYSTEM"),
]  # fmt: skip


@pytest.mark.parametrize("side, other", [("NewSd", "OldSd"), ("OldSd", "NewSd")])
def test_each_sacl_companion_describes_the_ace_of_its_number(side, other):
    sacl = "S:ARAI" + "".join(ace for ace, _ in _ACES)
    doc = normalize_event(_sec(4907, {side: sacl, other: "S:AI"}))
    got = {k: v for k, v in doc.items() if "Sacl" in k}
    want = {
        f"winlog.event_data.{side}Sacl{i}Description": text for i, (_, text) in enumerate(_ACES)
    }
    assert got == want


# the ACE Strings page gives ZA the constant it gives XA: ZA's comes from
# [MS-DTYP] section 2.5.1.1 (Object Access Allowed Callback), by token
def test_za_and_xa_name_different_ace_types():
    types = normalize._ACE_TYPES
    assert (types["ZA"], types["XA"]) == (
        "ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE", "ACCESS_ALLOWED_CALLBACK_ACE_TYPE")  # fmt: skip


_N_TARGET = "winlog.event_data.NewSdSacl{n}Description"


def _n_row(channel="Security", provider=AUD, target=_N_TARGET, sources="NewSd", skip="-",
           cite="X") -> str:  # fmt: skip
    return f"{channel}\t{provider}\t4907\t{target}\t{sources}\t{skip}\tnone\t{cite}\n"


# holds on the code before this change: {n} is an index inside a target's last name
def test_a_target_may_hold_an_index(tmp_path):
    path = tmp_path / "evtx_fields.tsv"
    path.write_text(_HEAD + _n_row())
    assert [r[0] for r in normalize.load_fields_table(path)[("Security", AUD, 4907)]] == [
        _N_TARGET
    ]


@pytest.mark.parametrize(
    "cells",
    [{"channel": "Security{n}"}, {"provider": AUD + "{n}"}, {"sources": "NewSd{n}"},
     {"skip": "{n}"}, {"cite": "X{n}"}, {"target": "winlog.{n}.Description"},
     {"target": "winlog.event_data.{n}"}, {"target": "winlog.event_data.A{n}B{n}"},
     {"target": "winlog.event_data.A{n}.B"}],
    ids=["channel", "provider", "sources", "skip", "cite", "not-the-last-name", "the-whole-name",
         "twice", "then-a-name"],
)  # fmt: skip
def test_an_index_anywhere_else_raises(tmp_path, cells):
    path = tmp_path / "evtx_fields.tsv"
    path.write_text(_HEAD + _n_row(**cells))
    with pytest.raises(ValueError):
        normalize.load_fields_table(path)


# A Security field Windows stores as a %%N message token holds the token's
# text in place (msobjs.dll's message table, the parameter file the
# Security-Auditing provider names); the token as stored is in <Field>Raw
_NO, _NEVER, _NOT_SET = ("%%1843", "No"), ("%%1794", "<never>"), ("%%1793", "<value not set>")
MSOBJS = {
    4624: {"ElevatedToken": ("%%1842", "Yes"), "VirtualAccount": _NO,
           "ImpersonationLevel": ("%%1833", "Impersonation")},
    4625: {"FailureReason": ("%%2313", "Unknown user name or bad password.")},
    4688: {"TokenElevationType": ("%%1936", "TokenElevationTypeDefault (1)")},
    4720: {"AccountExpires": _NEVER, "PasswordLastSet": _NEVER, "LogonHours": ("%%1797", "All"),
           "UserAccountControl": ("%%2080", ["Account Disabled"]),
           **dict.fromkeys(["DisplayName", "HomeDirectory", "HomePath", "ProfilePath",
                            "ScriptPath", "UserParameters", "UserWorkstations"], _NOT_SET)},
    4738: {"UserAccountControl": ("%%2050", ["'Password Not Required' - Disabled"])},
    4826: {**dict.fromkeys(["AdvancedOptions", "RemoteEventLogging", "KernelDebug",
                            "TestSigning", "FlightSigning", "DisableIntegrityChecks",
                            "HypervisorDebug"], _NO),
           "ConfigAccessPolicy": ("%%1846", "Default"), "VsmLaunchType": ("%%1848", "Off"),
           "HypervisorLaunchType": ("%%1849", "Auto")},
    5058: {"KeyType": ("%%2499", "Machine key."),
           "Operation": ("%%2458", "Read persisted key from file.")},
    5059: {"KeyType": ("%%2500", "User key."),
           "Operation": ("%%2464", "Export of persistent cryptographic key.")},
    5061: {"KeyType": ("%%2499", "Machine key."), "Operation": ("%%2480", "Open Key.")},
    5379: {"ReadOperation": ("%%8100", "Enumerate Credentials")},
}  # fmt: skip
_MSOBJS_FIELDS = [(e, f) for e, fields in MSOBJS.items() for f in fields]
# the dll the table was read from: its path, file version and SHA-256
MSOBJS_DLL = ("C:\\Windows\\System32\\msobjs.dll", "10.0.26100.9278",
              "612f99cdd9c9e3a0c3b8104d2df390a9541c6be02c9533a0465bedbfc8492c00")  # fmt: skip


@pytest.mark.parametrize(("eid", "field"), _MSOBJS_FIELDS)
def test_a_message_token_field_holds_its_text_and_keeps_the_token_raw(eid, field):
    token, text = MSOBJS[eid][field]
    data = {field: token}
    doc = normalize_event(_sec(eid, data))
    assert (doc["winlog.event_data"][field], doc.get(f"winlog.event_data.{field}Raw"), data) == (
        text, token, {field: token})  # fmt: skip


def test_each_token_field_of_an_event_is_rewritten_at_once():
    data = {f: token for f, (token, _) in MSOBJS[4826].items()}
    doc = normalize_event(_sec(4826, data))
    raws = {f: doc.get(f"winlog.event_data.{f}Raw") for f in data}
    assert ({f: doc["winlog.event_data"][f] for f in data}, raws) == (
        {f: text for f, (_, text) in MSOBJS[4826].items()}, data)  # fmt: skip


# 4720 lists the account's set flags, one token a line (measured shape)
_UAC = "%%2080\r\n\t\t%%2082\r\n\t\t%%2084"


def test_a_value_of_several_tokens_holds_their_texts_in_order():
    doc = normalize_event(_sec(4720, {"UserAccountControl": _UAC}))
    assert (doc["winlog.event_data"]["UserAccountControl"],
            doc.get("winlog.event_data.UserAccountControlRaw")) == (
        ["Account Disabled", "'Password Not Required' - Enabled", "'Normal Account' - Enabled"],
        _UAC)  # fmt: skip


@pytest.mark.parametrize(
    ("value", "want"),
    [("%%9999", ["%%9999"]), ("%%2080\r\n\t\t%%9999", ["Account Disabled", "%%9999"])],
    ids=["alone", "beside-a-known-one"],
)
def test_a_token_the_table_lacks_stays_as_given(value, want):
    doc = normalize_event(_sec(4720, {"UserAccountControl": value}))
    assert (doc["winlog.event_data"]["UserAccountControl"],
            doc.get("winlog.event_data.UserAccountControlRaw")) == (want, value)  # fmt: skip


# A letter or digit right after a token's digits, as Python's \w reads one (any
# script), means it is no token: "%%1842é" is kept as "%%1842e" is
@pytest.mark.parametrize("value", ["Alice Smith", "-", "", "%%", "%%12a", "x%%12_ y",
                                   "%%12345678901 x", "%%1842é", "%%1842١",
                                   "x%%12ß y"])  # fmt: skip
def test_a_value_with_no_token_stays_as_given_with_no_raw_copy(value):
    doc = normalize_event(_sec(4720, {"DisplayName": value}))
    got = doc["winlog.event_data"].get("DisplayName")
    assert (got, doc.get("winlog.event_data.DisplayNameRaw")) == (value, None)


# A value that mixes tokens with other text holds each token's text, the text
# around them kept exactly as it is, and the value as stored in <Field>Raw
# (made-up values)
_MIXED, _MIXED_TEXT = "%%1538: %%1804 x", "READ_CONTROL: Granted by Ownership x"


@pytest.mark.parametrize(("eid", "field", "value", "text"), [
    (4720, "DisplayName", _MIXED, _MIXED_TEXT),
    (4663, "SampleNote", _MIXED, _MIXED_TEXT),
    (4663, "SampleNote", "50%%1793\t(%%9999)", "50<value not set>\t(%%9999)"),
    (4720, "UserAccountControl", "%%2080 x", ["Account Disabled x"]),
    (4663, "SampleNote", "%%0000001538: x", "READ_CONTROL: x"),
    (4663, "SampleNote", "%%000000153٨ %%1538", "%%000000153٨ READ_CONTROL"),
], ids=["a-rows-field", "any-other-field", "around-and-unknown", "flag-list",
        "ten-digits", "ten-digits-one-not-ascii"])  # fmt: skip
def test_a_value_mixing_tokens_and_text_holds_each_tokens_text(eid, field, value, text):
    data = {field: value}
    doc = normalize_event(_sec(eid, data))
    assert (doc["winlog.event_data"][field], doc.get(f"winlog.event_data.{field}Raw"), data) == (
        text, value, {field: value})  # fmt: skip


# A value holding a %% digit run longer than a message id (10 digits) is kept
# whole, a token beside it too, with no Raw copy. Any decimal digit counts toward
# the run, as Python's \d reads one
@pytest.mark.parametrize("value", ["%%00000001538: x", "%%1538: %%00000001538",
                                   "%%00000001538\r\n\t\t%%1538",
                                   "%%1538 %%1234567890١٢",
                                   "%%1538: %%000000153٨٨",
                                   "%%" + "１" * 11 + " %%1538"])  # fmt: skip
def test_a_value_with_a_run_too_long_for_a_message_id_stays_whole(value):
    doc = normalize_event(_sec(4720, {"DisplayName": value}))
    got = doc["winlog.event_data"].get("DisplayName")
    assert (got, doc.get("winlog.event_data.DisplayNameRaw")) == (value, None)


def test_a_failure_reason_mixing_tokens_and_text_holds_each_tokens_text():
    doc = normalize_event(_sec(4625, {"FailureReason": _MIXED}))
    assert (doc.get("winlog.logon.failure.reason"), doc["winlog.event_data"]["FailureReason"],
            doc.get("winlog.event_data.FailureReasonRaw")) == (
        _MIXED_TEXT, _MIXED_TEXT, _MIXED)  # fmt: skip


# every %%N token of a Security-Auditing record holds its text, as Winlogbeat
# rewrites each one in place: the fields the rows name and every other field
# (4663 lists the access rights, one token a line: measured shape)
_ACCESS = "%%1537\r\n\t\t\t\t%%1538\r\n\t\t\t\t"


@pytest.mark.parametrize(("eid", "field", "token", "text"), [
    (4738, "DisplayName", "%%1793", "<value not set>"),
    (4738, "AccountExpires", "%%1794", "<never>"),
    (4738, "PasswordLastSet", "%%1794", "<never>"),
    (4648, "ImpersonationLevel", "%%1833", "Impersonation"),
    (4634, "ElevatedToken", "%%1842", "Yes"),
    (4663, "AccessList", _ACCESS, ["DELETE", "READ_CONTROL"]),
    (4742, "UserAccountControl", "%%2084", ["'Normal Account' - Enabled"]),
])  # fmt: skip
def test_a_token_field_the_rows_dont_name_holds_its_text_too(eid, field, token, text):
    data = {field: token}
    doc = normalize_event(_sec(eid, data))
    assert (doc["winlog.event_data"][field], doc.get(f"winlog.event_data.{field}Raw"), data) == (
        text, token, {field: token})  # fmt: skip


def test_a_token_of_another_providers_record_stays_as_given():
    # msobjs.dll is the Security-Auditing provider's parameter file, no other's
    doc = normalize_event(_rec(7045, "System", "Service Control Manager", {"StartType": "%%1793"}))
    assert (doc["winlog.event_data"]["StartType"], doc.get("winlog.event_data.StartTypeRaw")) == (
        "%%1793", None)  # fmt: skip


def test_the_msobjs_table_holds_every_message_of_the_dll():
    table = normalize.load_constant_table(SRC / "evtx_const_msobjs.tsv", normalize._code)
    assert (len(table), min(table), max(table), table[1537], table[17176]) == (
        1011, 279, 17176, "DELETE", "Other")  # fmt: skip


@pytest.mark.parametrize("field", ["AccessListRaw", "PrivilegeListRaw"])
def test_any_raw_token_field_is_a_keyword_kept_out_of_the_raw_catch_all(field):
    assert _mapping(f"winlog.event_data.{field}") == _COMPANION


@pytest.mark.parametrize("field", ["UserAccountControl", "NewUACList"])
def test_the_account_flag_lists_are_keywords(field):
    assert _mapping(f"winlog.event_data.{field}", raw=True)["type"] == "keyword"


@pytest.mark.parametrize("field", sorted({f for _, f in _MSOBJS_FIELDS}))
def test_a_raw_token_field_is_a_keyword_kept_out_of_the_raw_catch_all(field):
    assert _mapping(f"winlog.event_data.{field}Raw") == _COMPANION


def test_every_token_row_cites_the_dll_and_its_raw_row_beside_it():
    rows = [r for r in _tsv("evtx_fields.tsv") if r[6] in ("tokens:msobjs", "tokens_raw")]
    want = {(str(e), f"winlog.event_data.{f}{raw}", f, form) for e, f in _MSOBJS_FIELDS
            for raw, form in (("", "tokens:msobjs"), ("Raw", "tokens_raw"))}  # fmt: skip
    # a token row into an ECS field (4625's failure reason) has no raw row
    want.add(("4625", "winlog.logon.failure.reason", "FailureReason", "tokens:msobjs"))
    ids = {(i, r[3], r[4], r[6]) for r in rows for i in r[2].split(",")}
    assert (ids, [r for r in rows if "MSOBJS" not in r[7].split()]) == (want, [])


def test_the_msobjs_table_names_its_dll_version_and_hash():
    lines = (SRC / "evtx_const_msobjs.tsv").read_text().splitlines()
    head = " ".join(line for line in lines if line.startswith("#"))
    cite = {r[0]: r[1:] for r in _tsv("evtx_fields_cites.tsv")}.get("MSOBJS", [""])
    assert ([p in head for p in MSOBJS_DLL], [p in cite[0] for p in MSOBJS_DLL]) == (
        [True] * 3, [True] * 3)  # fmt: skip


def test_the_msobjs_table_cites_the_dll_on_every_row():
    assert {r[2] for r in _tsv("evtx_const_msobjs.tsv")} == {"MSOBJS"}


def test_a_comment_before_a_constant_tables_header_is_read_past(tmp_path):
    path = tmp_path / "evtx_const_t.tsv"
    path.write_text("# from a.dll\n# version 1\ncode\ttext\tcite\n1\ta\tX\n")
    assert normalize.load_constant_table(path, normalize._code) == {1: "a"}


@pytest.mark.parametrize("text", ["code\ttext\tcite\n# x\n1\ta\tX\n", "# only a comment\n"],
                         ids=["after-the-header", "no-header"])  # fmt: skip
def test_a_comment_anywhere_but_before_the_header_raises(tmp_path, text):
    path = tmp_path / "evtx_const_t.tsv"
    path.write_text(text)
    with pytest.raises(ValueError):
        normalize.load_constant_table(path, normalize._code)
