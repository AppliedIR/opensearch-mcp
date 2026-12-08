"""Each Sysmon event's own EventData fields land in their ECS fields.

The field names per event id are Sysmon's own (Sysmon v15.22, schema 4.91, as
`sysmon -s` prints them); the values are synthetic. A source name that means a
different thing in another event id (Hashes, ImageLoaded, Company, SourceImage)
is mapped per id, so each id's record carries every field its schema lists.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from opensearch_mcp import normalize
from opensearch_mcp.normalize import normalize_event

MAPPINGS = Path(normalize.__file__).resolve().parent / "mappings"
SYSMON_CH, SYSMON = "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon"

# each event id's EventData names, in schema order (sysmon -s, schema 4.91)
SCHEMA = {
    1: "RuleName,UtcTime,ProcessGuid,ProcessId,Image,FileVersion,Description,Product,Company,"
    "OriginalFileName,CommandLine,CurrentDirectory,User,LogonGuid,LogonId,TerminalSessionId,"
    "IntegrityLevel,Hashes,ParentProcessGuid,ParentProcessId,ParentImage,ParentCommandLine,"
    "ParentUser",
    2: "RuleName,UtcTime,ProcessGuid,ProcessId,Image,TargetFilename,CreationUtcTime,"
    "PreviousCreationUtcTime,User",
    3: "RuleName,UtcTime,ProcessGuid,ProcessId,Image,User,Protocol,Initiated,SourceIsIpv6,"
    "SourceIp,SourceHostname,SourcePort,SourcePortName,DestinationIsIpv6,DestinationIp,"
    "DestinationHostname,DestinationPort,DestinationPortName",
    4: "UtcTime,State,Version,SchemaVersion",
    5: "RuleName,UtcTime,ProcessGuid,ProcessId,Image,User",
    6: "RuleName,UtcTime,ImageLoaded,Hashes,Signed,Signature,SignatureStatus",
    7: "RuleName,UtcTime,ProcessGuid,ProcessId,Image,ImageLoaded,FileVersion,Description,"
    "Product,Company,OriginalFileName,Hashes,Signed,Signature,SignatureStatus,User",
    8: "RuleName,UtcTime,SourceProcessGuid,SourceProcessId,SourceImage,TargetProcessGuid,"
    "TargetProcessId,TargetImage,NewThreadId,StartAddress,StartModule,StartFunction,"
    "SourceUser,TargetUser",
    9: "RuleName,UtcTime,ProcessGuid,ProcessId,Image,Device,User",
    10: "RuleName,UtcTime,SourceProcessGUID,SourceProcessId,SourceThreadId,SourceImage,"
    "TargetProcessGUID,TargetProcessId,TargetImage,GrantedAccess,CallTrace,SourceUser,"
    "TargetUser",
    11: "RuleName,UtcTime,ProcessGuid,ProcessId,Image,TargetFilename,CreationUtcTime,User",
    12: "RuleName,EventType,UtcTime,ProcessGuid,ProcessId,Image,TargetObject,User",
    13: "RuleName,EventType,UtcTime,ProcessGuid,ProcessId,Image,TargetObject,Details,User",
    14: "RuleName,EventType,UtcTime,ProcessGuid,ProcessId,Image,TargetObject,NewName,User",
    15: "RuleName,UtcTime,ProcessGuid,ProcessId,Image,TargetFilename,CreationUtcTime,Hash,"
    "Contents,User",
    16: "UtcTime,Configuration,ConfigurationFileHash",
    17: "RuleName,EventType,UtcTime,ProcessGuid,ProcessId,PipeName,Image,User",
    18: "RuleName,EventType,UtcTime,ProcessGuid,ProcessId,PipeName,Image,User",
    19: "RuleName,EventType,UtcTime,Operation,User,EventNamespace,Name,Query",
    20: "RuleName,EventType,UtcTime,Operation,User,Name,Type,Destination",
    21: "RuleName,EventType,UtcTime,Operation,User,Consumer,Filter",
    22: "RuleName,UtcTime,ProcessGuid,ProcessId,QueryName,QueryStatus,QueryResults,Image,User",
    23: "RuleName,UtcTime,ProcessGuid,ProcessId,User,Image,TargetFilename,Hashes,IsExecutable,"
    "Archived",
    24: "RuleName,UtcTime,ProcessGuid,ProcessId,Image,Session,ClientInfo,Hashes,Archived,User",
    25: "RuleName,UtcTime,ProcessGuid,ProcessId,Image,Type,User",
    26: "RuleName,UtcTime,ProcessGuid,ProcessId,User,Image,TargetFilename,Hashes,IsExecutable",
    27: "RuleName,UtcTime,ProcessGuid,ProcessId,User,Image,TargetFilename,Hashes",
    28: "RuleName,UtcTime,ProcessGuid,ProcessId,User,Image,TargetFilename,Hashes,IsExecutable",
    29: "RuleName,UtcTime,ProcessGuid,ProcessId,User,Image,TargetFilename,Hashes",
}

MD5, SHA256 = "0123456789ABCDEF0123456789ABCDEF", "89ABCDEF" * 8
IMPHASH = "FEDCBA9876543210FEDCBA9876543210"
HASHES = f"MD5={MD5},SHA256={SHA256},IMPHASH={IMPHASH}"
LOADED = "C:\\Windows\\System32\\drivers\\example.sys"
SOURCE_IMAGE = "C:\\Program Files\\Example\\source.exe"
PARENT_LINE = "C:\\Windows\\explorer.exe /factory"
DEVICE = "\\Device\\HarddiskVolume2"
_GUID = "{4CD97B22-0E9A-63B3-1D00-000000001300}"

# one synthetic value per EventData name, whichever event carries it
VALUES = {
    "RuleName": "-", "UtcTime": "2024-01-15 10:30:00.123", "ProcessGuid": _GUID,
    "ProcessId": "4321", "Image": "C:\\Windows\\System32\\cmd.exe",
    "FileVersion": "10.0.19041.1 (WinBuild.160101.0800)",
    "Description": "Windows Command Processor",
    "Product": "Microsoft Windows Operating System", "Company": "Microsoft Corporation",
    "OriginalFileName": "Cmd.Exe", "CommandLine": "cmd.exe /c whoami",
    "CurrentDirectory": "C:\\Users\\alice\\", "User": "EXAMPLE\\alice", "LogonGuid": _GUID,
    "LogonId": "0x3e7", "TerminalSessionId": "1", "IntegrityLevel": "High", "Hashes": HASHES,
    "ParentProcessGuid": _GUID, "ParentProcessId": "1200",
    "ParentImage": "C:\\Windows\\explorer.exe", "ParentCommandLine": PARENT_LINE,
    "ParentUser": "EXAMPLE\\alice", "TargetFilename": "C:\\Temp\\a.txt",
    "CreationUtcTime": "2024-01-15 10:29:00.000",
    "PreviousCreationUtcTime": "2023-01-15 10:29:00.000", "Protocol": "tcp",
    "Initiated": "true", "SourceIsIpv6": "false", "SourceIp": "192.0.2.15",
    "SourceHostname": "ws01.example.test", "SourcePort": "49712", "SourcePortName": "-",
    "DestinationIsIpv6": "false", "DestinationIp": "198.51.100.10",
    "DestinationHostname": "srv.example.test", "DestinationPort": "443",
    "DestinationPortName": "https", "State": "Started", "Version": "15.22",
    "SchemaVersion": "4.91", "ImageLoaded": LOADED, "Signed": "true",
    "Signature": "Example Corp", "SignatureStatus": "Valid", "SourceProcessGuid": _GUID,
    "SourceProcessId": "4084", "SourceImage": SOURCE_IMAGE, "TargetProcessGuid": _GUID,
    "TargetProcessId": "1040", "TargetImage": "C:\\Windows\\System32\\PING.EXE",
    "NewThreadId": "7788", "StartAddress": "0x00007FF6A1B21000", "StartModule": "-",
    "StartFunction": "-", "SourceUser": "EXAMPLE\\alice", "TargetUser": "EXAMPLE\\bob",
    "SourceProcessGUID": _GUID, "SourceThreadId": "580", "TargetProcessGUID": _GUID,
    "GrantedAccess": "0x1410", "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9d204",
    "Device": DEVICE, "EventType": "SetValue",
    "TargetObject": "HKLM\\SOFTWARE\\Example\\Value", "Details": "DWORD (0x00000001)",
    "NewName": "HKLM\\SOFTWARE\\Example\\Renamed", "Hash": HASHES, "Contents": "-",
    "Configuration": "C:\\Windows\\config.xml", "ConfigurationFileHash": f"SHA256={SHA256}",
    "PipeName": "\\example-pipe", "Operation": "Created", "EventNamespace": "root\\CIMV2",
    "Name": "example", "Query": "SELECT * FROM __InstanceModificationEvent",
    "Type": "Log File", "Destination": "C:\\Temp\\wmi.log", "Consumer": "example",
    "Filter": "example", "QueryName": "www.example.test", "QueryStatus": "0",
    "QueryResults": "-", "IsExecutable": "false", "Archived": "true", "Session": "1",
    "ClientInfo": "-",
}  # fmt: skip


def _sysmon(eid, data):
    head = {
        "EventID": eid,
        "Channel": SYSMON_CH,
        "Computer": "WS01.example.test",
        "TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:30:00.123456Z"}},
        "Provider": {"#attributes": {"Name": SYSMON}},
        "EventRecordID": 4242,
    }
    return {"Event": {"System": head, "EventData": data}}


def _record(eid, **override):
    data = {name: VALUES[name] for name in SCHEMA[eid].split(",")}
    return _sysmon(eid, {**data, **override})


_FILE_HASH = {"file.hash.md5": MD5.lower(), "file.hash.sha256": SHA256.lower()}
_PROCESS_HASH = {"process.hash.md5": MD5.lower(), "process.hash.sha256": SHA256.lower()}
_HASHED = [MD5.lower(), SHA256.lower()]
_LOADED = {"file.path": LOADED, "file.name": "example.sys",
           "file.directory": "C:\\Windows\\System32\\drivers",
           "file.extension": "sys"}  # fmt: skip
_SIGNED = {"file.code_signature.valid": True, "file.code_signature.subject_name": "Example Corp",
           "file.code_signature.status": "Valid"}  # fmt: skip
_SOURCE = {"process.executable": SOURCE_IMAGE, "process.name": "source.exe", "process.pid": 4084}

# each id's EventData field, in its ECS field (ECS: process, file, hash, pe,
# code_signature, source, destination, network; Sysmon's own sysmon.file.*)
WANT = {
    1: {"process.parent.command_line": PARENT_LINE,
        "process.parent.args": ["C:\\Windows\\explorer.exe", "/factory"],
        "process.parent.args_count": 2, "process.parent.pid": 1200,
        "process.pe.company": "Microsoft Corporation",
        "process.pe.description": "Windows Command Processor",
        "process.pe.file_version": "10.0.19041.1 (WinBuild.160101.0800)",
        "process.pe.original_file_name": "Cmd.Exe",
        "process.pe.product": "Microsoft Windows Operating System",
        "process.working_directory": "C:\\Users\\alice\\"},
    3: {"source.domain": "ws01.example.test", "source.port": 49712,
        "destination.domain": "srv.example.test", "network.transport": "tcp",
        "network.type": "ipv4", "network.direction": "egress", "network.protocol": "https"},
    6: {**_LOADED, **_FILE_HASH, "file.pe.imphash": IMPHASH.lower(), **_SIGNED,
        "related.hash": [*_HASHED, IMPHASH.lower()]},
    7: {**_LOADED, **_FILE_HASH, "file.pe.imphash": IMPHASH.lower(), **_SIGNED,
        "file.pe.company": "Microsoft Corporation",
        "file.pe.description": "Windows Command Processor",
        "file.pe.file_version": "10.0.19041.1 (WinBuild.160101.0800)",
        "file.pe.original_file_name": "Cmd.Exe",
        "file.pe.product": "Microsoft Windows Operating System",
        "related.hash": [*_HASHED, IMPHASH.lower()]},
    8: dict(_SOURCE),
    9: {"file.path": DEVICE, "file.name": "HarddiskVolume2", "file.directory": "\\Device"},
    10: {**_SOURCE, "process.thread.id": 580},
    15: {**_FILE_HASH, "related.hash": _HASHED},
    17: {"file.name": "\\example-pipe"}, 18: {"file.name": "\\example-pipe"},
    23: {**_FILE_HASH, "sysmon.file.archived": True, "sysmon.file.is_executable": False,
         "related.hash": _HASHED},
    24: {"sysmon.file.archived": True},
    26: {**_FILE_HASH, "sysmon.file.is_executable": False, "related.hash": _HASHED},
    27: {**_FILE_HASH, "file.pe.imphash": IMPHASH.lower(),
         "related.hash": [*_HASHED, IMPHASH.lower()]},
    28: {"sysmon.file.is_executable": False},
    29: {**_FILE_HASH, "file.pe.imphash": IMPHASH.lower(),
         "related.hash": [*_HASHED, IMPHASH.lower()]},
}  # fmt: skip

CASES = [(eid, field, want) for eid, fields in WANT.items() for field, want in fields.items()]

# each id's ECS categorization: what the Sysmon page says the event is, in
# ECS event.category and event.type allowed values (event.yml, ECS 8.17),
# values in this order
_REGISTRY = (["configuration", "registry"], ["change"])
KIND = {
    1: (["process"], ["start"]), 2: (["file"], ["change"]),
    3: (["network"], ["start", "connection", "protocol"]),
    4: (["process"], ["change"]), 5: (["process"], ["end"]),
    6: (["driver"], ["start"]), 7: (["process"], ["change"]),
    8: (["process"], ["change"]), 9: (["process"], ["access"]),
    10: (["process"], ["access"]), 11: (["file"], ["creation"]),
    12: _REGISTRY, 13: _REGISTRY, 14: _REGISTRY,
    15: (["file"], ["access"]), 16: (["configuration"], ["change"]),
    17: (["file"], ["creation"]), 18: (["file"], ["access"]),
    19: (["process"], ["info"]), 20: (["process"], ["change"]),
    21: (["process"], ["access"]),
    22: (["network"], ["connection", "protocol", "info"]),
    23: (["file"], ["deletion"]), 25: (["process"], ["change"]),
    26: (["file"], ["deletion"]), 27: (["file"], ["creation"]),
    28: (["file"], ["deletion"]), 29: (["file"], ["creation"]),
}  # fmt: skip
# 27 blocks a file's creation and 28 a file's shredding, a delete (the Sysmon
# page): the blocked action is each one's type, its failure the outcome


@pytest.mark.parametrize("eid", sorted(SCHEMA), ids=[f"sysmon-{e}" for e in sorted(SCHEMA)])
def test_a_sysmon_event_carries_its_ecs_category_and_type(eid):
    doc = normalize_event(_record(eid))
    got = (doc.get("event.category"), doc.get("event.type"))
    assert got == KIND.get(eid, (None, None))


def test_an_unknown_sysmon_id_carries_no_category():
    doc = normalize_event(_sysmon(255, {"UtcTime": VALUES["UtcTime"]}))
    assert "event.category" not in doc and "event.type" not in doc


# a Sysmon event names no effective user: its schema has no subject account,
# so even a record that carried one writes no user.effective.* from it
_SUBJECT = {"SubjectUserName": "bob", "SubjectDomainName": "OTHER",
            "SubjectUserSid": "S-1-5-21-1-2-3-1001", "SubjectLogonId": "0x3e7"}  # fmt: skip


@pytest.mark.parametrize("eid", sorted(SCHEMA), ids=[f"sysmon-{e}" for e in sorted(SCHEMA)])
def test_a_sysmon_event_names_no_effective_user(eid):
    doc = normalize_event(_record(eid, **_SUBJECT))
    assert sorted(f for f in doc if f.startswith("user.effective.")) == []


# the header's SID is the account Sysmon ran as, not the event's user: it
# stays winlog.user.identifier and writes no user.id
@pytest.mark.parametrize("eid", sorted(SCHEMA), ids=[f"sysmon-{e}" for e in sorted(SCHEMA)])
def test_a_sysmon_event_writes_no_user_id_from_its_header(eid):
    rec = _record(eid)
    rec["Event"]["System"]["Security"] = {"#attributes": {"UserID": "S-1-5-18"}}
    doc = normalize_event(rec)
    assert (doc.get("winlog.user.identifier"), "user.id" in doc) == ("S-1-5-18", False)


# a WMI consumer's Destination (20) is a command line or a script: it stays in
# its raw field, and 20 names no process
def test_a_wmi_consumer_destination_stays_in_its_raw_field():
    doc = normalize_event(_record(20))
    destination = VALUES["Destination"]
    assert doc["winlog.event_data"]["Destination"] == destination
    named = [f for f, v in doc.items() if f != "winlog.event_data"
             and (v == destination or (isinstance(v, list) and destination in v))]  # fmt: skip
    assert named == []
    assert [f for f in ("process.executable", "process.name") if f in doc] == []


def _same(got, want):
    """related.* are sets: their order is not the claim."""
    if isinstance(want, list) and isinstance(got, list):
        return sorted(map(str, got)) == sorted(map(str, want))
    return got == want and type(got) is type(want)


@pytest.mark.parametrize(
    "eid, field, want", CASES, ids=[f"sysmon-{eid}-{field}" for eid, field, _ in CASES]
)
def test_a_sysmon_field_lands_in_its_ecs_field(eid, field, want):
    got = normalize_event(_record(eid)).get(field)
    assert _same(got, want), (got, want)


# a field a mapped source gives in another id isn't written from that source
# here: Hashes is the process's in 1 and the file's in 6, 7, 23, 26, 27 and
# 29 (in 23 and 26 the deleted file's); Company and its kin the process's in 1
# and the loaded file's in 7
NOT_HERE = [
    (1, ("file.hash.md5", "file.hash.sha256", "file.pe.imphash", "file.pe.company")),
    (7, ("process.hash.md5", "process.hash.sha256", "process.pe.company")),
    (23, ("process.hash.md5", "process.hash.sha256")),
    (26, ("process.hash.md5", "process.hash.sha256")),
    (27, ("process.hash.md5", "process.hash.sha256")),
    (29, ("process.hash.md5", "process.hash.sha256")),
]


@pytest.mark.parametrize("eid, fields", NOT_HERE, ids=[f"sysmon-{e}" for e, _ in NOT_HERE])
def test_a_mapped_source_writes_only_its_own_ids_field(eid, fields):
    doc = normalize_event(_record(eid))
    assert [f for f in fields if f in doc] == []


# Initiated (3) says whether this host opened the connection: from the host's
# point of view, egress when it did and ingress when it didn't (ECS network.yml)
@pytest.mark.parametrize("initiated, want", [("true", "egress"), ("false", "ingress")])
def test_a_network_connection_carries_its_direction(initiated, want):
    doc = normalize_event(_record(3, Initiated=initiated))
    assert doc.get("network.direction") == want


@pytest.mark.parametrize("eid", sorted(set(SCHEMA) - {3}))
def test_only_a_network_connection_carries_a_direction(eid):
    assert "network.direction" not in normalize_event(_record(eid, Initiated="true"))


# DestinationPortName (3) is the destination port's service name, the
# connection's application protocol, lowercase in ECS; Sysmon writes "-" when
# the port has no name, and then the source port's name (SourcePortName) is
# the protocol's, as on a connection to a named local port
PORT_NAMES = [
    ("LLMNR", "-", "llmnr"),
    ("netbios-ns", "-", "netbios-ns"),
    ("https", "ms-wbt-server", "https"),
    ("-", "ms-wbt-server", "ms-wbt-server"),
    ("-", "NetBIOS-SSN", "netbios-ssn"),
    ("-", "-", None),
]


@pytest.mark.parametrize("destination, source, want", PORT_NAMES)
def test_a_network_connection_names_its_protocol(destination, source, want):
    record = _record(3, DestinationPortName=destination, SourcePortName=source)
    assert normalize_event(record).get("network.protocol") == want


# Signed (6, 7) says whether the file has a signature, SignatureStatus whether
# it verified. ECS code_signature.valid is a signature verified against the
# file's content (ECS code_signature.yml): true only when Signed is true and
# SignatureStatus is Valid; a signature that failed, or no signature, is false
SIGNATURES = [
    ("true", "Valid", True),
    ("true", "Invalid", False),
    ("true", "Expired", False),
    ("false", "Valid", False),
    ("false", "-", False),
    ("-", "Valid", None),
]


@pytest.mark.parametrize("eid", [6, 7])
@pytest.mark.parametrize("signed, status, want", SIGNATURES)
def test_a_signature_is_valid_only_when_it_verified(eid, signed, status, want):
    doc = normalize_event(_record(eid, Signed=signed, SignatureStatus=status))
    status = None if status == "-" else status
    assert (doc.get("file.code_signature.valid"), doc.get("file.code_signature.status")) == (
        want,
        status,
    )


# A record that says Signed true but carries no SignatureStatus names no
# verified signature, so the signature is not valid and no status is written
@pytest.mark.parametrize("eid", [6, 7])
def test_a_signature_with_no_status_is_not_valid(eid):
    data = {name: VALUES[name] for name in SCHEMA[eid].split(",") if name != "SignatureStatus"}
    doc = normalize_event(_sysmon(eid, {**data, "Signed": "true"}))
    assert (doc.get("file.code_signature.valid"), doc.get("file.code_signature.status")) == (
        False,
        None,
    )


# IMPHASH as 32 zeros is Sysmon's placeholder for an image with no import hash,
# no digest of the file: it fills no imphash field and no related.hash (the
# raw Hashes value keeps it); the record's other hashes are still written
@pytest.mark.parametrize("eid", [1, 6, 7, 27, 29])
def test_an_all_zero_imphash_is_not_a_hash(eid):
    doc = normalize_event(_record(eid, Hashes=f"MD5={MD5},SHA256={SHA256},IMPHASH={'0' * 32}"))
    imphash = sorted(k for k in doc if k.endswith(".imphash"))
    assert (imphash, "0" * 32 in doc.get("related.hash", [])) == ([], False)
    assert MD5.lower() in doc["related.hash"]
    assert "IMPHASH=" + "0" * 32 in doc["winlog.event_data"]["Hashes"]


# Only the exact 32 zeros are the placeholder: a digest one character off it
# is written as the image's import hash, in its imphash field and related.hash
NEAR_ZERO = ["0" * 31 + "1", "0" * 31, "0" * 33]


@pytest.mark.parametrize("eid", [1, 7])
@pytest.mark.parametrize("digest", NEAR_ZERO, ids=["31-and-1", "31", "33"])
def test_an_imphash_near_the_placeholder_is_a_hash(eid, digest):
    doc = normalize_event(_record(eid, Hashes=f"MD5={MD5},SHA256={SHA256},IMPHASH={digest}"))
    assert [doc[k] for k in doc if k.endswith(".imphash")] == [digest]
    assert digest in doc["related.hash"]


# PipeName (17, 18) is the pipe's name, kept as Sysmon writes it, leading and
# inner backslashes included; "<Anonymous Pipe>" is Sysmon's placeholder for
# a pipe without a name, so it names no file (the raw value stays in event_data)
@pytest.mark.parametrize("eid", [17, 18])
@pytest.mark.parametrize("pipe, want", [("\\wkssvc", "\\wkssvc"),
                                        ("\\PIPE_EVENTROOT\\CIMV2SCM EVENT PROVIDER",
                                         "\\PIPE_EVENTROOT\\CIMV2SCM EVENT PROVIDER"),
                                        ("<Anonymous Pipe>", None)])  # fmt: skip
def test_a_pipe_event_names_its_pipe(eid, pipe, want):
    doc = normalize_event(_record(eid, PipeName=pipe))
    assert (doc.get("file.name"), doc["winlog.event_data"]["PipeName"]) == (want, pipe)


# QueryResults (22) is the query's answers, each ending ";": an address, or
# "type: N data" for another record, N an IANA RR type named from the cited
# table (the code as written when the table lacks it). An address is an A
# record's data, or an AAAA record's when it is IPv6 (the IANA RR types); an
# IPv4-mapped address is its IPv4 address, as in every ip field. Every address
# is typed, the unspecified ones too (a resolver can answer 0.0.0.0 or ::), and
# each address in an A or AAAA answer is a resolved ip; an address that is
# another type's data (TXT, CNAME) is not. N is a 16-bit RR type: "type: N data"
# with N past 65535, or with more digits than a 16-bit number has, is data alone.
# "-" is no answer
LONG_TYPE = "type: " + "1" * 5000 + " example"
DNS = [
    ("type: 12 HOST1;", [{"data": "HOST1", "type": "PTR"}], None),
    ("::1;::ffff:127.0.0.1;",
     [{"data": "::1", "type": "AAAA"}, {"data": "127.0.0.1", "type": "A"}],
     ["::1", "127.0.0.1"]),
    ("fe80::581e:4c6c:1680:9091;", [{"data": "fe80::581e:4c6c:1680:9091", "type": "AAAA"}],
     ["fe80::581e:4c6c:1680:9091"]),
    ("type: 65280 example;", [{"data": "example", "type": "65280"}], None),
    ("type: 65535 example;", [{"data": "example", "type": "65535"}], None),
    ("type: 65536 example;", [{"data": "type: 65536 example"}], None),
    ("type: 000012 example;", [{"data": "type: 000012 example"}], None),
    (LONG_TYPE + ";", [{"data": LONG_TYPE}], None),
    ("::;0.0.0.0;", [{"data": "::", "type": "AAAA"}, {"data": "0.0.0.0", "type": "A"}],
     ["::", "0.0.0.0"]),
    ("type: 16 192.0.2.1;", [{"data": "192.0.2.1", "type": "TXT"}], None),
    ("type: 5 2001:db8::1;", [{"data": "2001:db8::1", "type": "CNAME"}], None),
    ("type: 1 192.0.2.1;type: 28 2001:db8::1;type: 1 example;",
     [{"data": "192.0.2.1", "type": "A"}, {"data": "2001:db8::1", "type": "AAAA"},
      {"data": "example", "type": "A"}],
     ["192.0.2.1", "2001:db8::1"]),
    ("-", None, None),
]  # fmt: skip


@pytest.mark.parametrize("results, answers, resolved", DNS, ids=[str(n) for n in range(len(DNS))])
def test_a_dns_query_lists_its_answers(results, answers, resolved):
    doc = normalize_event(_record(22, QueryResults=results))
    got = (doc.get("dns.answers"), doc.get("dns.resolved_ip"), doc.get("related.ip"))
    assert got == (answers, resolved, resolved)


# A PTR answer's data is a host name (RFC 1035 3.3.12), so related.hosts holds
# it after the query's name, each name once. Another type's data stays out of
# related.hosts, a CNAME's too, and so does an address
PTR_HOSTS = [
    ("type: 12 host1.example.test;", ["4.2.0.192.in-addr.arpa", "host1.example.test"]),
    ("type: 12 host1.example.test;type: 12 host2.example.test;192.0.2.4;",
     ["4.2.0.192.in-addr.arpa", "host1.example.test", "host2.example.test"]),
    ("type: 12 4.2.0.192.in-addr.arpa;", ["4.2.0.192.in-addr.arpa"]),
    ("type: 5 alias.example.test;192.0.2.4;", ["4.2.0.192.in-addr.arpa"]),
    ("type: 16 host1.example.test;", ["4.2.0.192.in-addr.arpa"]),
    ("-", ["4.2.0.192.in-addr.arpa"]),
]  # fmt: skip


@pytest.mark.parametrize("results, hosts", PTR_HOSTS, ids=[str(n) for n in range(len(PTR_HOSTS))])
def test_a_ptr_answer_s_name_is_a_related_host(results, hosts):
    doc = normalize_event(_record(22, QueryName="4.2.0.192.in-addr.arpa", QueryResults=results))
    assert doc.get("related.hosts") == hosts


# An answer is at most 1,024 characters, and a query's answers at most 65,536:
# past either, the text is kept as written, as data alone. A DNS name is at
# most 255 octets (RFC 1035 2.3.4) and a DNS message at most 65,535 (RFC 1035
# 4.2.2), so a real answer is well inside both
_ANSWER_MAX = 1024
_RESULTS_MAX = 65536
_OVER_ANSWER = "type: 1 " + "a" * _ANSWER_MAX
_OVER_RESULTS = "1;" * (_RESULTS_MAX // 2 + 1)
DNS_BOUNDS = [
    (_OVER_ANSWER + ";", [{"data": _OVER_ANSWER}]),
    (_OVER_RESULTS, [{"data": _OVER_RESULTS}]),
    # whitespace between the type and its data may hold a line end; the data
    # itself is one line
    ("type: 12 \nHOST1;", [{"data": "HOST1", "type": "PTR"}]),
    ("type: 12 HOST1\nHOST2;", [{"data": "type: 12 HOST1\nHOST2"}]),
]


@pytest.mark.parametrize("results, answers", DNS_BOUNDS, ids=["answer", "results", "gap", "lines"])
def test_a_dns_answer_past_its_bound_is_data_alone(results, answers):
    assert normalize_event(_record(22, QueryResults=results)).get("dns.answers") == answers


# At either bound the text is still read as records: an answer of exactly
# 1,024 characters keeps its type, and answers of exactly 65,536 in all are
# each their own answer
_AT_ANSWER = "type: 1 " + "a" * (_ANSWER_MAX - len("type: 1 "))
_AT_RESULTS = "1;" * (_RESULTS_MAX // 2)
DNS_AT_BOUNDS = [
    (_AT_ANSWER + ";", _AT_ANSWER, _ANSWER_MAX,
     [{"data": _AT_ANSWER[len("type: 1 ") :], "type": "A"}]),
    (_AT_RESULTS, _AT_RESULTS, _RESULTS_MAX, [{"data": "1"}] * (_RESULTS_MAX // 2)),
]  # fmt: skip


@pytest.mark.parametrize(
    "results, at_bound, bound, answers", DNS_AT_BOUNDS, ids=["answer", "results"]
)
def test_a_dns_answer_at_its_bound_is_read_as_records(results, at_bound, bound, answers):
    assert len(at_bound) == bound
    assert normalize_event(_record(22, QueryResults=results)).get("dns.answers") == answers


# The time to read a query's answers grows with their length, not its square:
# one answer of 30,000 spaces, or 30,000 answers, each normalizes in well under
# a second (seconds per record before the bound and the parse without
# backtracking). The refused row's answers are each inside the 1,024 bound, so
# each is read by the "type: N data" parse, which refuses it (its data holds a
# line end): a parse that backtracked spent a tenth of a second or more on
# them, so its limit is tighter
_REFUSED = "type: 1" + " " * 1000 + "\nx\ny"
assert len(_REFUSED) <= _ANSWER_MAX


def _filled(answer):
    """As many copies of an answer as fit inside the 65,536 bound."""
    return (answer + ";") * (_RESULTS_MAX // (len(answer) + 1))


@pytest.mark.parametrize(
    "results, seconds",
    [
        ("type: 1" + " " * 30000 + "\nx\ny;", 0.5),
        ("1;" * 30000, 2.0),
        (_filled(_REFUSED), 0.05),
    ],
    ids=["spaces", "answers", "refused"],
)
def test_a_long_dns_answer_normalizes_quickly(results, seconds):
    start = time.perf_counter()
    normalize_event(_record(22, QueryResults=results))
    assert time.perf_counter() - start < seconds


# Answers of a thousand spaces between the type and its data, each inside the
# 1,024 bound, are each read as a "type: N data" answer, in well under a second
_TYPED = "type: 1" + " " * 1000 + "x"
assert len(_TYPED) <= _ANSWER_MAX


def test_long_typed_dns_answers_are_read_as_typed_quickly():
    results = _filled(_TYPED)
    start = time.perf_counter()
    doc = normalize_event(_record(22, QueryResults=results))
    assert time.perf_counter() - start < 0.5
    assert doc.get("dns.answers") == [{"data": "x", "type": "A"}] * results.count(";")
    assert results.count(";") == 64


# Sysmon writes 27 when it blocks an executable file's creation (the Sysmon
# page): a file creation that failed (ECS event.outcome). 28, its sibling,
# blocks a file shredding, a deletion that failed, the same way: reasoned from
# the page, no 28 record measured (a named limit). No other id records a
# result
@pytest.mark.parametrize("eid", [27, 28])
def test_a_blocked_file_is_a_failure(eid):
    assert normalize_event(_record(eid)).get("event.outcome") == "failure"


@pytest.mark.parametrize("eid", sorted(set(SCHEMA) - {27, 28}))
def test_no_other_sysmon_id_carries_an_outcome(eid):
    assert "event.outcome" not in normalize_event(_record(eid))


OUTCOMES = MAPPINGS / "evtx_const_sysmon_outcomes.tsv"
DNS_TYPES = MAPPINGS / "evtx_const_dns_types.tsv"


@pytest.mark.parametrize("table", [OUTCOMES, DNS_TYPES], ids=lambda p: p.stem)
def test_a_sysmon_constant_table_is_cited(table):
    cites = {line.split("\t")[0] for line in (MAPPINGS / "evtx_fields_cites.tsv").open()}
    rows = [line.rstrip("\n").split("\t") for line in table.open() if line.strip()]
    bad = [r for r in rows[1:] if len(r) != 3 or not r[2] or set(r[2].split()) - cites]
    banned = [r for r in rows[1:] if set(r[-1].split()) & {"ECM", "WLB"}]
    assert (rows[0], bad, banned, len(rows) > 1) == (["code", "text", "cite"], [], [], True)


# Sysmon writes "-" for a name it couldn't resolve: no domain, not "-"
def test_an_unresolved_host_name_writes_no_domain():
    doc = normalize_event(_record(3, SourceHostname="-", DestinationHostname="-"))
    assert "source.domain" not in doc and "destination.domain" not in doc
    assert doc.get("source.port") == 49712


# the fields every id wrote before: the process it is about, its user, a
# target file, a registry object, its addresses and a DNS query, wherever the
# schema has their source
@pytest.mark.parametrize("eid", sorted(SCHEMA))
def test_every_sysmon_id_still_writes_its_shared_fields(eid):
    names = set(SCHEMA[eid].split(","))
    doc = normalize_event(_record(eid))
    want = {
        "process.executable": "Image" in names and VALUES["Image"],
        "process.entity_id": "ProcessGuid" in names and _GUID,
        "process.pid": "ProcessId" in names and 4321,
        "process.command_line": "CommandLine" in names and VALUES["CommandLine"],
        "user.name": "User" in names and "alice",
        "user.domain": "User" in names and "EXAMPLE",
        "file.path": "TargetFilename" in names and VALUES["TargetFilename"],
        "registry.path": "TargetObject" in names and VALUES["TargetObject"],
        "registry.value": "TargetObject" in names and "Value",
        "registry.data.type": "Details" in names and "REG_DWORD",
        "registry.data.strings": "Details" in names and ["1"],
        "source.ip": "SourceIp" in names and VALUES["SourceIp"],
        "destination.ip": "DestinationIp" in names and VALUES["DestinationIp"],
        "destination.port": "DestinationPort" in names and 443,
        "dns.question.name": "QueryName" in names and VALUES["QueryName"],
        "sysmon.dns.status": "QueryStatus" in names and "ERROR_SUCCESS",
    }
    want = {f: v for f, v in want.items() if v}
    if eid in (6, 7, 9):  # file.path is the loaded image's or the device's
        want.pop("file.path", None)
    assert {f: doc.get(f) for f in want} == want
