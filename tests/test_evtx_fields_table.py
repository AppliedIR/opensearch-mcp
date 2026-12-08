"""Security records name who acted, on what, from where, from one table.

normalize_event mapped user.name from TargetUserName and user.effective.name
from SubjectUserName for every event. In a 4688 record TargetUserName is the
new process's account (often "-") and SubjectUserName the creator; in a 4799
record TargetUserName is the group. A table (mappings/evtx_fields.tsv) now
names, per channel, provider and event id (or a list of ids), which payload
field fills which ECS field, through which transform, or a constant. For a
key with rows, every field the table names anywhere comes only from the
table; a key without rows keeps the generic lines, and winlog.event_data is
kept as it was. Old indices are given the template's fields by the install's
patch.

The records are synthetic.
"""

from __future__ import annotations

import json
import re
from fnmatch import fnmatchcase
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from test_evtx_ecs_parity import AUD, DERIVE_ROWS, DERIVED, MSOBJS, TYPES, _typed
from test_evtx_ecs_parity import ROWS as PARITY_ROWS
from test_evtx_sysmon_census import _FILE_HASH as SYSMON_FILE_HASH
from test_evtx_sysmon_census import CASES as SYSMON_CASES
from test_evtx_sysmon_census import DNS as SYSMON_DNS
from test_evtx_sysmon_census import KIND as SYSMON_KIND
from test_evtx_sysmon_census import VALUES as SYSMON_VALUES
from test_evtx_sysmon_census import _record as _sysmon_record
from test_evtx_sysmon_census import _sysmon

from opensearch_mcp import mappings, normalize
from opensearch_mcp.normalize import normalize_event

SRC = Path(normalize.__file__).resolve().parent
TSV = SRC / "mappings" / "evtx_fields.tsv"
TEMPLATE = SRC / "mappings" / "evtx_ecs_template.json"
TMAP = json.loads(TEMPLATE.read_text())["template"]["mappings"]
TPROPS = TMAP["properties"]
HEADER = ["channel", "provider", "event_id", "target", "sources", "skip", "transform", "cite"]
SEC, AUDITING, EVENTLOG = (
    "Security",
    "Microsoft-Windows-Security-Auditing",
    "Microsoft-Windows-Eventlog",
)
TARGETS = [
    "user.name", "user.domain", "user.id",
    "user.effective.name", "user.effective.domain", "user.effective.id",
    "group.name", "group.domain", "group.id",
]  # fmt: skip
SID = "winlog.user.identifier"
DOM = "S-1-5-21-1111111111-2222222222-3333333333"
ABSENT = object()


def _record(eid, data, channel=SEC, provider=AUDITING):
    system = {
        "EventID": eid,
        "Channel": channel,
        "Computer": "WS01",
        "TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:30:00Z"}},
        "Provider": {"#attributes": {"Name": provider}},
    }
    return {"Event": {"System": system, "EventData": data}}


_688 = {"SubjectLogonId": "0x3e7", "NewProcessId": "0x1a2c", "TokenElevationType": "%%1936",
        "ProcessId": "0x4f0", "CommandLine": "cmd.exe /c whoami", "TargetLogonId": "0x0",
        "ParentProcessName": "C:\\Windows\\explorer.exe",
        "MandatoryLabel": "S-1-16-12288"}  # fmt: skip
_799 = {"SubjectLogonId": "0x5c1d2", "CallerProcessId": "0x1b40",
        "CallerProcessName": "C:\\Windows\\System32\\net1.exe"}  # fmt: skip
ALICE = {"SubjectUserSid": f"{DOM}-1001", "SubjectUserName": "alice", "SubjectDomainName": "WS01"}
GROUP = {"TargetUserName": "Administrators", "TargetDomainName": "Builtin",
         "TargetSid": "S-1-5-32-544"}  # fmt: skip
# every source field the shipped rows name, once
FULL = {"SubjectUserSid": f"{DOM}-1001", "SubjectUserName": "jdoe", "SubjectDomainName": "EXAMPLE",
        "TargetUserSid": f"{DOM}-1002", "TargetSid": f"{DOM}-1003", "TargetUserName": "asmith",
        "TargetDomainName": "EXAMPLE2", "ProcessId": "0x1111",
        "ProcessName": "C:\\Users\\jdoe\\Desktop\\sample.exe", "IpAddress": "::ffff:192.0.2.10",
        "IpPort": "49152", "WorkstationName": "WKS-EXAMPLE02", "TargetServerName": "SRV-EXAMPLE03",
        "CallerProcessId": "0x2222", "CallerProcessName": "C:\\Users\\jdoe\\Desktop\\caller.exe",
        "ClientProcessId": "4660", "MemberSid": f"{DOM}-1004", "SubjectLogonId": "0x2222222",
        "TargetLogonId": "0x3333333", "ServiceName": "ExampleSvc"}  # fmt: skip
# an account or a group acted on by a subject in its logon session (MSL<eid>)
_BY = {**ALICE, "SubjectLogonId": "0x30d5f"}
ACCOUNT = {**_BY, "TargetUserName": "asmith", "TargetDomainName": "EXAMPLE",
           "TargetSid": f"{DOM}-1005"}  # fmt: skip
GROUPED = {**_BY, "TargetUserName": "Auditors", "TargetDomainName": "EXAMPLE",
           "TargetSid": f"{DOM}-1007"}  # fmt: skip
# a member taken out of a local group: its name is "-" there, its SID is kept
MEMBER = {**GROUPED, "MemberName": "-", "MemberSid": f"{DOM}-1006"}
# an account renamed: the account as it stood, and its new name
RENAMED = {**_BY, "OldTargetUserName": "asmith", "NewTargetUserName": "asmith2",
           "TargetDomainName": "EXAMPLE", "TargetSid": f"{DOM}-1005"}  # fmt: skip
_ACCOUNT_IDS = (4723, 4767)
_GROUP_IDS = (4731, 4733, 4734, 4735, 4764)
_ACTED = {4723: ACCOUNT, 4767: ACCOUNT, 4731: GROUPED, 4733: MEMBER, 4734: GROUPED,
          4735: GROUPED, 4764: GROUPED, 4781: RENAMED}  # fmt: skip
_TYPES = {4723: ["user", "change"], 4767: ["user", "change"], 4781: ["user", "change"],
          4731: ["group", "creation"], 4733: ["group", "change"], 4734: ["group", "deletion"],
          4735: ["group", "change"], 4764: ["group", "change"]}  # fmt: skip
_IDS = (4611, 4616, 4624, 4625, 4634, 4647, 4648, 4672, 4697, 4719, 4720, 4722, 4724, 4725,
        4726, 4728, 4732, 4738, 4756, 4768, 4769, 4798, 4907, 5140, 5379)  # fmt: skip
_CONST_IDS = (4717, 4718, 4902, 5024, 5033, 5382, 4826, 5058, 5059, 5061, 6417)

PAYLOADS = {
    # a process created under the creator's own token: no target account
    "R688D": {**_688, **ALICE, "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
              "TargetUserSid": "S-1-0-0", "TargetUserName": "-", "TargetDomainName": "-"},
    # a process created by the computer account for another account
    "R688T": {**_688, "SubjectUserSid": "S-1-5-18", "SubjectUserName": "WS01$",
              "SubjectDomainName": "WORKGROUP", "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
              "TargetUserSid": f"{DOM}-1002", "TargetUserName": "bob", "TargetDomainName": "WS01"},
    "R799": {**_799, **ALICE, **GROUP},
    "R799S": {**_799, **GROUP, "SubjectUserSid": "-", "SubjectUserName": "-",
              "SubjectDomainName": ""},
    # a 4799 record without SubjectUserSid: the field it fills is absent
    "R799N": {**_799, **GROUP, "SubjectUserName": "alice", "SubjectDomainName": "WS01"},
    "RG24": {"TargetUserName": "jsmith", "SubjectUserName": "SYSTEM",
             "SubjectDomainName": "NT AUTHORITY", "LogonType": "3"},
    "RGFW": {**_799, **ALICE, **GROUP},
    # a session reconnect: the client's own address and name
    "C4778": {"AccountName": "jdoe", "AccountDomain": "EXAMPLE", "ClientName": "WKS-EXAMPLE04",
              "ClientAddress": "198.51.100.20", "LogonID": "0x3da309b"},
    # a ticket renewed: the account in UPN form, user@REALM
    "K4770": {"TargetUserName": "HOST01$@EXAMPLE.TEST", "TargetDomainName": "EXAMPLE.TEST",
              "ServiceName": "krbtgt", "IpAddress": "::ffff:192.0.2.10", "IpPort": "49152"},
    # a privileged service called: an id without rows of its own
    "W4673": {"SubjectLogonId": "0x3e7", "ServiceName": "LsaRegisterLogonProcess()"},
    "K4771": {"TargetUserName": "asmith", "TargetSid": f"{DOM}-1003", "IpAddress": "-",
              "IpPort": "0"},
    "N4776": {"TargetUserName": "asmith", "Workstation": "WKS-EXAMPLE05"},
    # a failed logon's status codes, a service's type and an account's flags
    "X4625": {"Status": "0xc000006d", "SubStatus": "0xc000006a"},
    "X4697": {"ServiceType": "0x10"},
    "X4720": {"NewUacValue": "0x15"},
    "X4738": {"NewUacValue": "0x210"},
    **{f"F{eid}": FULL for eid in _IDS},
}  # fmt: skip
RECORDS = {
    "R688D": _record(4688, PAYLOADS["R688D"]),
    "R688T": _record(4688, PAYLOADS["R688T"]),
    "R799": _record(4799, PAYLOADS["R799"]),
    "R799S": _record(4799, PAYLOADS["R799S"]),
    "R799N": _record(4799, PAYLOADS["R799N"]),
    "RG24": _record(4740, PAYLOADS["RG24"]),  # an id without rows
    "RGFW": _record(4799, PAYLOADS["RGFW"], channel="ForwardedEvents"),
    "C4778": _record(4778, PAYLOADS["C4778"]),
    "C4779": _record(4779, PAYLOADS["C4778"]),
    "K4771": _record(4771, PAYLOADS["K4771"]),
    "N4776": _record(4776, PAYLOADS["N4776"]),
    "K4770": _record(4770, PAYLOADS["K4770"]),
    "W4673": _record(4673, PAYLOADS["W4673"]),
    # a domain policy changed: the subject who changed it, nothing acted on
    "D4739": _record(4739, {**_BY, "DomainPolicyChanged": "Password", "DomainName": "WS01"}),
    **{f"X{eid}": _record(eid, PAYLOADS[f"X{eid}"]) for eid in (4625, 4697, 4720, 4738)},
    **{f"A{eid}": _record(eid, payload) for eid, payload in _ACTED.items()},
    **{f"F{eid}": _record(eid, FULL) for eid in _IDS},
    # a remote interactive logon, logoff or failure: the logon type
    **{f"T{eid}": _record(eid, {"LogonType": "10"}) for eid in (4624, 4625, 4634)},
    # a logon with no subject user information (MSL4624: the NULL SID), its name
    # the placeholder "-"
    "S4624": _record(4624, {**FULL, "SubjectUserName": "-"}),
    # ids no payload field is read from: each takes a constant or nothing
    **{f"N{eid}": _record(eid, {}) for eid in _CONST_IDS},
}
# the event logging service shut down (MSL1100): an empty UserData element
U1100 = _record(1100, None, provider=EVENTLOG)
U1100["Event"]["UserData"] = {
    "ServiceShutdown": {"#attributes": {"xmlns": "http://example.test/ns"}}
}
# a log cleared: its fields are in UserData
U1102 = _record(1102, None, provider=EVENTLOG)
U1102["Event"]["UserData"] = {
    "LogFileCleared": {
        "#attributes": {"xmlns": "http://example.test/ns"},
        "SubjectUserSid": f"{DOM}-1001",
        "SubjectUserName": "jdoe",
        "SubjectDomainName": "EXAMPLE",
        "SubjectLogonId": "0x1111111",
    }
}
ALL = {**RECORDS, "U1102": U1102, "U1100": U1100}  # fmt: skip

ROWS = [
    ("d-name", "R688D", "user.name", "alice"),
    ("d-domain", "R688D", "user.domain", "WS01"),
    ("d-id", "R688D", "user.id", f"{DOM}-1001"),
    ("d-eff-absent", "R688D", ("user.effective.name",), ABSENT),
    ("d-effdom-absent", "R688D", ("user.effective.domain",), ABSENT),
    # the NULL SID is a SID as written: only "-" is no value
    ("d-effid-null-sid", "R688D", "user.effective.id", "S-1-0-0"),
    ("d-proc", "R688D", "process.name", "cmd.exe"),
    ("d-exe", "R688D", "process.executable", "C:\\Windows\\System32\\cmd.exe"),
    ("d-pid", "R688D", "process.pid", 0x1A2C),
    ("d-cmd", "R688D", "process.command_line", "cmd.exe /c whoami"),
    ("d-ppid", "R688D", "process.parent.pid", 0x4F0),
    ("d-pexe", "R688D", "process.parent.executable", "C:\\Windows\\explorer.exe"),
    ("d-pname", "R688D", "process.parent.name", "explorer.exe"),
    ("d-cat", "R688D", "event.category", ["process"]),
    ("d-type", "R688D", "event.type", ["start"]),
    ("t-name", "R688T", "user.name", "WS01$"),
    ("t-eff", "R688T", "user.effective.name", "bob"),
    ("t-effdom", "R688T", "user.effective.domain", "WS01"),
    ("t-effid", "R688T", "user.effective.id", f"{DOM}-1002"),
    ("g-name", "R799", "user.name", "alice"),
    ("g-domain", "R799", "user.domain", "WS01"),
    ("g-id", "R799", "user.id", f"{DOM}-1001"),
    ("g-group", "R799", "group.name", "Administrators"),
    ("g-groupdom", "R799", "group.domain", "Builtin"),
    ("g-groupid", "R799", "group.id", "S-1-5-32-544"),
    ("g-eff-absent", "R799", ("user.effective.name",), ABSENT),
    ("g-pid", "R799", "process.pid", 0x1B40),
    ("g-type", "R799", "event.type", ["group", "info"]),
    ("s-name-absent", "R799S", ("user.name",), ABSENT),
    ("s-domain-absent", "R799S", ("user.domain",), ABSENT),
    ("s-group", "R799S", "group.name", "Administrators"),
    ("n-id-absent", "R799N", ("user.id",), ABSENT),
    ("n-name", "R799N", "user.name", "alice"),
    ("u-name", "RG24", "user.name", "jsmith"),
    ("u-no-eff", "RG24", ("user.effective.name",), ABSENT),
    ("u-no-new", "RG24", ("user.domain", "user.id", "group.name", "group.domain", "group.id",
                          "event.category", "event.type"), ABSENT),
    ("k-exact", "RGFW", ("group.name", "user.domain"), ABSENT),
    # the subject families
    ("s-actor", "F4720", "user.name", "jdoe"),
    ("s-actordom", "F4732", "user.domain", "EXAMPLE"),
    ("s-actorid", "F5140", "user.id", f"{DOM}-1001"),
    ("l-actor", "F4624", "user.name", "asmith"),
    ("l-actordom", "F4769", "user.domain", "EXAMPLE2"),
    ("l-actorid", "F4634", "user.id", f"{DOM}-1002"),
    ("l-actorsid", "K4771", "user.id", f"{DOM}-1003"),  # the second source
    ("l-no-subject", "F4624", ("user.effective.name",), ABSENT),
    # a logon's related.user also names its Subject, the account that reported
    # the logon (MSL4624), "-" left out as in every related.* list; only 4624 takes it
    ("l-related", "F4624", "related.user", ["asmith", "jdoe"]),
    ("l-related-subject-placeholder", "S4624", "related.user", ["asmith"]),
    ("l-related-4625", "F4625", "related.user", ["asmith"]),
    ("r-actor", "C4778", "user.name", "jdoe"),
    ("r-actordom", "C4779", "user.domain", "EXAMPLE"),
    ("e-actor", "U1102", "user.name", "jdoe"),
    ("e-actordom", "U1102", "user.domain", "EXAMPLE"),
    ("e-actorid", "U1102", "user.id", f"{DOM}-1001"),
    # process, network and run-as
    ("p-pid", "F4624", "process.pid", 0x1111),
    ("p-exe", "F4907", "process.executable", "C:\\Users\\jdoe\\Desktop\\sample.exe"),
    ("p-name", "F4907", "process.name", "sample.exe"),
    ("p-caller", "F4798", "process.executable", "C:\\Users\\jdoe\\Desktop\\caller.exe"),
    ("p-client", "F5379", "process.pid", 4660),
    ("n-ip", "F4648", "source.ip", "192.0.2.10"),  # the IPv4-mapped form
    ("n-client-ip", "C4778", "source.ip", "198.51.100.20"),
    ("n-port", "F4625", "source.port", 49152),
    ("n-skipped", "K4771", ("source.ip", "source.port"), ABSENT),
    ("n-wks", "F4624", "source.domain", "WKS-EXAMPLE02"),
    ("n-ntlm-wks", "N4776", "source.domain", "WKS-EXAMPLE05"),
    ("n-client", "C4779", "source.domain", "WKS-EXAMPLE04"),
    ("n-dest", "F4648", "destination.domain", "SRV-EXAMPLE03"),
    ("x-eff", "F4648", "user.effective.name", "asmith"),
    ("x-effdom", "F4648", "user.effective.domain", "EXAMPLE2"),
    # logon ids and services
    ("o-target", "F4624", "winlog.logon.id", "0x3333333"),
    ("o-subject", "F4672", "winlog.logon.id", "0x2222222"),
    ("o-failed", "F4625", "winlog.logon.id", "0x2222222"),  # no target logon id
    ("o-session", "C4778", "winlog.logon.id", "0x3da309b"),
    ("o-cleared", "U1102", "winlog.logon.id", "0x1111111"),
    ("o-no-rows", "W4673", "winlog.logon.id", "0x3e7"),
    ("v-service", "F4697", "service.name", "ExampleSvc"),
    # only the ids whose Microsoft page names ServiceName give a service
    ("v-no-rows", "W4673", ("service.name",), ABSENT),
    # a ticket renewed: the realm split from the name
    ("k-name", "K4770", "user.name", "HOST01$"),
    ("k-domain", "K4770", "user.domain", "EXAMPLE.TEST"),
    ("k-service", "K4770", "service.name", "krbtgt"),
    ("k-ip", "K4770", "source.ip", "192.0.2.10"),
    ("k-port", "K4770", "source.port", 49152),
    # accounts and groups changed
    ("a-target", "F4726", "user.target.name", "asmith"),
    ("a-targetdom", "F4738", "user.target.domain", "EXAMPLE2"),
    ("a-targetid", "F4720", "user.target.id", f"{DOM}-1003"),
    ("m-group", "F4728", "group.name", "asmith"),
    ("m-groupdom", "F4756", "group.domain", "EXAMPLE2"),
    ("m-groupid", "F4732", "group.id", f"{DOM}-1003"),
    ("m-member", "F4732", "user.target.id", f"{DOM}-1004"),
    # the constants
    ("c-auth", "F4624", "event.category", ["authentication"]),
    ("t-logon", "T4624", "winlog.logon.type", "RemoteInteractive"),
    ("t-failed", "T4625", "winlog.logon.type", "RemoteInteractive"),
    ("t-logoff", "T4634", "winlog.logon.type", "RemoteInteractive"),
    # special privileges assigned to a new logon (MSL4672): an admin-privilege
    # iam event (ECS817-E: iam's expected types include admin)
    ("c-privileges", "F4672", "event.category", ["iam"]),
    # an object's auditing settings changed (MSL4907): an iam and a configuration
    # change (ECS817-E: admin is an expected type of iam, change of both)
    ("c-auditing-settings", "F4907", "event.category", ["iam", "configuration"]),
    ("c-config", "F4697", "event.category", ["configuration"]),
    ("c-config-policy", "F4719", "event.category", ["configuration"]),
    ("c-share", "F5140", "event.category", ["network", "file"]),
    ("c-cleared", "U1102", "event.category", ["configuration"]),
    ("c-start", "F4768", "event.type", ["start"]),
    ("c-end", "F4647", "event.type", ["end"]),
    ("c-privileges-type", "F4672", "event.type", ["admin"]),
    ("c-auditing-settings-type", "F4907", "event.type", ["admin", "change"]),
    ("c-change", "F4719", "event.type", ["change"]),
    ("c-service-created", "F4697", "event.type", ["creation"]),
    ("c-create", "F4720", "event.type", ["user", "creation"]),
    ("c-uchange", "F4725", "event.type", ["user", "change"]),
    ("c-delete", "F4726", "event.type", ["user", "deletion"]),
    ("c-gchange", "F4756", "event.type", ["group", "change"]),
    ("c-uinfo", "F4798", "event.type", ["user", "info"]),
    ("c-access", "F5140", "event.type", ["access"]),
    # no Microsoft page, but its provider's message (a user's read of the stored
    # credentials) is an iam event about a user that changes nothing
    ("c-cred", "F5379", "event.category", ["iam"]),
    ("c-cred-type", "F5379", "event.type", ["user", "info"]),
    ("c-deletion", "U1102", "event.type", ["deletion"]),
]  # fmt: skip
# each id's category and type, compared as sets: its Microsoft event page,
# and the event types ECS expects for the category
CATEGORISED = [
    ("F4611", ["iam"], ["admin", "change"]),
    ("F4672", ["iam"], ["admin"]),
    ("F4907", ["iam", "configuration"], ["admin", "change"]),
    ("F4697", ["configuration"], ["creation"]),
    ("F5379", ["iam"], ["user", "info"]),
    ("C4778", ["session"], ["start"]),
    ("C4779", ["session"], ["end"]),
    # the provider's message for each (MAN-SEC; MSL1100) and the types ECS817-E
    # expects for its category: system security access granted to an account,
    # removed from one, the per-user audit policy table created
    ("N4717", ["iam", "configuration"], ["admin", "change"]),
    ("N4718", ["iam", "configuration"], ["admin", "deletion"]),
    ("N4902", ["iam", "configuration"], ["admin", "creation"]),
    # the Windows Firewall service, then its driver, started
    ("N5024", ["process"], ["start"]),
    ("N5033", ["driver"], ["start"]),
    # vault credentials read: a user's, changing nothing
    ("N5382", ["iam"], ["user", "info"]),
    # the event logging service shut down
    ("U1100", ["process"], ["end"]),
    # boot configuration loaded, key file and migration operations, a cryptographic
    # operation, the FIPS self-tests: no category or type
    *((f"N{eid}", [], []) for eid in (4826, 5058, 5059, 5061, 6417)),
]  # fmt: skip
# each id whose Microsoft page names the subject and its logon id
ROWS += [
    (f"a-{eid}-{field}", f"A{eid}", field, want)
    for eid in _ACTED
    for field, want in (("user.name", "alice"), ("user.domain", "WS01"),
                        ("user.id", f"{DOM}-1001"), ("winlog.logon.id", "0x30d5f"),
                        ("event.category", ["iam"]), ("event.type", _TYPES[eid]))
]  # fmt: skip
# the account acted on, where the page names it
ROWS += [
    (f"a-{eid}-{field}", f"A{eid}", field, want)
    for eid in _ACCOUNT_IDS
    for field, want in (("user.target.name", "asmith"), ("user.target.domain", "EXAMPLE"),
                        ("user.target.id", f"{DOM}-1005"))
]  # fmt: skip
# the group acted on; a group is no account acted on
ROWS += [
    (f"a-{eid}-{field}", f"A{eid}", field, want)
    for eid in _GROUP_IDS
    for field, want in (("group.name", "Auditors"), ("group.domain", "EXAMPLE"),
                        ("group.id", f"{DOM}-1007"),
                        (("user.target.name", "user.target.domain"), ABSENT))
]  # fmt: skip
# a member added to or taken out of a local group is the account acted on
ROWS += [
    ("a-4733-member", "A4733", "user.target.id", f"{DOM}-1006"),
    ("a-4731-no-member", "A4731", ("user.target.id",), ABSENT),
]
# a code's text, and a flags value's names, from the cited table
ROWS += [
    ("x-failure-status", "X4625", "winlog.logon.failure.status",
     "This is either due to a bad username or authentication information"),
    ("x-failure-sub-status", "X4625", "winlog.logon.failure.sub_status",
     "User logon with misspelled or bad password"),
    ("x-service-type", "X4697", "service.type", "Win32 Own Process"),
    ("x-uac-created", "X4720", "winlog.event_data.NewUACList",
     ["USER_ACCOUNT_DISABLED", "USER_PASSWORD_NOT_REQUIRED", "USER_NORMAL_ACCOUNT"]),
    ("x-uac-changed", "X4738", "winlog.event_data.NewUACList",
     ["USER_NORMAL_ACCOUNT", "USER_DONT_EXPIRE_PASSWORD"]),
]  # fmt: skip
# a rename: the target is the account as it stood, the change its new name
ROWS += [
    ("a-4781-target-name", "A4781", "user.target.name", "asmith"),
    ("a-4781-target-domain", "A4781", "user.target.domain", "EXAMPLE"),
    ("a-4781-target-id", "A4781", "user.target.id", f"{DOM}-1005"),
    ("a-4781-new-name", "A4781", "user.changes.name", "asmith2"),
    ("a-4781-related", "A4781", "related.user", ["alice", "asmith", "asmith2"]),
]
# a domain policy changed (MSL4739): the subject is who acted, never a run-as
ROWS += [
    ("p-4739-name", "D4739", "user.name", "alice"),
    ("p-4739-domain", "D4739", "user.domain", "WS01"),
    ("p-4739-id", "D4739", "user.id", f"{DOM}-1001"),
    ("p-4739-logon", "D4739", "winlog.logon.id", "0x30d5f"),
    ("p-4739-no-effective", "D4739", ("user.effective.name",), ABSENT),
    ("p-4739-related", "D4739", "related.user", ["alice"]),
]


@pytest.mark.parametrize("rec, field, want", [r[1:] for r in ROWS], ids=[r[0] for r in ROWS])
def test_each_record_names_who_acted(rec, field, want):
    doc = normalize_event(ALL[rec])
    if want is ABSENT:
        assert {f: doc[f] for f in field if f in doc} == {}
    else:
        assert doc.get(field) == want


@pytest.mark.parametrize("rec, category, kind", CATEGORISED, ids=[r[0] for r in CATEGORISED])
def test_each_id_takes_the_category_and_type_its_page_supports(rec, category, kind):
    doc = normalize_event(ALL[rec])
    got = (set(doc.get("event.category") or ()), set(doc.get("event.type") or ()))
    assert got == (set(category), set(kind))


# the message tokens these records carry, each as its text (msobjs.dll)
_TOKEN_TEXTS = {("TokenElevationType", "%%1936"): "TokenElevationTypeDefault (1)"}


@pytest.mark.parametrize("rec", list(RECORDS), ids=[f"raw-{r}" for r in RECORDS])
def test_the_event_data_is_kept_as_it_was_but_a_message_token_holds_its_text(rec):
    sent = RECORDS[rec]["Event"]["EventData"]
    want = {k: _TOKEN_TEXTS.get((k, v), v) if isinstance(v, str) else v for k, v in sent.items()}
    assert normalize_event(RECORDS[rec])["winlog.event_data"] == want


def test_an_empty_command_line_is_absent_where_a_row_writes_it():
    doc = normalize_event(_record(4688, {**PAYLOADS["R688D"], "CommandLine": ""}))
    assert "process.command_line" not in doc


def test_a_source_its_transform_makes_nothing_of_gives_way_to_the_next():
    """IpAddress "::" is not a skip value, but no address: source.ip is the
    row's next source, ClientAddress."""
    doc = normalize_event(_record(4778, {**PAYLOADS["C4778"], "IpAddress": "::"}))
    assert doc["source.ip"] == "198.51.100.20"


@pytest.mark.parametrize("rec", list(ALL))
def test_every_field_written_is_in_the_template(rec):
    doc = normalize_event(ALL[rec])
    objects = ("winlog.event_data", "winlog.user_data")  # their fields: the template's rules
    assert [f for f in doc if f not in TPROPS and f not in objects] == []


def _table_rows():
    """The shipped table's rows as lists of cells, or None when it is missing."""
    if not TSV.is_file():
        return None
    return [line.split("\t") for line in TSV.read_text().splitlines() if line]


def _names(target, field):
    """Whether a row's target names the field, a {n} target naming each index."""
    return re.fullmatch(re.escape(target).replace(re.escape("{n}"), r"\d+"), field) is not None


def test_table_covered():
    """Every row of the table has a row above, or a row of the ECS parity
    tests, that expects a value from it."""
    rows = _table_rows()
    assert rows is not None
    keyed = {(c[0], c[1], int(i)) for c in rows[1:] if len(c) > 3 and c[2] != "*"
             for i in c[2].split(",")}  # fmt: skip
    expected = set()
    sources = [(ALL[rec], field, want) for _, rec, field, want in ROWS]
    sources += [(rec, field, want) for _, rec, field, want in PARITY_ROWS if want is not None]
    sources += [(ALL[rec], field, want) for rec, category, kind in CATEGORISED
                for field, want in (("event.category", category), ("event.type", kind))
                ]  # fmt: skip
    for rec, field, want in sources:
        system = rec["Event"]["System"]
        if want is not ABSENT:
            provider = system["Provider"]["#attributes"]["Name"]
            key = (system["Channel"], provider, system["EventID"])
            expected.add((*key, field))
            # an id without rows of its own takes its channel and provider's `*` rows
            if key not in keyed:
                expected.add((*key[:2], "*", field))
    # the rows every record without rows of its own takes: the generic test
    expected |= {("*", "*", "*", f) for want in (_WANT, _WANT2)
                 for f, w in zip(O2_FIELDS, want) if w is not ABSENT}  # fmt: skip
    # the message token rows: the parity tests' token fields, the text and the raw
    expected |= {("Security", AUD, eid, f"winlog.event_data.{f}{raw}")
                 for eid, fields in MSOBJS.items() for f in fields
                 for raw in ("", "Raw")}  # fmt: skip
    uncovered = [
        c for c in rows[1:]
        if len(c) > 3
        and not any(e[:3] == (c[0], c[1], i if i == "*" else int(i)) and _names(c[3], e[3])
                    for i in c[2].split(",") for e in expected)
    ]  # fmt: skip
    assert uncovered == []


# a DOMAIN\name split splits a string; any other value is the name as it
# was given, with no domain
def test_a_split_of_a_value_that_is_no_string_keeps_it_as_the_name():
    value = {"#text": "x", "#attributes": {"a": "1"}}
    split = (normalize._transform("name")(value), normalize._transform("domain")(value))
    assert split == (value, None)


def _names_a_transform(name):
    try:
        normalize._transform(name)
    except KeyError:
        return False
    return True


# a transform ships with the row that names it: no row names these
@pytest.mark.parametrize("name", ["list", "split_args", "realm_domain"])
def test_a_transform_no_row_names_is_not_offered(name):
    named = {c[6] for c in _table_rows()[1:]}
    assert (name in named, _names_a_transform(name)) == (False, False)


# the fields ECS defines as arrays that a const row may write: the event
# categorisation fields (ECS "Event Fields": event.category, event.type)
ECS_ARRAYS = {"event.category", "event.type"}


def test_a_const_row_writes_a_field_ecs_defines_as_a_list():
    rows = _table_rows()[1:]
    assert sorted({c[3] for c in rows if c[6] == "const"} - ECS_ARRAYS) == []


def test_table_valid():
    rows = _table_rows()
    problems = ["no table"] if rows is None else []
    if rows is not None:
        if rows[0] != HEADER:
            problems.append(f"header {rows[0]}")
        for n, cells in enumerate(rows[1:], 2):
            if len(cells) != 8:
                problems.append(f"line {n}: {len(cells)} cells")
            elif (
                not _names_a_transform(cells[6])
                or not cells[7].strip()
                or not all(i.isdigit() or i == "*" for i in cells[2].split(","))
            ):
                problems.append(f"line {n}: {cells}")
        problems += [] if len(rows) > 1 else ["no rows"]
    assert problems == []


def _in_place(cells) -> bool:
    """Whether a row's target is the event-data field it reads: the row writes
    that field in place, mapped as the raw event data is."""
    return cells[3].removeprefix("winlog.event_data.") in cells[4].split(",")


_IN_PLACE_TARGETS = {c[3] for c in (_table_rows() or [[]])[1:] if _in_place(c)}
# the message tokens as stored, each its own property of the template
TOKEN_RAW = sorted({c[3] for c in (_table_rows() or [[]])[1:] if c[6:7] == ["tokens_raw"]})
# the (provider, event id, field) a row may write though _derive writes the
# field too: _derive fills these only from dns.question.name and file.path,
# which these Sysmon events don't carry
ROW_WRITTEN_DERIVED = {
    ("Microsoft-Windows-Sysmon", "3", "network.protocol"),
    ("Microsoft-Windows-Sysmon", "17", "file.name"),
    ("Microsoft-Windows-Sysmon", "18", "file.name"),
}


def test_every_target_is_in_the_template_and_none_is_derived():
    """A {n} target is in the template when its own rule, ahead of the raw
    event-data rule, maps its fields; a target written in place takes the raw
    event-data rule. A row writes no field _derive writes, but for the events
    named above, where _derive leaves the row's value as it is."""
    rows = _table_rows()[1:]
    targets = {c[3] for c in rows if not _in_place(c)}
    absent = [t for t in targets if t not in TPROPS
              and _resolve(NARROW, t.replace("{n}", "0")) is None]  # fmt: skip
    in_place = {c[3] for c in rows if _in_place(c)}
    unruled = [t for t in in_place if t in TPROPS or _resolve(NARROW + [RAW], t) != RAW_MAPPING]
    derived = {(c[1], i, c[3]) for c in rows if c[3] in DERIVED for i in c[2].split(",")}
    assert (sorted(absent), sorted(unruled), sorted(derived - ROW_WRITTEN_DERIVED)) == ([], [], [])
    kept = []
    for _, eid, field in sorted(ROW_WRITTEN_DERIVED):
        doc = {**normalize_event(_sysmon_record(int(eid))), field: "row-value"}
        normalize._derive(doc)
        kept.append((eid, doc[field], sorted(doc.keys() & {"dns.question.name", "file.path"})))
    assert kept == [(eid, "row-value", []) for _, eid, _ in sorted(ROW_WRITTEN_DERIVED)]


# documents that between them reach every branch of _derive: the derivation
# rows' own, and one with the inputs those rows leave out
_REACH = [r[1] for r in DERIVE_ROWS] + [
    {"process.executable": "C:\\a.exe", "process.parent.executable": "C:\\p.exe",
     "process.command_line": "a.exe -x", "file.path": "C:\\d\\f.txt",
     "file.hash.sha256": "ab", "user.name": "u"},
]  # fmt: skip


def _derived_fields() -> set[str]:
    """Every field _derive writes over the documents that reach its branches."""
    written = set()
    for doc in _REACH:
        before, doc = set(doc), dict(doc)
        normalize._derive(doc)
        written |= set(doc) - before
    return written


def test_the_derived_set_is_every_field_derive_writes():
    assert sorted(_derived_fields()) == sorted(DERIVED)


@pytest.mark.parametrize(
    "field", sorted({c[3] for c in (_table_rows() or [[]])[1:]} | _derived_fields())
)
def test_every_field_the_table_or_derive_writes_is_declared_with_its_type(field):
    field_0 = field.replace("{n}", "0")
    typed = RAW_MAPPING["type"] if field in _IN_PLACE_TARGETS else _typed(field_0)
    assert typed == TYPES.get(field, "keyword")


@pytest.mark.parametrize("target", TARGETS)
def test_template_keyword(target):
    assert TPROPS.get(target, {}).get("type") == "keyword"


# --- what each transform makes of a value -----------------------------------

# the eight lines a Windows PowerShell 400/403/600 detail block ends with
_END = ("\n\tEngineVersion=5\n\tRunspaceId=r\n\tPipelineId=\n\tCommandName=\n\tCommandType="
        "\n\tScriptName=\n\tCommandPath=\n\tCommandLine=\n")  # fmt: skip


# a PowerShell 4100/4103 ContextInfo block: "Key = Value" lines with CRLF ends, the
# host's command line (Host Application) up to the eleven lines it ends with
def _ci(app="x", connected="", script=""):
    tail = [("Engine Version", "5"), ("Runspace ID", "r"), ("Pipeline ID", "4"),
            ("Command Name", "Get-Item"), ("Command Type", "Cmdlet"), ("Script Name", script),
            ("Command Path", ""), ("Sequence Number", "21"), ("User", "EXAMPLE\\user"),
            ("Connected User", connected), ("Shell ID", "Microsoft.PowerShell")]  # fmt: skip
    head = "        Severity = Informational\r\n        Host Name = ConsoleHost\r\n"
    return (
        head
        + f"        Host Application = {app}\r\n"
        + "".join(f"        {k} = {v}\r\n" for k, v in tail)
    )


_CI_PLANT = "a\r\n        Engine Version = 9\r\n        Shell ID = evil"
# blocks whose lines after the command line vary: a key missing, two keys
# swapped, keys no block writes (one between the eleven, one after them). Each
# names a script and a Connected User, so their absence is seen
_CI_NAMED = {"connected": "EXAMPLE\\admin", "script": "C:\\example\\a.ps1"}
_CI_FULL = _ci(**_CI_NAMED)
_CI_DROP = "        Command Name = Get-Item\r\n"
_CI_MISSING = _CI_FULL.replace(_CI_DROP, "")
_CI_SWAPPED = (_CI_FULL.replace("Engine Version = 5", "@")
               .replace("Shell ID = Microsoft.PowerShell", "Engine Version = 5")
               .replace("@", "Shell ID = Microsoft.PowerShell"))  # fmt: skip
_CI_EXTRA = (_CI_FULL.replace("Pipeline ID = 4\r\n", "Pipeline ID = 4\r\n        Foo Bar = 1\r\n")
             + "        Baz = 2\r\n")  # fmt: skip
_CI_SHORT = "        Host Application = a\r\n        Engine Version = 5\r\n"
_CI_PLANT_DROP = _ci(app=_CI_PLANT, **_CI_NAMED).replace(_CI_DROP, "")
# a block lacking its own User line whose command line ends in one; a whole
# block whose command line holds lines naming two of the eleven
_CI_USER_DROP = (_ci(app="x\r\n        User = evil", **_CI_NAMED)
                 .replace("        User = EXAMPLE\\user\r\n", ""))  # fmt: skip
_CI_USER_WHOLE = _ci(app="x\r\n        User = evil\r\n        Shell ID = evil")
# a block with no command line line; a whole block whose lines before the
# command line name one of the eleven
_CI_NO_APP = _CI_FULL.replace("        Host Application = x\r\n", "")
_CI_HEAD_USER = _CI_FULL.replace(
    "        Host Name = ConsoleHost\r\n", "        Host Name = h\r\n        User = EVIL\\x\r\n"
)
# a User line before the command line in a block missing one of the eleven
_CI_HEAD_USER_MISSING = _CI_HEAD_USER.replace(_CI_DROP, "")
_CI_NOT_WHOLE = [_CI_MISSING, _CI_SWAPPED, _CI_EXTRA, _CI_PLANT_DROP, _CI_USER_DROP, _CI_NO_APP,
                 _CI_HEAD_USER_MISSING]  # fmt: skip


def _ci_rest(block):
    """A block's command line when it runs to the block's end, its breaks as LF."""
    return block.replace("\r\n", "\n").rstrip().partition("Host Application = ")[2]


# the pipeline's details as the captures write them: a value over lines (a file
# stream's text; a type's source code, one of its lines shaped like an item)
_SET_CONTENT = (
    'CommandInvocation(Set-Content): "Set-Content"\r\n'
    'ParameterBinding(Set-Content): name="Path"; value="C:\\example\\a.txt"\r\n'
    'ParameterBinding(Set-Content): name="Value"; value="[ZoneTransfer]\r\nZoneId=3"\r\n'
)
_ADD_TYPE = ('CommandInvocation(Add-Type): "Add-Type"\r\n'
             'ParameterBinding(Add-Type): name="MemberDefinition"; value="\r\n'
             '    [DllImport("user32.dll")]\r\n'
             "    public static extern bool Foo(int bar);\r\n"
             "\r\n"
             'Foo(bar): baz"\r\n'
             'ParameterBinding(Add-Type): name="Name"; value="Win32"\r\n')  # fmt: skip
_CI_ITEM = {"type": "CommandInvocation"}
_PB_ITEM = {"type": "ParameterBinding"}

TRANSFORMS = [
    ("none", "-x-", "-x-"), ("hex", "0x1a2c", 0x1A2C), ("hex", "1A2C", 0x1A2C),
    ("hex", "zz", None), ("int", "4660", 4660), ("int", "0x10", 16),
    ("int", {"#text": "5"}, 5), ("int", "x", None), ("bool", "true", True),
    ("bool", "FALSE", False), ("bool", "1", None), ("lower", "ExAmple", "example"),
    ("ip", "::ffff:192.0.2.10", "192.0.2.10"), ("ip", "2001:db8::10", "2001:db8::10"),
    ("ip", " 192.0.2.10 ", "192.0.2.10"), ("ip", "-", None), ("ip", "LOCAL", None),
    ("ip", "not-an-ip", "not-an-ip"), ("name", "EXAMPLE\\jdoe", "jdoe"),
    ("name", "jdoe", "jdoe"), ("name", "EXAMPLE\\", None),
    ("domain", "EXAMPLE\\jdoe", "EXAMPLE"), ("domain", "jdoe", None),
    ("realm_name", "HOST01$@EXAMPLE.TEST", "HOST01$"), ("realm_name", "jdoe", "jdoe"),
    ("realm_name", "@EXAMPLE.TEST", None), ("realm_name", "a@b@EXAMPLE.TEST", "a@b"),
    ("guid", "a0c1853b-5c40-4b15-8766-3cf1c58f985a", "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}"),
    ("guid", "{4cd97b22-0e9a-63b3-1d00-000000001300}", "{4CD97B22-0E9A-63B3-1D00-000000001300}"),
    ("guid", "{4CD97B22-0E9A-63B3-1D00-000000001300}", "{4CD97B22-0E9A-63B3-1D00-000000001300}"),
    ("guid", "not-a-guid", "not-a-guid"), ("guid", " ", None),
    ("kv:HostName", "\tHostName=ConsoleHost\r\n\tHostVersion=5.1\r\n", "ConsoleHost"),
    ("kv:Host Name", "        Host Name = ConsoleHost\r\n        Host ID = 7\r\n", "ConsoleHost"),
    ("kv:HostName", "\tHostVersion=5.1\r\n", None), ("kv:HostName", "\tHostName=\r\n", None),
    # the command line runs up to the eight lines the block ends with, its
    # breaks as written
    ("kv:HostApplication", "\tHostApplication=a \"b\nc\"" + _END, "a \"b\nc\""),
    ("kv:EngineVersion", "\tHostApplication=a\nb" + _END, "5"),
    ("kv:PipelineId", "\tHostApplication=a" + _END, None),
    # any other value is its own line
    ("kv:Host Name", "        Host Name = a\r\n  b\r\n        Host ID = 7\r\n", "a"),
    # a line inside the command line that looks like a key, known or not, is the
    # command line's; the eight lines at the end give their keys' values
    ("kv:HostApplication", "\tHostApplication=x\n\tFoo=1\n\tEngineVersion=2\n\tRunspaceId=r1"
     + _END, "x\n\tFoo=1\n\tEngineVersion=2\n\tRunspaceId=r1"),
    ("kv:EngineVersion", "\tHostApplication=x\n\tEngineVersion=2\n\tRunspaceId=r1" + _END, "5"),
    ("kv:RunspaceId", "\tHostApplication=x\n\tEngineVersion=2\n\tRunspaceId=r1" + _END, "r"),
    ("kv:HostApplication", "\tHostName=h\n\tHostApplication=x\n\tHostName=evil" + _END,
     "x\n\tHostName=evil"),
    ("kv:HostName", "\tHostName=h\n\tHostApplication=x\n\tHostName=evil" + _END, "h"),
    # a block that doesn't end with the eight lines: the command line is the rest
    # of the block, and the eight have no value (a key missing, repeated, or out
    # of order)
    ("kv:HostApplication", "\tHostApplication=a\n\tEngineVersion=5", "a\n\tEngineVersion=5"),
    ("kv:EngineVersion", "\tHostApplication=a\n\tEngineVersion=5", None),
    ("kv:EngineVersion", "\tHostApplication=a\n\tEngineVersion=9" + _END.replace(
        "\n\tPipelineId=", ""), None),
    ("kv:RunspaceId", "\tHostApplication=a" + _END.replace("CommandType=", "RunspaceId=q"),
     None),
    ("kv:HostName", "\tHostName=h\n\tHostApplication=a\n\tEngineVersion=5", "h"),
    # ContextInfo: each line's value; the command line's breaks as LF, and its
    # lines that look like the block's keys its own
    ("ctx:Host Name", _ci(), "ConsoleHost"), ("ctx:Shell ID", _ci(), "Microsoft.PowerShell"),
    ("ctx:Host Application", _ci(app="a\r\n  b"), "a\n  b"),
    ("ctx:Host Application", _ci(app=_CI_PLANT), _CI_PLANT.replace("\r\n", "\n")),
    ("ctx:Engine Version", _ci(app=_CI_PLANT), "5"),
    ("ctx:Shell ID", _ci(app=_CI_PLANT), "Microsoft.PowerShell"),
    ("ctx:Script Name", _ci(), None), ("ctx:Connected User", _ci(), None),
    # the eleven keys have values only from a whole block: its last eleven lines
    # the eleven keys, one each, in the order every captured block writes them.
    # Any other block (a key missing, two swapped, a key no block writes) gives
    # none of the eleven a value, and its command line runs to the block's end
    ("ctx:Engine Version", _CI_SHORT, None),
    ("ctx:Host Application", _CI_SHORT, "a\n        Engine Version = 5"),
    ("ctx:Host Application", _CI_MISSING, _ci_rest(_CI_MISSING)),
    ("ctx:Command Name", _CI_MISSING, None), ("ctx:Engine Version", _CI_MISSING, None),
    ("ctx:User", _CI_MISSING, None), ("ctx:Host Name", _CI_MISSING, "ConsoleHost"),
    ("ctx:Host Application", _CI_PLANT_DROP, _ci_rest(_CI_PLANT_DROP)),
    ("ctx:Engine Version", _CI_PLANT_DROP, None), ("ctx:Shell ID", _CI_PLANT_DROP, None),
    ("ctx:Host Application", _CI_SWAPPED, _ci_rest(_CI_SWAPPED)),
    ("ctx:Engine Version", _CI_SWAPPED, None), ("ctx:Shell ID", _CI_SWAPPED, None),
    ("ctx:Host Application", _CI_EXTRA, _ci_rest(_CI_EXTRA)),
    ("ctx:Pipeline ID", _CI_EXTRA, None), ("ctx:Shell ID", _CI_EXTRA, None),
    ("ctx:Foo Bar", _CI_EXTRA, None), ("ctx:Baz", _CI_EXTRA, None),
    # the block's own User line missing and its command line ending in one: no
    # user, and that line is the command line's
    ("ctx:User", _CI_USER_DROP, None), ("ctx:User|name", _CI_USER_DROP, None),
    ("ctx:Host Application", _CI_USER_DROP, _ci_rest(_CI_USER_DROP)),
    # a whole block: each of the eleven from its own line, the command line's
    # lines naming them the command line's
    ("ctx:User", _CI_USER_WHOLE, "EXAMPLE\\user"),
    ("ctx:Shell ID", _CI_USER_WHOLE, "Microsoft.PowerShell"),
    ("ctx:Host Application", _CI_USER_WHOLE,
     "x\n        User = evil\n        Shell ID = evil"),
    # a whole block's script and Connected User; no other block gives either,
    # nor a remote session's User
    ("ctx:Script Name", _CI_FULL, "C:\\example\\a.ps1"),
    ("ctx:Connected User", _CI_FULL, "EXAMPLE\\admin"),
    ("ctx_remote:User", _CI_FULL, "EXAMPLE\\user"),
    *[(f"ctx:{key}", block, None) for block in _CI_NOT_WHOLE
      for key in ("Script Name", "Connected User", "User")],
    *[("ctx_remote:User", block, None) for block in _CI_NOT_WHOLE],
    # no command line: no value for it or the eleven; the lines before it as ever
    ("ctx:Host Application", _CI_NO_APP, None), ("ctx:Shell ID", _CI_NO_APP, None),
    ("ctx:Engine Version", _CI_NO_APP, None), ("ctx:Host Name", _CI_NO_APP, "ConsoleHost"),
    # the lines before the command line give only their own keys: the eleven
    # come from the block's own lines
    ("ctx:User", _CI_HEAD_USER, "EXAMPLE\\user"), ("ctx:User|name", _CI_HEAD_USER, "user"),
    ("ctx:Host Name", _CI_HEAD_USER, "h"),
    # that line in a block missing one of the eleven: no user, the command line
    # runs to the block's end
    ("ctx:User|name", _CI_HEAD_USER_MISSING, None),
    ("ctx:Host Name", _CI_HEAD_USER_MISSING, "h"),
    ("ctx:Host Application", _CI_HEAD_USER_MISSING, _ci_rest(_CI_HEAD_USER_MISSING)),
    # a remote session's value: only when the block names a Connected User
    ("ctx_remote:User", _ci(), None),
    ("ctx_remote:User", _ci(connected="EXAMPLE\\admin"), "EXAMPLE\\user"),
    # a transform's steps, each applied to what the one before it made
    ("ctx:Sequence Number|int", _ci(), 21), ("ctx:User|name", _ci(), "user"),
    ("ctx:User|domain", _ci(), "EXAMPLE"), ("ctx:Connected User|name", _ci(), None),
    ("ctx_remote:User|name", _ci(connected="EXAMPLE\\admin"), "user"),
    ("kv:SequenceNumber|int", "\tSequenceNumber=13\r\n", 13),
    ("kv:SequenceNumber|int", "\tSequenceNumber=\r\n", None),
    # the pipeline's details: a list, one object per item, its name and value as
    # written, quotes and whitespace kept. A line of a kind the records write
    # (CommandInvocation, ParameterBinding, TerminatingError) is an item; any
    # other line, blank ones too, is an object of its own, its value alone
    ("invocation_details", 'CommandInvocation(Get-Date): "Get-Date"\r\n',
     [{**_CI_ITEM, "related_command": "Get-Date", "value": '"Get-Date"'}]),
    ("invocation_details", 'ParameterBinding(Get-Item): name="Path"; value="a"; b"\n',
     [{**_PB_ITEM, "related_command": "Get-Item", "name": '"Path"', "value": '"a"; b"'}]),
    ("invocation_details", 'ParameterBinding(Write-Host): name="Object"; value="  a  "  \r\n',
     [{**_PB_ITEM, "related_command": "Write-Host", "name": '"Object"', "value": '"  a  "  '}]),
    ("invocation_details", 'ParameterBinding(Out-Default): "x"',
     [{**_PB_ITEM, "related_command": "Out-Default", "value": '"x"'}]),
    ("invocation_details", "CommandInvocation(Get-Date): Get-Date",
     [{**_CI_ITEM, "related_command": "Get-Date", "value": "Get-Date"}]),
    ("invocation_details", 'TerminatingError(Get-Item): "Cannot find path"\r\n',
     [{"type": "TerminatingError", "related_command": "Get-Item",
       "value": '"Cannot find path"'}]),
    ("invocation_details", _SET_CONTENT,
     [{**_CI_ITEM, "related_command": "Set-Content", "value": '"Set-Content"'},
      {**_PB_ITEM, "related_command": "Set-Content", "name": '"Path"',
       "value": '"C:\\example\\a.txt"'},
      {**_PB_ITEM, "related_command": "Set-Content", "name": '"Value"',
       "value": '"[ZoneTransfer]'},
      {"value": 'ZoneId=3"'}]),
    ("invocation_details", _ADD_TYPE,
     [{**_CI_ITEM, "related_command": "Add-Type", "value": '"Add-Type"'},
      {**_PB_ITEM, "related_command": "Add-Type", "name": '"MemberDefinition"', "value": '"'},
      {"value": '    [DllImport("user32.dll")]'},
      {"value": "    public static extern bool Foo(int bar);"},
      {"value": ""},
      {"value": 'Foo(bar): baz"'},
      {**_PB_ITEM, "related_command": "Add-Type", "name": '"Name"', "value": '"Win32"'}]),
    # lines before any item: one object each, its value as written; a blank line
    # inside the details is an object too, its value empty; the blank lines at the
    # start and end are dropped
    ("invocation_details", "x\r\n\r\n  y z\r\n",
     [{"value": "x"}, {"value": ""}, {"value": "  y z"}]),
    ("invocation_details", "\r\n\r\nx\r\n  \r\ny\r\n\r\n",
     [{"value": "x"}, {"value": "  "}, {"value": "y"}]),
    ("invocation_details", "\r\n", None), ("invocation_details", "  \r\n", None),
    # a command's text: its line ends as LF, its leading whitespace kept
    ("text_lines_lead", "  Get-Date\r\n", "  Get-Date"),
    ("text_lines_lead", "\r\n  a\r\n    b  \r\n", "\n  a\n    b"),
    ("text_lines_lead", " \r\n", None), ("text_lines", "  a\r\n  b \r\n", "a\n  b"),
    ("hashes:md5", "MD5=12BBD805189F0097AC8014343A02BCEF,SHA256=AA",
     "12bbd805189f0097ac8014343a02bcef"),
    ("hashes:SHA256", "MD5=12,SHA256=AB", "ab"), ("hashes:imphash", "SHA1=12,IMPHASH=CD", "cd"),
    ("hashes:sha1", "MD5=12,SHA256=AB", None),
]  # fmt: skip
# a command line's process.args is the split shell32.CommandLineToArgvW gave
# each line on Windows 11 (the measured rows), and a line with "" inside
# quotes; a blank line has no arguments
W11 = json.loads((Path(__file__).parent / "fixtures" / "argv_windows11.json").read_text())
ARGS = [(r["s"], r["argv"]) for r in W11["rows"]] + [
    ('a "x""y z"', ["a", 'x"y', "z"]),
    (" \t", None),
    ("", None),
]  # fmt: skip


@pytest.mark.parametrize("value, want", ARGS)
def test_a_command_line_splits_as_windows_splits_it(value, want):
    doc = {"process.command_line": value}
    normalize._derive(doc)
    assert doc.get("process.args") == want


@pytest.mark.parametrize("name, value, want", TRANSFORMS)
def test_each_transform(name, value, want):
    assert normalize._transform(name)(value) == want


# 800's context block, read from its end: the pipeline's command line (the
# record's first item), then EngineVersion, RunspaceId, PipelineId, ScriptName,
# then the host's command line up to them
def _ctx(app="x", command="a"):
    head = f"\tHostName=h\n\tHostId=i\n\tHostApplication={app}\n\tEngineVersion=5\n"
    return head + f"\tRunspaceId=r\n\tPipelineId=1\n\tScriptName=\n\tCommandLine={command}\n "


_PLANT = "\n\tEngineVersion=9\n\tRunspaceId=q\n\tPipelineId=9\n\tScriptName=s\n\tCommandLine=c"


@pytest.mark.parametrize("key, block, command, want", [
    ("HostName", _ctx(), "a", "h"), ("HostId", _ctx(), "a", "i"),
    ("HostApplication", _ctx(), "a", "x"), ("EngineVersion", _ctx(), "a", "5"),
    ("RunspaceId", _ctx(), "a", "r"), ("PipelineId", _ctx(), "a", "1"),
    ("ScriptName", _ctx(), "a", None), ("CommandLine", _ctx(), "a", None),
    # an empty pipeline command line (no first item)
    ("PipelineId", _ctx(command=""), None, "1"),
    # key lines inside the host's command line are its own
    ("HostApplication", _ctx(app="x" + _PLANT), "a", "x" + _PLANT),
    ("PipelineId", _ctx(app="x" + _PLANT), "a", "1"),
    ("EngineVersion", _ctx(app="x" + _PLANT), "a", "5"),
    ("RunspaceId", _ctx(app="x" + _PLANT), "a", "r"),
    ("PipelineId", _ctx(app="x\n\tPipelineId=9\n\tCommandLine=c"), "a", "1"),
    # and inside the pipeline's command line
    ("PipelineId", _ctx(command="a" + _PLANT), "a" + _PLANT, "1"),
    ("HostApplication", _ctx(command="a" + _PLANT), "a" + _PLANT, "x"),
    # a block whose end isn't the first item's text, or not that shape: nothing
    ("PipelineId", _ctx(), "b", None),
    ("PipelineId", "\tHostApplication=x\n\tPipelineId=1\n\tCommandLine=a", "a", None),
    ("HostName", "\tHostName=h\n\tEngineVersion=5\n\tRunspaceId=r\n\tPipelineId=1\n"
     "\tScriptName=\n\tCommandLine=a", "a", None),
])  # fmt: skip
def test_the_800_context_block_is_read_from_its_end(key, block, command, want):
    assert normalize._kv_context(key, block, command) == want


# --- the loader refuses a bad table rather than run without one ---------------

GOOD = (
    "\t".join(HEADER)
    + "\n"
    + "\t".join([SEC, AUDITING, "4688", "user.name", "SubjectUserName", "-", "none", "MSL4688"])
    + "\n"
)
BAD = {
    "bad-header": GOOD.replace("\ttarget\t", "\ttargets\t", 1),
    "short-row": GOOD.replace("\tnone\tMSL4688", "\tnone"),
    "transform": GOOD.replace("\tnone\t", "\tupper\t"),
    "unknown-parameterised": GOOD.replace("\tnone\t", "\tupper:x\t"),
    "parameter-missing": GOOD.replace("\tnone\t", "\tkv:\t"),
    "parameter-spaced": GOOD.replace("\tnone\t", "\tkv: Host\t"),
    "no-cite": GOOD.replace("MSL4688", ""),
    "eid-not-int": GOOD.replace("\t4688\t", "\t46x8\t"),
    "eid-list-not-int": GOOD.replace("\t4688\t", "\t4688,x\t"),
    "repeated-target": GOOD + GOOD.split("\n", 1)[1],
    # a list naming an id that has its own row for the same target
    "list-repeats-single": GOOD + GOOD.split("\n", 1)[1].replace("\t4688\t", "\t4689,4688\t"),
    "no-rows": GOOD.split("\n", 1)[0] + "\n",
    # `*` names every id, or with a `*` channel and provider every record
    "wild-channel-only": GOOD.replace(f"{SEC}\t", "*\t", 1).replace("\t4688\t", "\t*\t"),
    "wild-id-in-list": GOOD.replace("\t4688\t", "\t4688,*\t"),
    "wild-all-with-id": GOOD.replace(f"{SEC}\t{AUDITING}\t", "*\t*\t", 1),
}  # fmt: skip


def _outcome(path):
    loader = getattr(normalize, "load_fields_table", None)
    try:
        loader(path)
    except ValueError:
        return "ValueError"
    except Exception as e:  # noqa: BLE001 - the row names what else happened
        return type(e).__name__
    return "loaded"


@pytest.mark.parametrize("text", list(BAD.values()), ids=list(BAD))
def test_the_loader_refuses_a_bad_table(text, tmp_path):
    path = tmp_path / "evtx_fields.tsv"
    path.write_text(text)
    assert _outcome(path) == "ValueError"


def test_the_loader_reads_a_good_table(tmp_path):
    path = tmp_path / "evtx_fields.tsv"
    path.write_text(GOOD)
    assert _outcome(path) == "loaded"


def test_the_loader_gives_each_listed_id_the_row(tmp_path):
    path = tmp_path / "evtx_fields.tsv"
    path.write_text(GOOD.replace("\t4688\t", "\t4688,4689\t"))
    table = normalize.load_fields_table(path)
    assert sorted(table) == [(SEC, AUDITING, 4688), (SEC, AUDITING, 4689)]


# --- the install's patch maps the template's fields on an old index ------------

LIMIT = "illegal_argument_exception: Limit of total fields [61] exceeded"
UD_RULE, EVTX_RULE = "winlog_user_data_strings", "winlog_event_data_strings"
UD = next(e for e in TMAP["dynamic_templates"] if UD_RULE in e)
# the SACL companions' own rules and the raw tokens' rule, first in the
# template (D1: no copy_to)
NARROW_RULES = [
    "winlog_event_data_new_sacl_descriptions",
    "winlog_event_data_old_sacl_descriptions",
    "winlog_event_data_token_raw",
]
NARROW = [e for n in NARROW_RULES for e in TMAP["dynamic_templates"] if n in e]
FIELDS = [f for f in TPROPS if f != SID]
NEW = [f for f in FIELDS if f != "event.code"]  # what an index mapping only event.code lacks


def _own(limit):
    """An index's own event-data rule, from before the rule copied its values."""
    mapping = {"type": "keyword", "ignore_above": limit}
    return {EVTX_RULE: {"path_match": "winlog.event_data.*", "match_mapping_type": "string",
                        "mapping": mapping}}  # fmt: skip


def _nested(fields):
    """put_mapping properties mapping each dotted field as the template does."""
    out: dict = {}
    for f in fields:
        node = out
        *parents, leaf = f.split(".")
        for p in parents:
            node = node.setdefault(p, {}).setdefault("properties", {})
        node.setdefault(leaf, {}).update(TPROPS[f])
    return out


def _index(*fields, sid=True, rules=()):
    props = _nested(["event.code", *fields, *([SID] if sid else [])])
    if "group.name" in fields:  # mapped by dynamic mapping, not as the template does
        props["group"]["properties"]["name"] = {
            "type": "text",
            "fields": {"keyword": {"type": "keyword"}},
        }
    rules = {"dynamic_templates": list(rules)} if rules else {}
    return {"mappings": {"properties": props, **rules}}


def _paths(props, prefix=""):
    """{dotted path: its mapping} for every node `props` maps."""
    out = {}
    for name, m in props.items():
        out[prefix + name] = m
        if isinstance(m.get("properties"), dict):
            out.update(_paths(m["properties"], f"{prefix}{name}."))
    return out


def fields_put(index):
    """The template's fields (all but the header SID) an index's mapping lacks,
    and the put mapping them: a field counts as mapped when its path is, or a
    parent is mapped as a leaf."""
    have = _paths(index["mappings"].get("properties", {}))

    def mapped(f):
        parts = f.split(".")
        parents = [".".join(parts[:n]) for n in range(1, len(parts))]
        leaf = [
            p for p in parents if have.get(p, {}).get("type") not in (None, "object", "nested")
        ]
        return f in have or bool(leaf)

    missing = [f for f in FIELDS if not mapped(f)]
    return missing, {"properties": _nested(missing)}


# the template's fields added with the table's ECS fields
ECS_NEW = [
    "event.provider", "winlog.provider_guid", "winlog.record_id", "winlog.computer_name",
    "winlog.version", "winlog.task", "event.action", "winlog.opcode", "winlog.keywords",
    "event.outcome", "log.level", "event.kind", "winlog.activity_id",
    "winlog.related_activity_id", "winlog.process.pid", "winlog.process.thread.id",
    "winlog.user_data.xml_name", "user.changes.name", "user.target.name", "user.target.domain",
    "user.target.id", "user.target.group.name", "user.target.group.domain",
    "user.target.group.id",
    "process.pid", "process.executable", "process.parent.pid", "process.parent.executable",
    "source.port", "source.domain", "destination.domain", "event.category", "event.type",
    "related.user", "related.ip", "related.hash", "file.name", "file.directory",
    "file.extension", "winlog.logon.id", "service.name", "event.module", "service.type",
    "winlog.logon.failure.status", "winlog.logon.failure.sub_status",
    "winlog.logon.failure.reason",
    "winlog.event_data.NewUACList", "winlog.event_data.TicketOptionsDescription",
    "winlog.event_data.TicketEncryptionTypeDescription", "winlog.event_data.StatusDescription",
    "process.args", "process.args_count", "process.parent.args", "process.parent.args_count",
    "registry.hive", "registry.key", "network.type", "network.protocol", "dns.resolved_ip",
    "network.community_id",
    "related.hosts", "sysmon.dns.status", "registry.data.type", "registry.data.strings",
    "destination.port", "destination.ip", "process.entity_id", "process.hash.md5", "rule.name",
    "registry.path", "dns.question.name", "process.hash.sha256", "process.pe.imphash",
    "process.title", "registry.value", "process.parent.entity_id",
    "powershell.file.script_block_id", "powershell.file.script_block_text", "powershell.sequence",
    "powershell.total", "powershell.provider.name", "powershell.provider.new_state",
    "powershell.engine.new_state", "powershell.engine.previous_state", "powershell.engine.version",
    "powershell.process.executable_version", "powershell.runspace_id", "powershell.pipeline_id",
]  # fmt: skip


def _patch(indices, refuse=False):
    """patch_evtx_indices over `indices`; with `refuse`, a put of the template's
    fields is refused at the field limit."""
    sent = []

    def put(index, body):
        sent.append((index, body))
        if refuse and "event" in body.get("properties", {}):
            raise RuntimeError(LIMIT)

    c = MagicMock()
    c.indices.get_mapping.return_value = indices
    c.indices.put_mapping.side_effect = put
    with patch.object(mappings, "_low_event_data", return_value=({}, {})):
        return mappings.patch_evtx_indices(c), sent


IDX = "case-a-evtx-0"


def test_patch_old_index_is_given_every_template_field():
    result, sent = _patch({IDX: _index()})
    want = [(IDX, {"dynamic_templates": [*NARROW, UD]}), (IDX, {"properties": _nested(NEW)})]
    assert (sent, result["patched"]) == (want, {IDX: [*NARROW_RULES, UD_RULE, *NEW]})


def test_patch_sends_only_the_fields_not_mapped_yet():
    """user.name and user.effective.name keyword as the template maps them,
    group.name as a dynamic text field: none of the three is sent again."""
    mapped = ["user.name", "user.effective.name", "group.name"]
    result, sent = _patch({IDX: _index(*mapped, rules=[*NARROW, UD])})
    rest = [f for f in NEW if f not in mapped]
    assert (sent, result["patched"]) == ([(IDX, {"properties": _nested(rest)})], {IDX: rest})


def test_patch_a_parent_mapped_as_a_leaf_is_given_no_sub_field():
    index = _index(rules=[*NARROW, UD])
    index["mappings"]["properties"]["user"] = {"properties": {"target": {"type": "keyword"}}}
    result, _ = _patch({IDX: index})
    assert [f for f in result["patched"][IDX] if f.startswith("user.target.")] == []


def test_a_field_under_a_parent_mapped_as_a_leaf_counts_as_mapped():
    leaf = {"properties": {"user": {"properties": {"target": {"type": "keyword"}}}}}
    assert mappings._mapped(leaf, "user.target.name")
    assert not mappings._mapped({"properties": {"user": {"properties": {}}}}, "user.target.name")


def test_patch_an_index_with_every_field_and_rule_is_sent_nothing():
    result, sent = _patch({IDX: _index(*NEW, rules=[*NARROW, _own(8191), UD])})
    assert (sent, result["unchanged"]) == ([], [IDX])


@pytest.mark.parametrize("limit, raised", [(8191, []), (1024, [EVTX_RULE])], ids=["at", "below"])
def test_patch_the_user_data_rule_reaches_an_old_index(limit, raised):
    """At the limits (no put without the rule) and below them (the raise and
    the rule in one put), the index's own rule kept, the template's appended,
    the SACL companions' rules first."""
    result, sent = _patch({IDX: _index(*NEW, rules=[_own(limit)])})
    want = [(IDX, {"dynamic_templates": [*NARROW, _own(8191), UD]})]
    assert (sent, result["patched"]) == (want, {IDX: [*raised, *NARROW_RULES, UD_RULE]})


def test_patch_a_refused_put_is_named_with_its_fields():
    result, _ = _patch({IDX: _index()}, refuse=True)
    failed = [{"index": IDX, "error": LIMIT, "fields": NEW}]
    assert (result["patched"], result["failed"]) == ({IDX: [*NARROW_RULES, UD_RULE]}, failed)


def test_patch_a_refused_put_never_costs_the_header_sid():
    result, sent = _patch({IDX: _index(sid=False)}, refuse=True)
    want = {"properties": _nested(NEW)}
    assert (result["patched"], [b for _, b in sent][-1]) == (
        {IDX: [*NARROW_RULES, UD_RULE, SID]}, want)  # fmt: skip


def test_patch_an_index_with_the_sacl_rules_but_no_user_data_rule_is_given_only_it():
    result, sent = _patch({IDX: _index(*NEW, rules=[*NARROW, _own(8191)])})
    want = [(IDX, {"dynamic_templates": [*NARROW, _own(8191), UD]})]
    assert (sent, result["patched"]) == (want, {IDX: [UD_RULE]})


def test_patch_an_index_with_the_user_data_rule_is_given_the_sacl_rules_first():
    result, sent = _patch({IDX: _index(*NEW, rules=[_own(8191), UD])})
    want = [(IDX, {"dynamic_templates": [*NARROW, _own(8191), UD]})]
    assert (sent, result["patched"]) == (want, {IDX: NARROW_RULES})


RAW = next(e for e in TMAP["dynamic_templates"] if EVTX_RULE in e)
RAW_MAPPING = RAW[EVTX_RULE]["mapping"]


def _resolve(rules, field):
    """The mapping a new string field takes from `rules`, the first whose
    path_match takes it, as OpenSearch tries them in order."""
    for entry in rules:
        ((_, rule),) = entry.items()
        if rule.get("match_mapping_type") == "string" and fnmatchcase(field, rule["path_match"]):
            return rule["mapping"]
    return None


@pytest.mark.parametrize(
    "rules", [[_own(1024)], [RAW], [RAW, UD]], ids=["own-rule", "copying-rule", "with-ud"]
)
@pytest.mark.parametrize("name", ["NewSdSacl0Description", "OldSdSacl12Description"])
def test_patch_a_sacl_companion_new_to_an_old_index_takes_no_catch_all(rules, name):
    """D1 on an upgraded index: the rules the patch leaves map a companion
    keyword at the rule's limit, with no copy_to."""
    _, sent = _patch({IDX: _index(*NEW, rules=rules)})
    (put,) = [b["dynamic_templates"] for _, b in sent if "dynamic_templates" in b]
    want = {"type": "keyword", "ignore_above": 8191}
    assert _resolve(put, f"winlog.event_data.{name}") == want


# holds on the code before this change: a known limit
def test_patch_a_sacl_companion_an_old_index_already_maps_stays_in_the_catch_all():
    """A field's mapping can't change once made: a companion an old index
    mapped from its catch-all keeps its copy_to, and only its limit is raised."""
    index = _index(*NEW, rules=[_own(1024), UD])
    old = {"type": "keyword", "ignore_above": 1024, "copy_to": "winlog.event_data_all"}
    index["mappings"]["properties"]["winlog"]["properties"]["event_data"] = {
        "properties": {"NewSdSacl0Description": old}
    }
    c = MagicMock()
    c.indices.get_mapping.return_value = {IDX: index}
    mappings.patch_evtx_indices(c)
    bodies = [k.kwargs["body"] for k in c.indices.put_mapping.call_args_list]
    ed = bodies[0]["properties"]["winlog"]["properties"]["event_data"]["properties"]
    assert ed["NewSdSacl0Description"] == {**old, "ignore_above": 8191}


# --- `*` rows: a channel and provider's every id, or every record --------------

O2_FIELDS = ["user.name", "user.domain", "user.effective.name", "source.ip",
             "winlog.logon.type", "process.executable", "process.command_line",
             "process.parent.executable", "file.path", "script_block_text"]  # fmt: skip
_GENERIC = {"TargetUserName": "jdoe", "User": "EXAMPLE\\jdoe", "SubjectUserName": "alice",
            "IpAddress": "192.0.2.10", "LogonType": "3", "Image": "C:\\Tools\\a.exe",
            "CommandLine": "a.exe -x", "ParentImage": "C:\\Tools\\p.exe",
            "TargetFilename": "C:\\Data\\f.txt", "ScriptBlockText": "Get-Date"}  # fmt: skip
# the second source of each field that has one
_SECOND = {"User": "EXAMPLE\\jdoe", "SubjectUserName": "alice", "Address": "192.0.2.11",
           "NewProcessName": "C:\\Tools\\a.exe",
           "ParentProcessName": "C:\\Tools\\p.exe"}  # fmt: skip
# user.name and user.domain come from one source: TargetUserName "jdoe" has no domain.
# No `*` row names user.effective.*: SubjectUserName "alice" gives none. No `*` row
# reads LogonType (only the Security ids Microsoft documents it on do): 3 gives none
_WANT = ["jdoe", ABSENT, ABSENT, "192.0.2.10", ABSENT, "C:\\Tools\\a.exe", "a.exe -x",
         "C:\\Tools\\p.exe", "C:\\Data\\f.txt", "Get-Date"]  # fmt: skip
_WANT2 = ["jdoe", "EXAMPLE", ABSENT, "192.0.2.11", ABSENT, "C:\\Tools\\a.exe", ABSENT,
          "C:\\Tools\\p.exe", ABSENT, ABSENT]  # fmt: skip
_SYS = ("System", "Service Control Manager", 7045)
_TASK = ("Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-TaskScheduler", 201)
GENERIC = [
    ("system", _SYS, _GENERIC, _WANT), ("system-second", _SYS, _SECOND, _WANT2),
    ("task", _TASK, _GENERIC, _WANT), ("task-second", _TASK, _SECOND, _WANT2),
]  # fmt: skip


@pytest.mark.parametrize("key, data, want", [g[1:] for g in GENERIC], ids=[g[0] for g in GENERIC])
def test_a_record_with_no_rows_of_its_own_keeps_the_generic_fields(key, data, want):
    channel, provider, eid = key
    doc = normalize_event(_record(eid, data, channel=channel, provider=provider))
    assert [doc.get(f, ABSENT) for f in O2_FIELDS] == want


# One account: a record's user.name and user.domain both come from the first
# of TargetUserName and User the record has
ONE_SOURCE = [
    ("user-alone", {"User": "CONTOSO\\bob"}, ("bob", "CONTOSO")),
    ("target-no-domain", {"TargetUserName": "bob", "User": "CONTOSO\\alice"}, ("bob", ABSENT)),
    ("target-domain", {"TargetUserName": "FABRIKAM\\bob", "User": "CONTOSO\\alice"},
     ("bob", "FABRIKAM")),
    # the first source binds the name too: an empty name half is no name, never User's
    ("target-name-empty", {"TargetUserName": "EXAMPLE\\", "User": "CONTOSO\\alice"},
     (ABSENT, "EXAMPLE")),
]  # fmt: skip


@pytest.mark.parametrize("data, want", [o[1:] for o in ONE_SOURCE], ids=[o[0] for o in ONE_SOURCE])
def test_the_user_name_and_domain_come_from_one_source(data, want):
    doc = normalize_event(_record(_SYS[2], data, channel=_SYS[0], provider=_SYS[1]))
    assert (doc.get("user.name", ABSENT), doc.get("user.domain", ABSENT)) == want


def test_every_domain_row_has_a_name_row_with_its_sources():
    """A split's two halves come from one source: each domain row's key has
    the matching name row, with the same sources and values to skip."""
    name, domain = normalize._transform("name"), normalize._transform("domain")
    pairs = [
        (key, target, sources, skip,
         [(s, k) for t, s, k, f in rows if f is name and t == target[: -len("domain")] + "name"])
        for key, rows in normalize._FIELDS.items()
        for target, sources, skip, function in rows if function is domain
    ]  # fmt: skip
    assert pairs
    assert [p[:2] for p in pairs if p[4] != [(p[2], p[3])]] == []


def test_an_empty_value_writes_no_field():
    """An empty source is no value: the field is absent, or the row's next
    source fills it."""
    data = {"TargetFilename": "", "CommandLine": "", "Image": "", "NewProcessName": "C:\\a.exe"}
    doc = normalize_event(_record(_SYS[2], data, channel=_SYS[0], provider=_SYS[1]))
    got = [doc.get(f, ABSENT) for f in ("file.path", "process.command_line", "process.executable")]
    assert got == [ABSENT, ABSENT, "C:\\a.exe"]


# IpAddress, then Address: a placeholder address is no value
IPS = [
    ("placeholder-then-address", {"IpAddress": "-", "Address": "192.0.2.11"}, "192.0.2.11"),
    ("any-alone", {"IpAddress": "::"}, ABSENT),
    ("local-alone", {"IpAddress": "LOCAL"}, ABSENT),
]  # fmt: skip


@pytest.mark.parametrize("data, want", [i[1:] for i in IPS], ids=[i[0] for i in IPS])
def test_a_placeholder_address_gives_the_next_source(data, want):
    doc = normalize_event(_record(_SYS[2], data, channel=_SYS[0], provider=_SYS[1]))
    assert doc.get("source.ip", ABSENT) == want


def test_a_keyed_id_takes_no_field_from_a_wider_row():
    """4672 has rows and none for source.ip: its IpAddress fills nothing."""
    doc = normalize_event(_record(4672, {**ALICE, "IpAddress": "192.0.2.10"}))
    assert doc.get("source.ip", ABSENT) is ABSENT


WIDER = "".join("\t".join(cells) + "\n" for cells in [
    HEADER,
    [SEC, AUDITING, "*", "user.name", "SubjectUserName", "-", "none", "MSL4688"],
    ["*", "*", "*", "user.name", "TargetUserName", "-", "none", "ECS-U"],
    ["*", "*", "*", "user.domain", "TargetDomainName", "-", "none", "ECS-U"],
    [SEC, AUDITING, "4688", "user.id", "SubjectUserSid", "-", "none", "MSL4688"],
])  # fmt: skip
_BOTH = {**ALICE, "TargetUserName": "bob", "TargetDomainName": "WS02"}
PRECEDENCE = [
    # a field both a channel's row and an every-record row write: the channel's
    ("narrower-wins", _record(4740, _BOTH), "user.name", "alice"),
    # a field only the every-record row writes is still written
    ("wider-fills", _record(4740, _BOTH), "user.domain", "WS02"),
    ("other-channel", _record(7045, _BOTH, channel="System", provider="Service Control Manager"),
     "user.name", "bob"),
    # a keyed id's rows are its every field
    ("keyed-own", _record(4688, _BOTH), "user.id", f"{DOM}-1001"),
    ("keyed-no-wider", _record(4688, _BOTH), "user.name", ABSENT),
    ("keyed-no-widest", _record(4688, _BOTH), "user.domain", ABSENT),
]  # fmt: skip


def _use_table(text, tmp_path, monkeypatch):
    path = tmp_path / "evtx_fields.tsv"
    path.write_text(text)
    table = normalize.load_fields_table(path)
    targets = list(dict.fromkeys(row[0] for rows in table.values() for row in rows))
    monkeypatch.setattr(normalize, "_FIELDS", table)
    monkeypatch.setattr(normalize, "FIELDS_TARGETS", targets)


@pytest.mark.parametrize("rec, field, want", [p[1:] for p in PRECEDENCE],
                         ids=[p[0] for p in PRECEDENCE])  # fmt: skip
def test_the_most_specific_row_writes_each_field(rec, field, want, tmp_path, monkeypatch):
    _use_table(WIDER, tmp_path, monkeypatch)
    assert normalize_event(rec).get(field, ABSENT) == want


# a record whose <Data> items have no names: a row reads item n as paramN, the
# name the stored event data gives it; a named field of that name keeps its value
CLASSIC = "Windows PowerShell"
UNNAMED = "".join("\t".join(cells) + "\n" for cells in [
    HEADER,
    [CLASSIC, "PowerShell", "400", "process.title", "param3", "-", "kv:HostName", "PS4104"],
    [CLASSIC, "PowerShell", "600", "process.title", "param1", "-", "none", "PS4104"],
])  # fmt: skip
UNNAMED_ROWS = [
    ("third-item", 400, {"Data": ["Available", "None", "NewEngineState=Available\r\n\t"
                                  "HostName=ConsoleHost\r\n\tHostVersion=5.1"]},
     "ConsoleHost"),
    ("named-wins", 600, {"param1": "named", "Data": ["unnamed"]}, "named"),
    ("one-item", 600, {"Data": "only"}, "only"),
    ("no-items", 600, {"Data": []}, ABSENT),
]  # fmt: skip


@pytest.mark.parametrize("eid, data, want", [r[1:] for r in UNNAMED_ROWS],
                         ids=[r[0] for r in UNNAMED_ROWS])  # fmt: skip
def test_a_row_reads_an_unnamed_data_item_by_its_param_name(
    eid, data, want, tmp_path, monkeypatch
):
    _use_table(UNNAMED, tmp_path, monkeypatch)
    rec = _record(eid, data, channel=CLASSIC, provider="PowerShell")
    assert normalize_event(rec).get("process.title", ABSENT) == want


def test_reading_params_leaves_the_stored_event_data_as_it_was():
    data = {"param1": "named", "Data": ["unnamed", "", "third"]}
    stored = normalize_event(_record(600, data, channel=CLASSIC, provider="PowerShell"))
    assert {k: v for k, v in stored["winlog.event_data"].items() if k != "Data"} == {
        "param1": "named",
        "param3": "third",
    }


# --- Sysmon ids with rows of their own: each id's own fields -----------------

# a keyed Sysmon id repeats each row it took before: given every source those
# rows read, it writes what it wrote, but for a field its own source gives
_GUID = "{4CD97B22-0E9A-63B3-1D00-000000001300}"
_KEPT_DATA = {"RuleName": "r1", "QueryStatus": "0", "Details": "DWORD (0x00000001)",
              "ProcessGuid": _GUID, "ProcessId": "4321", "User": "EXAMPLE\\alice",
              "IpAddress": "192.0.2.7",
              "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami",
              "ParentImage": "C:\\Windows\\explorer.exe", "TargetFilename": "C:\\Temp\\a.txt",
              "ScriptBlockText": "Get-Date"}  # fmt: skip
_KEPT = {"rule.name": "r1", "sysmon.dns.status": "ERROR_SUCCESS",
         "registry.data.type": "REG_DWORD", "registry.data.strings": ["1"],
         "process.entity_id": _GUID, "process.pid": 4321, "user.name": "alice",
         "user.domain": "EXAMPLE", "source.ip": "192.0.2.7",
         "process.executable": "C:\\Windows\\System32\\cmd.exe",
         "process.command_line": "cmd.exe /c whoami",
         "process.parent.executable": "C:\\Windows\\explorer.exe",
         "file.path": "C:\\Temp\\a.txt", "script_block_text": "Get-Date"}  # fmt: skip
# the fields an id's own source gives: the loaded image's or the device's path,
# the source process's image and id
_OWN_SOURCE = {6: {"file.path"}, 7: {"file.path"}, 9: {"file.path"},
               8: {"process.executable", "process.pid"},
               10: {"process.executable", "process.pid"}}  # fmt: skip
# and 24's schema has no TargetFilename: it never wrote file.path
_NOT_KEPT = {**_OWN_SOURCE, 24: {"file.path"}}
SYSMON_KEPT = [(f"sysmon-{eid}-kept-{field}", _sysmon(eid, _KEPT_DATA), field, want)
               for eid in (6, 7, 8, 9, 10, 23, 24, 26, 28, 29) for field, want in _KEPT.items()
               if field not in _NOT_KEPT.get(eid, set())]  # fmt: skip


@pytest.mark.parametrize("rec, field, want", [r[1:] for r in SYSMON_KEPT],
                         ids=[r[0] for r in SYSMON_KEPT])  # fmt: skip
def test_a_keyed_sysmon_id_still_writes_each_field_it_wrote(rec, field, want):
    assert normalize_event(rec).get(field, ABSENT) == want


@pytest.mark.parametrize("eid", sorted(_OWN_SOURCE))
def test_a_keyed_sysmon_id_takes_that_field_only_from_its_own_source(eid):
    doc = normalize_event(_sysmon(eid, _KEPT_DATA))
    assert sorted(f for f in _OWN_SOURCE[eid] if f in doc) == []


# every id the census knows has rows of its own, so the shared Sysmon rows
# reach only an id the table doesn't know: it takes them as every id once did
_SHARED_SOURCES = ("QueryStatus", "Details", "ProcessGuid", "ProcessId", "SourceIp",
                   "DestinationIp", "DestinationPort", "TargetObject", "QueryName",
                   "SourcePort", "SourceHostname", "DestinationHostname", "Protocol",
                   "Hash")  # fmt: skip
_UNKEYED = _sysmon(255, {**{n: SYSMON_VALUES[n] for n in _SHARED_SOURCES}, "RuleName": "r1"})
_SHARED = {"sysmon.dns.status": "ERROR_SUCCESS", "registry.data.type": "REG_DWORD",
           "registry.data.strings": ["1"], "process.entity_id": _GUID, "process.pid": 4321,
           "rule.name": "r1", "source.ip": SYSMON_VALUES["SourceIp"],
           "destination.ip": SYSMON_VALUES["DestinationIp"], "destination.port": 443,
           "registry.path": SYSMON_VALUES["TargetObject"], "registry.value": "Value",
           "dns.question.name": SYSMON_VALUES["QueryName"], "source.port": 49712,
           "source.domain": SYSMON_VALUES["SourceHostname"],
           "destination.domain": SYSMON_VALUES["DestinationHostname"],
           "network.transport": "tcp", **SYSMON_FILE_HASH}  # fmt: skip
SYSMON_UNKEYED = [(f"sysmon-unkeyed-{field}", _UNKEYED, field, want)
                  for field, want in _SHARED.items()]  # fmt: skip


@pytest.mark.parametrize("rec, field, want", [r[1:] for r in SYSMON_UNKEYED],
                         ids=[r[0] for r in SYSMON_UNKEYED])  # fmt: skip
def test_a_sysmon_id_without_rows_of_its_own_takes_the_shared_sysmon_rows(rec, field, want):
    assert normalize_event(rec).get(field, ABSENT) == want


# the rows above and the census's each expect a value from a Sysmon row: its
# own fields, and its ECS category and type
PARITY_ROWS = [*PARITY_ROWS, *SYSMON_KEPT, *SYSMON_UNKEYED,
               *[(f"sysmon-{e}-{f}", _sysmon_record(e), f, w)
                 for e, f, w in SYSMON_CASES],
               *[(f"sysmon-{e}-{f}", _sysmon_record(e), f, w)
                 for e, (category, kind) in SYSMON_KIND.items()
                 for f, w in (("event.category", category), ("event.type", kind))],
               *[(f"sysmon-22-dns-answers-{n}", _sysmon_record(22, QueryResults=results),
                  "dns.answers", answers)
                 for n, (results, answers, _) in enumerate(SYSMON_DNS)]]  # fmt: skip
TYPES = {**TYPES, "process.parent.command_line": "text", "process.thread.id": "long",
         "file.code_signature.valid": "boolean", "sysmon.file.archived": "boolean",
         "sysmon.file.is_executable": "boolean", "dns.answers": "object"}  # fmt: skip
ECS_NEW += [
    "network.transport", "process.parent.command_line", "process.working_directory",
    "process.thread.id", "process.pe.company", "process.pe.description",
    "process.pe.file_version", "process.pe.original_file_name", "process.pe.product",
    "file.hash.md5", "file.hash.sha256", "file.pe.imphash", "file.pe.company",
    "file.pe.description", "file.pe.file_version", "file.pe.original_file_name",
    "file.pe.product", "file.code_signature.valid", "file.code_signature.subject_name",
    "file.code_signature.status", "sysmon.file.archived", "sysmon.file.is_executable",
    "network.direction", "dns.answers",
]  # fmt: skip
# the PowerShell ids' own fields
ECS_NEW += [
    "powershell.id", "powershell.command.name", "powershell.command.type",
    "powershell.command.value", "powershell.command.invocation_details", "event.sequence",
    "source.user.name", "source.user.domain", "destination.user.name", "destination.user.domain",
]  # fmt: skip
