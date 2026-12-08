"""Every evtx field this release adds is either explained in the OpenSearch
instructions or covered there by the one sentence that points to ECS.

A field gets its own text when its meaning or its placement isn't plain ECS.
The fields the release adds are the targets evtx_fields.tsv has gained since
v0.6.6.2, plus the header and derived fields ECS_NEW pins. A new field in
neither list below fails, so each one added later is sorted on purpose.
"""

from __future__ import annotations

import re

from sift_common.instructions import OPENSEARCH
from test_evtx_fields_table import ECS_NEW, TSV

# the targets evtx_fields.tsv had at v0.6.6.2
V0662_TARGETS = {
    "destination.domain", "event.category", "event.type", "group.domain", "group.id",
    "group.name", "process.command_line", "process.executable",
    "process.parent.executable", "process.parent.pid", "process.pid", "source.domain",
    "source.ip", "source.port", "user.domain", "user.effective.domain",
    "user.effective.id", "user.effective.name", "user.id", "user.name",
    "user.target.domain", "user.target.id", "user.target.name",
}  # fmt: skip

# a field whose meaning or placement needs its own words: the name the
# OpenSearch text uses for it
EXPLAINED = {
    "user.target.name": "user.target.*",
    "user.target.domain": "user.target.*",
    "user.target.id": "user.target.id",
    "user.target.group.name": "user.target.group.*",
    "user.target.group.domain": "user.target.group.*",
    "user.target.group.id": "user.target.group.*",
    "user.changes.name": "user.changes.name",
    "winlog.event_data.TicketOptionsDescription": "TicketOptionsDescription",
    "winlog.event_data.TicketEncryptionTypeDescription": "TicketEncryptionTypeDescription",
    "winlog.event_data.StatusDescription": "StatusDescription",
    "winlog.event_data.NewUACList": "NewUACList",
    "winlog.event_data.NewSdSacl{n}Description": "NewSdSacl<n>Description",
    "winlog.event_data.OldSdSacl{n}Description": "OldSdSacl<n>Description",
    "winlog.logon.id": "winlog.logon.id",
    "winlog.logon.type": "winlog.logon.type",
    "winlog.logon.failure.status": "winlog.logon.failure.status",
    "winlog.logon.failure.sub_status": "winlog.logon.failure.sub_status",
    "winlog.logon.failure.reason": "winlog.logon.failure.reason",
    "script_block_text": "script_block_text",
    "sysmon.dns.status": "sysmon.dns.status",
    "powershell.file.script_block_id": "powershell.file.script_block_id",
    "powershell.file.script_block_text": "powershell.file.script_block_text",
    "powershell.sequence": "powershell.sequence",
    "powershell.total": "powershell.total",
    "powershell.provider.name": "powershell.provider.name",
    "powershell.provider.new_state": "powershell.provider.new_state",
    "powershell.engine.new_state": "powershell.engine.new_state",
    "powershell.engine.previous_state": "powershell.engine.previous_state",
    "powershell.engine.version": "powershell.engine.version",
    "powershell.process.executable_version": "powershell.process.executable_version",
    "powershell.runspace_id": "powershell.runspace_id",
    "powershell.pipeline_id": "powershell.pipeline_id",
    "process.title": "process.title",
}
# a %%N message token's field, holding the token's text, and its <Field>Raw,
# the token as stored: the one sentence on <Field>Raw covers both
EXPLAINED |= {
    row[3]: "<Field>Raw"
    for row in (line.split("\t") for line in TSV.read_text().splitlines()[1:] if line)
    if row[6] in ("tokens:msobjs", "tokens_raw") and row[3].startswith("winlog.event_data.")
}

# a field with its ECS meaning, in its ECS place: the one sentence covers it
PLAIN_ECS = {
    "destination.domain", "destination.ip", "destination.port", "dns.question.name",
    "dns.resolved_ip", "event.action", "event.category", "process.entity_id",
    "process.hash.md5", "process.hash.sha256", "process.pe.imphash", "registry.path",
    "registry.value", "rule.name",
    "event.kind", "event.module", "event.outcome", "event.provider", "event.type",
    "file.directory", "file.extension", "file.name", "file.path", "log.level",
    "network.community_id", "network.protocol", "network.type", "process.args",
    "process.args_count",
    "process.executable", "process.parent.args", "process.parent.args_count",
    "process.parent.entity_id", "process.parent.executable", "process.parent.pid", "process.pid",
    "registry.data.strings", "registry.data.type", "registry.hive", "registry.key",
    "related.hash", "related.hosts", "related.ip", "related.user", "service.name",
    "service.type", "source.domain", "source.port", "winlog.activity_id",
    "winlog.computer_name", "winlog.keywords", "winlog.opcode", "winlog.process.pid",
    "winlog.process.thread.id", "winlog.provider_guid", "winlog.record_id",
    "winlog.related_activity_id", "winlog.task", "winlog.user_data.xml_name",
    "winlog.version",
}  # fmt: skip
# each Sysmon id's own fields
PLAIN_ECS |= {
    "network.transport", "process.parent.command_line", "process.working_directory",
    "process.thread.id", "process.pe.company", "process.pe.description",
    "process.pe.file_version", "process.pe.original_file_name", "process.pe.product",
    "file.hash.md5", "file.hash.sha256", "file.pe.imphash", "file.pe.company",
    "file.pe.description", "file.pe.file_version", "file.pe.original_file_name",
    "file.pe.product", "file.code_signature.valid", "file.code_signature.subject_name",
    "file.code_signature.status", "network.direction", "dns.answers",
}  # fmt: skip
EXPLAINED |= {
    "sysmon.file.archived": "sysmon.file.archived",
    "sysmon.file.is_executable": "sysmon.file.is_executable",
}
# the PowerShell ids' own fields: a remote session's accounts in their ECS place
PLAIN_ECS |= {
    "event.sequence", "source.user.name", "source.user.domain", "destination.user.name",
    "destination.user.domain",
}  # fmt: skip
EXPLAINED |= {
    "powershell.id": "powershell.id",
    "powershell.command.name": "powershell.command.name",
    "powershell.command.type": "powershell.command.type",
    "powershell.command.value": "powershell.command.value",
    "powershell.command.invocation_details": "powershell.command.invocation_details",
}

ECS_SENTENCE = "Other fields this version adds keep their ECS meanings."


def _added() -> set[str]:
    targets = {line.split("\t")[3] for line in TSV.read_text().splitlines()[1:] if line}
    return (targets - V0662_TARGETS) | set(ECS_NEW)


def test_each_added_field_is_in_exactly_one_list():
    added = _added()
    assert (
        sorted(added - EXPLAINED.keys() - PLAIN_ECS),
        sorted(EXPLAINED.keys() & PLAIN_ECS),
        sorted((EXPLAINED.keys() | PLAIN_ECS) - added),
    ) == ([], [], [])


def test_each_explained_field_is_named_in_the_opensearch_text():
    assert sorted({name for name in EXPLAINED.values() if name not in OPENSEARCH}) == []


def test_the_opensearch_text_points_the_other_fields_to_ecs_once():
    assert OPENSEARCH.count(ECS_SENTENCE) == 1


def test_the_group_member_events_the_text_lists_are_the_ones_the_table_writes():
    listed = re.search(r"In a group member event \(([\d, ]+)\)", OPENSEARCH)
    rows = [line.split("\t") for line in TSV.read_text().splitlines()[1:] if line]
    written = {
        int(i) for r in rows if r[3].startswith("user.target.group.") for i in r[2].split(",")
    }
    assert listed and sorted(int(i) for i in listed[1].split(", ")) == sorted(written)
