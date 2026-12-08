"""Every keyword field the evtx template adds in this release has the cap.

A keyword value longer than 32,766 UTF-8 bytes makes OpenSearch refuse the
whole record unless the field's ignore_above leaves it out of the index. Each
keyword field the evtx template declares for the first time in this release
is evidence's own text or derived from it, so it gets the event-data cap,
8,191 characters. ADDED is that set: the template's keyword fields at this
release less those it had in 0.6.6.2. A field 0.6.6.2 already had keeps its
mapping.
"""

from __future__ import annotations

from test_release_keyword_cap import CAPPED, EVTX_FILE, _props

ADDED = [
    "event.module", "network.community_id", "network.protocol", "network.type", "process.args",
    "process.parent.args", "registry.data.strings", "registry.data.type",
    "registry.hive", "registry.key", "related.hosts", "service.name", "service.type",
    "sysmon.dns.status", "triage.value", "user.changes.name", "user.target.group.domain",
    "user.target.group.id", "user.target.group.name",
    "winlog.event_data.NewUACList", "winlog.event_data.StatusDescription",
    "winlog.event_data.TicketEncryptionTypeDescription",
    "winlog.event_data.TicketOptionsDescription", "winlog.logon.failure.status",
    "winlog.logon.failure.sub_status", "winlog.logon.id", "winlog.logon.failure.reason",
    "process.entity_id", "process.hash.md5", "rule.name", "registry.path", "dns.question.name",
    "registry.value",
    "process.hash.sha256", "process.pe.imphash", "process.title",
    "powershell.file.script_block_id", "powershell.provider.name",
    "powershell.provider.new_state", "powershell.engine.new_state",
    "powershell.engine.previous_state", "powershell.engine.version",
    "powershell.process.executable_version", "powershell.runspace_id", "powershell.pipeline_id",
]  # fmt: skip


def test_every_keyword_field_the_evtx_template_adds_in_this_release_has_the_cap():
    props = _props(EVTX_FILE)
    uncapped = {f: props.get(f) for f in ADDED if props.get(f) != CAPPED}
    assert not uncapped, uncapped
