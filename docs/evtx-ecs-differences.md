# EVTX and ECS: where our records differ from Winlogbeat's

opensearch-mcp writes Elastic Common Schema (ECS) fields for Windows event logs beside each record's own fields. The record's own fields keep their XML names and values. The ECS fields are copies with Winlogbeat's names and meanings. This page lists every difference we chose, with its reason, and the known limits. Any difference not listed here is a gap, and a gap is a bug.

## Recorded differences

| # | Difference | Reason |
|---|---|---|
| D1 | Raw fields are kept as stored, never rewritten. Winlogbeat rewrites some raw values (for example `%%1842` becomes `Yes`). We keep `%%1842`. Readable text goes in a separate companion field instead: the SACL descriptions and the Kerberos descriptions below. | The original record is evidence; the ECS fields are copies, not replacements. |
| D2 | `event.code` and `winlog.event_id` are numbers. `winlog.record_id` stays a string. | Changing a field's type would conflict with indices that already exist. |
| D3 | `@timestamp` keeps microseconds. | The record's own time has that precision. |
| D4 | Records recovered from damaged files that Windows can't read are kept. | Recovered records are evidence. |
| D5 | `event.category`, `event.type`, `event.action` and the other constants come from Microsoft and ECS documentation, each row cited. They never come from Elastic's tables or code. `registry.data.type` uses Microsoft's registry value-type names, so it can differ from Winlogbeat's. | Licence, and every value traces to a published source. |
| D6 | Placeholders such as `-` are not copied into ECS fields. They stay in the raw field. | A placeholder is not a value. |
| D7 | `registered_domain` and the other Public Suffix List fields are not written. | They would bundle a third-party list. |
| D8 | A flag list (`NewUACList`, `TicketOptionsDescription`) is in the order of the Microsoft table it is built from ([MS-SAMR USER_ACCOUNT codes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/b10cfda1-f24f-441b-8f43-80cb93e786ec) for `NewUACList`; [event-4768](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768), [event-4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769), [event-4770](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4770) and [event-4771](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4771) for `TicketOptionsDescription`). Winlogbeat's order can differ. | Each list traces to its cited table. |
| D10 | A record's `EventData` fields stay in `winlog.event_data.*`. Winlogbeat puts some records' `EventData` fields in `winlog.user_data.*`, for example 4739's, whose XML [event-4739](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4739) shows as `EventData`. | A field's path follows the record's own XML element. |
| D12 | `user.target.name` is not taken from `MemberName` in group member events. The member is `user.target.id`, from `MemberSid`. | `MemberName` is a distinguished name or `-`, not an account name (the group event pages). |
| D14 | A provider's own opcodes (10-239) and keyword bits (0-47) are named only from that provider's manifest; a value no cited table names gives none. | Microsoft defines only the standard opcodes (0-9, 240) and keyword bits (48-63); the rest are each provider's own. |


## Field notes

ECS types below are from [ECS v9.5.0, generated/csv/fields.csv](https://raw.githubusercontent.com/elastic/ecs/v9.5.0/generated/csv/fields.csv) (sha256 `47478d2f00febba98fbd4a137c309aa396acaef5667261ba96ff647af5e39c7b`).

- **`user.name` and `user.domain`** in a record with no rows of its own come from one source field: the first of `TargetUserName` and `User` the record has. A `DOMAIN\name` value gives both. A value with no domain, such as `TargetUserName` `bob`, gives `user.name` only: `user.domain` is never taken from another field, which can name another account.
- **`related.hosts`** is `keyword`, an array, in ECS. We fill it from `source.domain`, `destination.domain` and `dns.question.name` where the record sets them.
- **`process.command_line`** is `wildcard` in ECS, with a `process.command_line.text` multi-field of type `match_only_text`. Our EVTX template maps it as `text` with a `keyword` sub-field (`ignore_above` 2048), as releases before 0.6.6.3 did. Changing it is a later mapping migration. `process.parent.pid` is `long`, as in ECS.
- **`log.level`** for level 0 is `information`. Level 0 is `LogAlways` ([StandardEventLevel](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.standardeventlevel)); Security auditing records carry it, and Windows shows them as Information.
- **SACL descriptions** (`NewSdSacl{n}Description`, `OldSdSacl{n}Description`, D1 companions): one string per access control entry (ACE), the field numbered by the ACE's place in the SACL. The string keeps the ACE string's field order, fields joined by `"; "` and the tokens within a field by `" | "`, each token by Microsoft's constant name. Empty fields are kept. Hex access rights are kept as given. Well-known SID aliases are named by their Sddl.h constant. Example: `SYSTEM_AUDIT_ACE_TYPE; FAILED_ACCESS_ACE_FLAG; 0x1200a9; ; ; SDDL_EVERYONE`.
- **Kerberos descriptions** (4768, 4769, 4770, 4771; D1 companions): `TicketOptionsDescription` lists the names of the set ticket flags, numbered from the left (MSB 0) as the event pages number them, in the pages' table order. `TicketEncryptionTypeDescription` is the suite name from the pages' encryption-type table; `0xffffffff` (failure events) gives none. `StatusDescription` is the code name from the event's own page: 4768 and 4769 share one table, and 4771 has its own, whose names follow RFC 4120 (for example `0xe` is `KDC_ERR_ETYPE_NOTSUPP` on 4768 and 4769, and `KDC_ERR_ETYPE_NOSUPP` on 4771). A code a page doesn't list gives no description.
- **Group events without a page of their own** (4727-4730, 4737, 4754-4758; 4744-4748, 4759-4763) take the rows of the event their subcategory page names as the same ([Audit Security Group Management](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management), [Audit Distribution Group Management](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-distribution-group-management)): only the group's type differs. In member events, `group.*` and `user.target.group.*` are the group, and `user.target.id` is the member (`MemberSid`).
- **Keyword bit 54** is `Correlation Hint`. Microsoft's [StandardEventKeywords](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.standardeventkeywords) page lists "CorrelationHint | 4503599627370496" and "CorrelationHint2 | 18014398509481984". 4503599627370496 is bit 52, the value the same page gives AuditFailure, so we read that line as a duplicate: bit 52 is `Audit Failure` alone, and bit 54 (18014398509481984, CorrelationHint2) is `Correlation Hint`.
- **NTLM status** (4776; D1 companion): `StatusDescription` is the NTSTATUS name ([MS-ERREF] 2.3.1) of the error codes 4776's page lists, for example `0xc0000234` is `STATUS_ACCOUNT_LOCKED_OUT`. Any other code gives no description.
- **ACE type `ZA`** maps to `ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE`, from [MS-DTYP] 2.5.1.1 (revision 42.0, 2024-11-19; note 82). The win32 `ace-strings.md` page gives `ZA` the same constant as `XA`; we follow MS-DTYP. We map by the SDDL token, not by number, so MS-DTYP's swap of `0xB` and `0xD` between 2.5.1.1 and 2.4.4.1 can't reach a value.

## Known limits

- **A registry number we can't read is kept as its raw text.** `registry.data.strings` holds a DWORD's data as its decimal string. DWORD data with more than 16 hex digits, or with no number, is kept there as the record's text (for example `DWORD (0xZZ)`).
- **SACL companion fields on an index that already mapped them.** An index created before 0.6.6.3 may already map a SACL companion field through its event-data catch-all. Upgrading that index keeps the catch-all mapping, including its `copy_to`; the upgrade only raises the field's length limit. Indices created on 0.6.6.3 map the field on its own.

## Per-channel residuals

Filled from the Winlogbeat comparison over every EVTX channel in the lab data. Each channel's residual list may show only the differences numbered above.
