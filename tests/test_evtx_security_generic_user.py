"""A Security event with no row naming user.effective.* has none.

user.effective.* is the account a new process ran as (4688), or whose
credentials an explicit logon attempt used (4648): only the rows of those ids
name it. In a Security event with no rows of its own, user.name is
TargetUserName or absent, user.domain its DOMAIN\\ part, and there is no
user.id, from the table's `*` rows, which every record without rows of its own
takes. Its actor stays in the raw SubjectUserName only: a DCSync search on
user.name or user.domain finds nothing in a 4662 record.

The records are synthetic.
"""

from __future__ import annotations

import pytest
from test_evtx_fields_table import ABSENT, TSV, _record

from opensearch_mcp.normalize import normalize_event

_EFFECTIVE = ("user.effective.name", "user.effective.domain", "user.effective.id")


def _rows():
    return [line.split("\t") for line in TSV.read_text().splitlines()[1:] if line]


def test_the_rows_every_record_takes_put_target_in_user_name_and_name_no_effective():
    generic = {r[3]: (r[4].split(","), r[6]) for r in _rows() if r[:3] == ["*", "*", "*"]}
    assert [f for f in _EFFECTIVE if f in generic] == []
    assert generic["user.name"][0][0] == "TargetUserName"
    # user.domain is the domain half of the very value user.name is the name half of
    assert generic["user.domain"] == (generic["user.name"][0], "domain")
    assert "user.id" not in generic


def test_only_the_ids_whose_rows_name_it_write_user_effective():
    named = {r[2] for r in _rows() if r[3] in _EFFECTIVE}
    assert {i for ids in named for i in ids.split(",")} == {"4648", "4688"}


# 4662: an operation on a directory object (DCSync's replication rights), no
# TargetUserName; 4740: an account locked out, TargetUserName the account. The
# actor's SubjectDomainName and SubjectUserSid fill neither user.domain nor user.id
_BY = {"SubjectUserSid": "S-1-5-21-1-2-3-1104", "SubjectDomainName": "EXAMPLE"}
CASES = [
    ("4662-no-target", 4662, {**_BY, "SubjectUserName": "eve"}, ABSENT, ABSENT),
    ("4740-target", 4740, {**_BY, "SubjectUserName": "DC01$", "TargetUserName": "asmith"},
     "asmith", ABSENT),
    ("4740-domain-target", 4740,
     {**_BY, "SubjectUserName": "DC01$", "TargetUserName": "CORP\\asmith"}, "asmith", "CORP"),
]  # fmt: skip


@pytest.mark.parametrize(
    "eid, data, name, domain", [c[1:] for c in CASES], ids=[c[0] for c in CASES]
)
def test_a_security_event_with_no_rows_of_its_own_names_no_effective_user(eid, data, name, domain):
    assert not [r for r in _rows() if r[0] == "Security" and str(eid) in r[2].split(",")]
    doc = normalize_event(_record(eid, data))
    assert doc.get("user.name", ABSENT) == name
    assert doc.get("user.domain", ABSENT) == domain
    assert "user.id" not in doc
    assert [f for f in _EFFECTIVE if f in doc] == []
    assert doc["winlog.event_data"]["SubjectUserName"] == data["SubjectUserName"]
