"""A Security event with no rows of its own names its actor in user.effective.name.

The OpenSearch instructions say so: in such an event user.name is TargetUserName
or absent, and user.effective.name the actor. Both come from the table's `*`
rows, which every record without rows of its own takes. A DCSync search on
user.name finds nothing in a 4662 record; the actor is in user.effective.name.

The records are synthetic.
"""

from __future__ import annotations

import pytest
from test_evtx_fields_table import ABSENT, TSV, _record

from opensearch_mcp.normalize import normalize_event


def _rows():
    return [line.split("\t") for line in TSV.read_text().splitlines()[1:] if line]


def test_the_rows_every_record_takes_put_subject_in_effective_and_target_in_user_name():
    generic = {r[3]: r[4].split(",") for r in _rows() if r[:3] == ["*", "*", "*"]}
    assert generic["user.effective.name"] == ["SubjectUserName"]
    assert generic["user.name"][0] == "TargetUserName"


# 4662: an operation on a directory object (DCSync's replication rights), no
# TargetUserName; 4740: an account locked out, TargetUserName the account
CASES = [
    ("4662-no-target", 4662, {"SubjectUserName": "eve", "SubjectDomainName": "EXAMPLE"}, ABSENT),
    ("4740-target", 4740, {"SubjectUserName": "DC01$", "TargetUserName": "asmith"}, "asmith"),
]


@pytest.mark.parametrize("eid, data, name", [c[1:] for c in CASES], ids=[c[0] for c in CASES])
def test_a_security_event_with_no_rows_of_its_own_has_its_actor_in_user_effective_name(
    eid, data, name
):
    assert not [r for r in _rows() if r[0] == "Security" and str(eid) in r[2].split(",")]
    doc = normalize_event(_record(eid, data))
    assert doc.get("user.name", ABSENT) == name
    assert doc.get("user.effective.name") == data["SubjectUserName"]
