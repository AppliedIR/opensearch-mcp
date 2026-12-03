"""A machine whose names are over the reply limit is listed, and every name
is reachable.

Before, a machine's names were returned whole in its row and `limit` paged
machines only: one machine with more than the reply limit's bytes of names
gave a page of no machine and no next_offset even at limit=1, and offset=1
skipped it. Now its row is listed with the names that fit, how many more
there are, and the call that lists them: idx_host_inventory with `machine`
pages that machine's names by the tool's own offset and limit. The host logs
are real; the cluster is a stand-in. Values are synthetic.
"""

from __future__ import annotations

import re

import pytest
from sift_common import host_identity as hi

from opensearch_mcp import server as srv

from .test_host_inventory_pages import case  # noqa: F401  (fixture)

pytestmark = pytest.mark.host_gate

NAMES = 250  # 250 short names, each with a few evidence references


def big_machine(case, names=NAMES, evidence=3) -> tuple[str, list[str]]:  # noqa: F811
    """One machine holding `names` short names, each read from `evidence`
    files; returns its id and its names in the inventory's order."""
    u = hi.unit_key("evidence/big")
    raws = [f"N{i:03d}" for i in range(names)]
    hi.append_observations(case, [{"kind": "unit", "unit": u, "locator": "evidence/big"}] + [
        {"kind": "name", "unit": u, "raw": r, "evidence": f"{r}-{e}.evtx", "origin": "artifact"}
        for r in raws for e in range(evidence)])  # fmt: skip
    key = hi.new_machine_key()
    hi.append_decision(case, {"action": "confirm", "examiner": "ex1", "args": {"machines": [
        {"key": key, "canonical": "BIG01", "pairs": [[u, r] for r in raws]}]}},
        hi.load(case).obs_offset)  # fmt: skip
    (m,) = hi.load(case).machines.values()
    return m.id, [raw for _, raw in m.pairs]


def test_the_machine_row_is_listed_with_the_names_that_fit(case):  # noqa: F811
    mid, raws = big_machine(case)
    inv = srv.idx_host_inventory(limit=1)
    assert srv._reply_bytes(inv) <= srv.REPLY_BYTES
    assert len(inv["machines"]) == 1, inv.get("page_note")  # before: none, no next_offset
    (row,) = inv["machines"]
    shown = [n["raw"] for n in row["names"]]
    assert 0 < len(shown) < len(raws) and shown == raws[: len(shown)]
    more = len(raws) - len(shown)
    assert row["names_total"] == len(raws)
    assert row["names_note"] == (
        f'{more} more names not shown: idx_host_inventory(machine="{mid}", offset={len(shown)})'
    )


@pytest.mark.parametrize("limit", [1, 50, 200])
def test_every_name_of_the_machine_is_reachable_by_its_pages(case, limit):  # noqa: F811
    mid, raws = big_machine(case)
    seen, offset = [], 0
    while offset < len(raws):
        page = srv.idx_host_inventory(machine=mid, offset=offset, limit=limit)
        assert srv._reply_bytes(page) <= srv.REPLY_BYTES
        assert page["machine"]["id"] == mid and page["names_total"] == len(raws)
        assert page["names"], page  # never empty while names remain
        seen += [n["raw"] for n in page["names"]]
        offset, last = page.get("next_offset", offset + limit), offset
        assert offset > last
    assert seen == raws


def test_the_notes_call_walked_to_the_end_lists_the_rest_each_once(case):  # noqa: F811
    """The row's names, then the call its note names walked to the end by the
    tool's own pages: every name, each once, in order."""
    mid, raws = big_machine(case)
    row = srv.idx_host_inventory(limit=1)["machines"][0]
    call = re.search(r'idx_host_inventory\(machine="(\w+)", offset=(\d+)\)$', row["names_note"])
    assert call and call[1] == mid, row["names_note"]
    seen, offset = [n["raw"] for n in row["names"]], int(call[2])
    while offset < len(raws):
        page = srv.idx_host_inventory(machine=call[1], offset=offset, limit=200)
        seen += [n["raw"] for n in page["names"]]
        offset, last = page.get("next_offset", offset + 200), offset
        assert offset > last
    assert seen == raws and len(set(seen)) == NAMES


def test_a_machine_not_in_the_case_is_named_in_the_error(case):  # noqa: F811
    big_machine(case, names=2)
    got = srv.idx_host_inventory(machine="0000000000000000")
    assert got == {"error": 'No machine "0000000000000000" in the case: give a machine\'s id '
                            "as idx_host_inventory lists it."}  # fmt: skip


def test_the_reply_measured_for_250_names(case, monkeypatch):  # noqa: F811
    """The machine row as the listing built it before: every name whole. Its
    size is printed for the record; it is over the reply limit, which is why
    the row is cut."""
    big_machine(case)
    monkeypatch.setattr(srv, "REPLY_BYTES", 10**9)  # nothing cut: the whole row
    inv = srv.idx_host_inventory(limit=1)
    (row,) = inv["machines"]
    assert len(row["names"]) == NAMES and "names_note" not in row
    whole = srv._reply_bytes(inv)
    print(f"{NAMES} names, 3 evidence items each: the reply is {whole:,} bytes")
    assert whole > 32_000, whole
