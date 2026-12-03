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


def big_machine(case, names=NAMES, evidence=3, host="BIG01", raws=None):  # noqa: F811
    """One machine, `host`, holding `names` short names (or `raws`), each read
    from `evidence` files; returns its id and its names in the inventory's
    order."""
    u = hi.unit_key(f"evidence/{host}")
    raws = raws or [f"N{i:03d}" for i in range(names)]
    hi.append_observations(case, [{"kind": "unit", "unit": u, "locator": f"evidence/{host}"}] + [
        {"kind": "name", "unit": u, "raw": r, "evidence": f"{r[:8]}-{e}.evtx",
         "origin": "artifact"} for r in raws for e in range(evidence)])  # fmt: skip
    key = hi.new_machine_key()
    hi.append_decision(case, {"action": "confirm", "examiner": "ex1", "args": {"machines": [
        {"key": key, "canonical": host, "pairs": [[u, r] for r in raws]}]}},
        hi.load(case).obs_offset)  # fmt: skip
    m = hi.load(case).machine_of_key(key)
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


NAMED_CASE = r'idx_host_inventory\(machine="(\w+)", case_id="([^"]+)", offset=(\d+)\)$'


def test_a_note_asked_for_a_case_carries_it_and_its_call_walks_every_name(case):  # noqa: F811
    """Asked with case_id, the note's call names that case too: parsed (machine,
    case and offset) and walked to the end, it lists the rest, each once."""
    mid, raws = big_machine(case)
    cid = srv._get_active_case()
    row = srv.idx_host_inventory(case_id=cid, limit=1)["machines"][0]
    call = re.search(NAMED_CASE, row["names_note"])
    assert call and (call[1], call[2]) == (mid, cid), row["names_note"]
    seen, offset = [n["raw"] for n in row["names"]], int(call[3])
    while offset < len(raws):
        page = srv.idx_host_inventory(machine=call[1], case_id=call[2], offset=offset, limit=200)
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


def test_several_machines_over_the_cap_share_a_listing_page(case):  # noqa: F811
    """Each row is cut to its quarter, so one page lists more than one of them
    within the reply limit, and the listing's pages reach every machine."""
    made = dict(big_machine(case, host=f"BIG{i:02d}") for i in range(1, 6))
    seen, offset = [], 0
    while offset < len(made):
        inv = srv.idx_host_inventory(offset=offset)
        assert srv._reply_bytes(inv) <= srv.REPLY_BYTES
        rows = inv["machines"]
        assert len(rows) > 1 or offset == len(made) - 1, inv.get("page_note")
        for row in rows:
            shown = [n["raw"] for n in row["names"]]
            assert row["names_total"] == NAMES and "names_note" in row
            assert 0 < len(shown) < NAMES and shown == made[row["id"]][: len(shown)]
        seen += [row["id"] for row in rows]
        offset, last = inv.get("next_offset", offset + 50), offset
        assert offset > last
    assert sorted(seen) == sorted(made) and len(seen) == len(made)


@pytest.mark.parametrize("n", [9_000, 40_000])  # over the cap; 40,000: over the reply too
def test_a_first_name_over_the_cap_is_listed_alone_and_cut_only_past_the_reply(case, n):  # noqa: F811
    """At least one name: a raw name longer than REPLY_BYTES // 4 is the row's one
    name, whole while the reply holds it, else cut as any long value is."""
    long = "a" * n
    mid, raws = big_machine(case, raws=[long, *(f"N{i:03d}" for i in range(10))])
    inv = srv.idx_host_inventory()
    assert srv._reply_bytes(inv) <= srv.REPLY_BYTES
    (row,) = inv["machines"]
    (name,) = row["names"]
    assert row["names_total"] == 11 and row["names_note"].startswith("10 more names not shown")
    if n < srv.REPLY_BYTES:
        assert name["raw"] == long and "_cut" not in inv
    else:
        assert long.startswith(name["raw"][:-3]) and name["raw"].endswith("...")
        assert inv["_cut"]["machines[0].names[0].raw"] == n
