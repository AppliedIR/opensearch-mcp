"""A stamp is written only into an index whose checked-value field is mapped.

An index made before triage recorded the value it judged has no mapping for it.
A stamp written into such an index maps the field dynamically, as text, and no
later mapping can change that. So a run writes stamps only into the indices it
has confirmed: mapped by this run, or mapped already. An index the run had no
time to map gets no stamp this run, is named in the result, and is mapped and
stamped by the next run, which maps only the indices still without it.

The cluster is a stand-in on the run's clock: each mapping request takes its
time on the clock, and a stamp written into an index with no mapping for the
field maps it text, as OpenSearch's dynamic mapping does."""

# ruff: noqa: F811 (the fixture is imported, then named as a test argument)

from __future__ import annotations

from fnmatch import fnmatch
from unittest.mock import patch

import pytest
from opensearchpy.exceptions import ConnectionError, ConnectionTimeout, RequestError
from test_triage_every_value import Mapped, _background, gateway  # noqa: F401

from opensearch_mcp import server as srv
from opensearch_mcp import triage_remote as tr

pytestmark = pytest.mark.stamp_gate  # the real check of which indices a stamp may go into

CONFLICT = "mapper [triage.value] cannot be changed from type [text] to [keyword]"


def _covered(expression: str, names: list[str]) -> list[str]:
    """The names an index expression reaches: its parts in order, a `-` part
    leaving out what it matches."""
    reached = []
    for name in names:
        hit = False
        for part in expression.split(","):
            if part.startswith("-"):
                hit = hit and not fnmatch(name, part[1:])
            elif fnmatch(name, part):
                hit = True
        if hit:
            reached.append(name)
    return reached


class OldIndices(Mapped):
    """`k` registry indices made before triage's checked value: none has it mapped.
    Each mapping request takes `each` seconds and maps it keyword; one on an index
    already mapped text is refused, as OpenSearch refuses it. A stamp written into
    an index with no mapping for the field maps it text. The refresh takes
    `refresh` seconds."""

    def __init__(self, clock, k, each, refresh, **kw):
        super().__init__(clock=clock, **kw)
        self.names = [f"case-c1-registry-h{i:02d}" for i in range(k)]
        self.mappings: dict[str, str | None] = dict.fromkeys(self.names)
        self.each, self.refresh_takes = each, refresh
        self.writes: list[tuple[str, list[str], list[str]]] = []  # (expression, reached, unmapped)
        self.cat.indices.side_effect = lambda **kw: self._log(
            "list", kw, [{"index": n} for n in _covered(kw["index"], self.names)]
        )
        self.indices.put_mapping.side_effect = self._put
        self.indices.get_field_mapping.side_effect = self._fields
        self.indices.refresh.side_effect = self._refresh

    def _refresh(self, **kw):
        self.clock.t += self.refresh_takes

    def _put(self, index, **kw):
        self._log("map", kw, None)
        self.clock.t += self.each
        if self.mappings[index] == "text":
            err = {"type": "illegal_argument_exception", "reason": CONFLICT}
            raise RequestError(400, "illegal_argument_exception", {"error": err, "status": 400})
        self.mappings[index] = "keyword"
        return {"acknowledged": True}

    def _fields(self, index, fields, **kw):
        def mapped(kind):
            return {"triage.value": {"mapping": {"value": {"type": kind}}}} if kind else {}

        return {n: {"mappings": mapped(self.mappings[n])} for n in _covered(index, self.names)}

    def update_by_query(self, index, body, **kw):
        if "ctx._source['triage.op_id'] = params.op_id" in str(body):  # a stamp write
            reached = _covered(index, self.names)
            unmapped = [n for n in reached if self.mappings[n] is None]
            self.writes.append((index, reached, unmapped))
            for n in unmapped:
                self.mappings[n] = "text"  # dynamically, for good
        return super().update_by_query(index, body, **kw)


@pytest.fixture
def old_indices(gateway, monkeypatch):
    """A background run's cluster of old indices, the case's names its patterns."""
    monkeypatch.setattr(tr, "_index", lambda ix, at="", deadline=None: f"case-c1-{at}*")
    return lambda k, each, refresh: OldIndices(gateway["clock"], k, each, refresh, n=10)


def test_no_stamp_goes_into_an_index_whose_mapping_the_run_did_not_confirm(old_indices):
    """40 old indices, each mapping request 0.3 s, after a 4 s refresh: the run maps
    those it has time for, writes stamps only into them, and names the others as
    left unstamped this run."""
    cluster = old_indices(40, 0.3, 4)
    res = _background(cluster)
    assert cluster.writes and any(reached for _, reached, _ in cluster.writes), cluster.writes
    into_unmapped = [(index, unmapped) for index, _, unmapped in cluster.writes if unmapped]
    assert into_unmapped == [], into_unmapped
    left = sorted(n for n, kind in cluster.mappings.items() if kind != "keyword")
    assert left, cluster.mappings  # the probe limit left some unmapped this run
    assert res["_unstamped"]["indices"] == left, res.get("_unstamped")
    assert "error" not in res, res


def test_the_next_run_maps_and_stamps_the_indices_this_run_left(old_indices):
    """30 old indices, each mapping request 0.3 s, after a 4 s refresh: the first run
    leaves some unmapped and unstamped; the next run maps only those, and stamps
    them."""
    cluster = old_indices(30, 0.3, 4)
    _background(cluster)
    left = [n for n, kind in cluster.mappings.items() if kind != "keyword"]
    assert left, cluster.mappings
    tried, writes = len(cluster.indices.put_mapping.call_args_list), len(cluster.writes)
    res = _background(cluster)
    again = [c.kwargs["index"] for c in cluster.indices.put_mapping.call_args_list[tried:]]
    assert again == left, again  # only those still without the mapping
    assert all(kind == "keyword" for kind in cluster.mappings.values()), cluster.mappings
    stamped = {n for _, reached, _ in cluster.writes[writes:] for n in reached}
    assert set(left) <= stamped, (left, stamped)
    assert "_unstamped" not in res, res["_unstamped"]


def test_an_old_index_s_checked_value_is_never_mapped_as_text(old_indices):
    """A refresh that uses 9.5 s of the probe limit leaves no time to map any of the
    5 old indices: none is stamped, so none has the field mapped text."""
    cluster = old_indices(5, 0.3, 9.5)
    _background(cluster)
    assert "text" not in cluster.mappings.values(), cluster.mappings
    assert all(not reached for _, reached, _ in cluster.writes), cluster.writes


def _listing_fails(cluster):
    cluster.cat.indices.side_effect = ConnectionError("N/A", "connection refused", None)


def _listing_names_none(cluster):
    cluster.cat.indices.side_effect = lambda **kw: cluster._log("list", kw, [])


def _field_read_fails(cluster):
    cluster.indices.get_field_mapping.side_effect = ConnectionTimeout("TIMEOUT", "timed out", None)


def _status(route, cluster):
    """The run's status, as the tool call or the post-ingest run reports it, and its
    results."""
    if route == "tool":
        with patch.object(srv, "_get_os", return_value=cluster):
            resp = srv.idx_enrich_triage(case_id="c1")
        return resp["status"], resp["details"]
    res = _background(cluster)
    failed, incomplete = tr.unfinished(res)
    return ("incomplete" if failed or incomplete else "complete"), res


@pytest.mark.parametrize("route", ["tool", "background"])
@pytest.mark.parametrize(
    "unanswered, named",
    [
        (_listing_fails, "couldn't list"),
        (_listing_names_none, "named no index"),
        (_field_read_fails, "couldn't read"),
    ],
    ids=["the listing fails", "the listing names none", "the field read fails"],
)
def test_a_run_that_cannot_confirm_any_index_says_incomplete_and_why(
    old_indices, route, unanswered, named
):
    """When the cluster doesn't answer which indices there are, or which of them
    have the checked value mapped, the run confirms none: it writes no stamp, and
    says incomplete, naming what it couldn't learn, never complete."""
    cluster = old_indices(5, 0.3, 1)
    unanswered(cluster)
    status, res = _status(route, cluster)
    assert all(not reached for _, reached, _ in cluster.writes), cluster.writes
    assert "text" not in cluster.mappings.values(), cluster.mappings
    assert status == "incomplete", res
    assert res["_unstamped"]["status"] == "incomplete", res.get("_unstamped")
    assert named in res["_unstamped"]["reason"], res["_unstamped"]
