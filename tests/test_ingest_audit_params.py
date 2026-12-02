"""Each idx_ingest audit entry records the call's arguments, all but the
password, on every path that writes one: the directory preview, the container
preview, the shard-capacity refusal and the launch.

The MCP tool runs up to the spawn (test_ingest_log_path.launch: the cluster,
the spawn and the status are stubbed). The real srv.audit.log is wrapped, so
each call's params are what the writer was given.

An include or exclude name the ingest doesn't know, or never runs, is refused,
with an entry that holds the whole refusal. A known name is accepted. The reply and
the entry then say, against the default call (neither argument) as the run plans it
(ingest.planned_run): an include name that runs anyway or doesn't run, what the
include leaves out, and an exclude that changes nothing. So no entry records a
scope the run would have ignored, or a narrowing it doesn't name.
"""

from __future__ import annotations

import inspect
import json
from unittest import mock

import pytest
from _helpers import make_windows_tree
from test_ingest_log_path import launch  # noqa: F401

from opensearch_mcp import ingest, shard_capacity
from opensearch_mcp.tools import TOOLS

GIVEN = {
    "hostname": "h",
    "include": ["prefetch"],
    "exclude": ["mft"],
    "source_timezone": "UTC",
    "all_logs": True,
    "reduced_ids": True,
    "full": True,
    "vss": True,
    "no_hayabusa": True,
}
SECRET = {"password": "s3cret-archive-pw"}


@pytest.fixture
def logged(launch, monkeypatch):  # noqa: F811
    srv, evidence, vhir = launch
    seen = []
    real = srv.audit.log

    def spy(*a, **k):
        seen.append(k)
        return real(*a, **k)

    monkeypatch.setattr(srv.audit, "log", spy)
    monkeypatch.setattr(srv, "_get_os", lambda: mock.MagicMock())
    (evidence / "mac.dmg").write_bytes(b"\0" * 16)
    return srv, evidence, seen


def _call(srv, evidence, path, monkeypatch, **given) -> dict:
    """One idx_ingest call down the path: GIVEN and SECRET, with `given` over them."""
    given = {**GIVEN, **SECRET, **given}
    if path == "dir_preview":
        return srv.idx_ingest(path=str(evidence / "host-a"), dry_run=True, **given)
    if path == "container_preview":
        monkeypatch.setattr(srv, "_container_scan", lambda *a, **k: {})
        return srv.idx_ingest(path=str(evidence / "mac.dmg"), dry_run=True, **given)
    if path == "refusal":
        monkeypatch.setattr(
            shard_capacity, "check_shard_headroom", lambda *a, **k: (False, "full")
        )
    return srv.idx_ingest(path=str(evidence / "host-a"), dry_run=False, **given)


PATHS = ["dir_preview", "container_preview", "refusal", "launch"]


@pytest.mark.parametrize("path", PATHS)
def test_the_entry_records_every_non_secret_argument(logged, monkeypatch, path):
    srv, evidence, seen = logged
    _call(srv, evidence, path, monkeypatch)
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    params = entry["params"]
    missing = {k: v for k, v in GIVEN.items() if params.get(k, "<absent>") != v}
    assert not missing, f"{path}: params {sorted(params)} lack {sorted(missing)}"


@pytest.mark.parametrize("path", PATHS)
def test_guard_the_password_is_never_recorded(logged, monkeypatch, path):
    srv, evidence, seen = logged
    _call(srv, evidence, path, monkeypatch)
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    assert SECRET["password"] not in repr(entry), entry


@pytest.mark.parametrize("path", PATHS)
def test_control_the_entry_records_path_and_dry_run(logged, monkeypatch, path):
    srv, evidence, seen = logged
    _call(srv, evidence, path, monkeypatch)
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    assert entry["params"]["path"].endswith(("host-a", "mac.dmg"))
    assert entry["params"]["dry_run"] is (path in ("dir_preview", "container_preview"))


# Each entry's own keys beyond the arguments.
EXTRAS = {
    "dir_preview": set(),
    "container_preview": {"container"},
    "refusal": set(),
    "launch": {"hosts", "pid", "run_id"},
}


def _arguments(srv) -> dict:
    """idx_ingest's arguments and their defaults, from its signature."""
    return {n: p.default for n, p in inspect.signature(srv.idx_ingest).parameters.items()}


def _entry(seen) -> dict:
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    return entry


@pytest.mark.parametrize("path", PATHS)
def test_the_entry_keys_are_the_signature_less_password(logged, monkeypatch, path):
    srv, evidence, seen = logged
    _call(srv, evidence, path, monkeypatch)
    lacking = set(_arguments(srv)) - {"password"} - set(_entry(seen)["params"])
    assert not lacking, f"{path}: params lack {sorted(lacking)}"


def test_defaults_are_recorded_too(logged):
    srv, evidence, seen = logged
    srv.idx_ingest(path=str(evidence / "host-a"), dry_run=False)
    params = _entry(seen)["params"]
    want = {n: d for n, d in _arguments(srv).items() if n not in ("password", "path")}
    want["dry_run"] = False
    assert {n: params.get(n, "<absent>") for n in want} == want


@pytest.mark.parametrize("path", PATHS)
def test_guard_no_later_local_is_recorded(logged, monkeypatch, path):
    srv, evidence, seen = logged
    _call(srv, evidence, path, monkeypatch)
    allowed = set(_arguments(srv)) - {"password"} | EXTRAS[path]
    extra = set(_entry(seen)["params"]) - allowed
    assert not extra, f"{path}: params hold names that are not arguments: {sorted(extra)}"


def test_guard_no_argument_shares_a_name_with_an_entry_extra(logged):
    """GUARD: passes today, and fails the day an argument takes an extra's name.
    An entry's extra (container; hosts, pid, run_id) would replace that argument's
    value in the entry without a word."""
    srv, _evidence, _seen = logged
    clash = set(_arguments(srv)) & set().union(*EXTRAS.values())
    assert not clash, f"arguments named like an entry's extra: {sorted(clash)}"


@pytest.mark.parametrize("given", ["evidence/host-r", "./evidence/host-r"])
def test_guard_a_case_relative_path_is_recorded_as_read(logged, given):
    srv, evidence, seen = logged
    case_dir = srv._active_case()[1]
    make_windows_tree(case_dir / "evidence" / "host-r")
    srv.idx_ingest(path=given, dry_run=True)
    recorded = _entry(seen)["params"]["path"]
    assert recorded == str(case_dir / given), recorded
    assert recorded != given


def _preview(srv, evidence, **given) -> dict:
    return srv.idx_ingest(path=str(evidence / "host-a"), dry_run=True, **given)


def _runs(include, exclude, full: bool) -> set:
    """The names the planned run runs: its EZ tools, plaso and custom artifacts,
    and evtx when it reads the event logs."""
    tools, plaso, custom, logs = ingest.planned_run(include, exclude, full)
    return {t.cli_name for t in tools} | plaso | custom | ({"evtx"} if logs else set())


LIMITS = "This include limits the other artifacts to those named; not run: "


def _cap(clause: str) -> str:
    """A clause as the note starts it: its first letter a capital."""
    return clause[:1].upper() + clause[1:]


def _left_out(note: str) -> set:
    """The names the note says the include leaves out."""
    listed = note.partition(LIMITS)[2].split(". ")[0].removesuffix(".")
    return set(filter(None, listed.split(", ")))


def _refused(got: dict, seen: list, arg: str, name: str) -> str:
    """The refusal's text, after checking it names the argument and the name and
    that the call wrote one entry saying it was refused."""
    assert "error" in got, got
    assert arg in got["error"] and name in got["error"], got
    (entry,) = [k for k in seen if k.get("tool") == "idx_ingest"]
    assert str(entry.get("result_summary", "")).startswith("refused: "), entry
    return got["error"]


@pytest.mark.parametrize("arg", ["include", "exclude"])
@pytest.mark.parametrize("given", [["jumplist"], ["mft,bogus"]], ids=["typo", "joined"])
def test_red_a_name_the_run_does_not_know_is_refused(logged, arg, given):
    srv, evidence, seen = logged
    unknown = given[0].split(",")[-1]
    why = _refused(_preview(srv, evidence, **{arg: given}), seen, arg, repr(unknown))
    assert "doesn't know" in why, why


@pytest.mark.parametrize("arg", ["include", "exclude"])
def test_red_a_tool_that_never_runs_gets_its_own_text(logged, arg):
    srv, evidence, seen = logged
    why = _refused(_preview(srv, evidence, **{arg: ["evtxecmd"]}), seen, arg, "evtxecmd")
    assert "evtxecmd isn't run on this box" in why and "doesn't know" not in why, why


@pytest.mark.parametrize(
    "given, says",
    [
        ({"include": ["evtx"]}, "Evtx runs anyway (by default)"),
        ({"include": ["amcache"]}, "Amcache runs anyway (tier 1)"),
        ({"include": ["lnk"]}, "Lnk runs anyway (tier 2)"),
        ({"include": ["mft"], "full": True}, "Mft runs anyway (with full)"),
        ({"include": ["prefetch"]}, "Prefetch runs anyway (by default)"),
        (
            {"include": ["registry_user"], "exclude": ["registry"]},
            "Registry_user doesn't run: the exclude drops it",
        ),
        ({"exclude": ["mft"]}, "Excluding mft changes nothing: it doesn't run without full"),
        (
            {"include": ["amcache"], "exclude": ["lnk"]},
            "Excluding lnk changes nothing: the include leaves it out",
        ),
        (
            {"exclude": ["registry", "registry_user"]},
            "Excluding registry_user changes nothing: excluding registry already drops it",
        ),
    ],
    ids=[
        "evtx-in",
        "tier1-in",
        "tier2-in",
        "full-in",
        "plaso-in",
        "in-but-out",
        "tier3-out",
        "out-of-the-include",
        "registry-pair",
    ],
)
def test_red_the_note_gives_each_name_its_reason(logged, given, says):
    srv, evidence, seen = logged
    got = _preview(srv, evidence, **given)
    assert "error" not in got and says in got.get("scope_note", ""), got
    assert got["scope_note"] in str(_entry(seen).get("result_summary", "")), _entry(seen)


def test_red_an_include_name_that_adds_to_the_run_is_not_noted(logged):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, include=["amcache", "mft"])
    note = got.get("scope_note", "")
    assert "error" not in got and "Amcache runs anyway (tier 1)" in note, got
    assert "Mft runs anyway" not in note and "mft" not in _left_out(note), got


@pytest.mark.parametrize("full", [False, True], ids=["default", "full"])
@pytest.mark.parametrize("name", ["amcache", "evtx", "mft"])
def test_red_an_include_says_what_it_leaves_out(logged, name, full):
    """Even when each name runs anyway, the include narrows the run: the note
    lists what the default call runs and this one doesn't."""
    srv, evidence, seen = logged
    got = _preview(srv, evidence, include=[name], full=full)
    note = got.get("scope_note", "")
    assert _left_out(note) == _runs(None, None, full) - _runs({name}, None, full), got
    assert note in str(_entry(seen).get("result_summary", "")), _entry(seen)


@pytest.mark.parametrize("path", PATHS)
def test_red_every_route_gives_the_note_in_the_reply_and_the_entry(logged, monkeypatch, path):
    srv, evidence, seen = logged
    got = _call(srv, evidence, path, monkeypatch, include=["amcache"], full=False)
    note = got.get("scope_note", "")
    assert "Amcache runs anyway (tier 1)" in note and LIMITS in note, got
    assert note in str(_entry(seen).get("result_summary", "")), _entry(seen)


def test_red_the_refusal_is_recorded_whole(logged):
    srv, evidence, seen = logged
    why = _preview(srv, evidence, include=["jumplist"])["error"]
    assert _entry(seen)["result_summary"] == f"refused: {why}", _entry(seen)


def test_red_a_long_list_ends_with_how_many_more(logged):
    srv, evidence, _seen = logged
    why = _preview(srv, evidence, include=[f"bogus{i:02}" for i in range(40)])["error"]
    listed = why.partition("include names ")[2].partition(", which")[0]
    shown, _, more = listed.rpartition(", and ")
    assert len(shown) <= 120 and more.endswith(" more"), why
    assert shown.count("'bogus") + int(more.split()[0]) == 40, why


@pytest.mark.parametrize("given", [["a" * 130], ["a" * 130, "bbbbb"]], ids=["alone", "and-one"])
def test_red_a_name_past_the_limit_is_cut_to_fit_not_dropped(logged, given):
    srv, evidence, _seen = logged
    why = _preview(srv, evidence, include=given)["error"]
    listed = why.partition("include names ")[2].partition(", which")[0]
    first, _, more = listed.partition(", and ")
    assert first.startswith("'aaaa") and len(first) <= 120, why
    assert first.endswith("...'"), f"cut inside its quotes, the closing quote kept: {why}"
    assert more == ("1 more" if len(given) > 1 else ""), why


def test_red_the_note_s_clauses_are_separated_by_full_stops(logged):
    """The not-run clause's own "; " can't be read as the end of the clause."""
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, include=["amcache"], exclude=["lnk"])
    left_out = sorted(_runs(None, {"lnk"}, False) - _runs({"amcache"}, {"lnk"}, False))
    assert got.get("scope_note", "") == (
        "Amcache runs anyway (tier 1). "
        + LIMITS
        + ", ".join(left_out)
        + ". Excluding lnk changes nothing: the include leaves it out."
    ), got


@pytest.mark.parametrize(
    "given",
    [
        {"include": ["amcache"]},
        {"exclude": ["mft"]},
        {"include": ["registry_user"], "exclude": ["registry"]},
        {"exclude": ["registry", "registry_user"]},
        {"include": ["amcache", "prefetch"], "exclude": ["lnk", "mft"]},
    ],
    ids=["include", "exclude", "in-but-out", "registry-pair", "mixed"],
)
def test_red_each_clause_starts_with_a_capital_and_the_note_ends_with_a_full_stop(logged, given):
    srv, evidence, _seen = logged
    note = _preview(srv, evidence, **given).get("scope_note", "")
    clauses = note.removesuffix(".").split(". ")
    assert note.endswith(".") and all(c[:1].isupper() for c in clauses), note


def _never_run() -> set:
    """The EZ tools the run never plans (evtxecmd: no binary)."""
    return set(TOOLS) - {t.cli_name for t in ingest.planned_run(None, None, True)[0]}


@pytest.mark.parametrize("arg", ["include", "exclude"])
def test_red_the_refusal_lists_the_accepted_names(logged, arg):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, **{arg: ["jumplist"]})
    listed = got.get("error", "").partition("Accepted names: ")[2].removesuffix(".")
    assert set(listed.split(", ")) == ingest.ARTIFACT_NAMES - _never_run(), got


@pytest.mark.parametrize("full", [False, True], ids=["default", "full"])
@pytest.mark.parametrize("arg", ["include", "exclude"])
def test_guard_each_name_is_refused_or_described_against_the_default(logged, arg, full):
    """GUARD: every name the run could act on (what the planned run holds with
    everything on, every EZ tool) and one it can't, alone in its argument. Refused
    only when the ingest doesn't know it or never runs it. Otherwise the note is set
    against the default call (neither argument): an include name is said to run
    anyway exactly when the default runs it, and the include's not-run list is what
    the default runs and this call doesn't; an exclude is noted exactly when the
    default run is left as it is."""
    srv, evidence, _seen = logged
    default = _runs(None, None, full)
    wrong = []
    for n in sorted(_runs(None, None, True) | set(TOOLS) | {"bogus"}):
        got = _preview(srv, evidence, full=full, **{arg: [n]})
        note = got.get("scope_note", "")
        if n == "bogus" or n in _never_run():
            ok = "error" in got
        elif arg == "include":
            left_out = default - _runs({n}, None, full)
            ran_anyway = f"{_cap(n)} runs anyway (" in note
            ok = "error" not in got and ran_anyway == (n in default)
            ok = ok and _left_out(note) == left_out
        else:
            unchanged = _runs(None, {n}, full) == default
            ok = "error" not in got and (f"Excluding {n} changes nothing" in note) == unchanged
        if not ok:
            wrong.append(n)
    assert not wrong, f"{arg} (full={full}): wrong answer for {wrong}"


def test_ctl_excludes_that_change_the_run_give_no_note(logged):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, exclude=["amcache", "evtx"])
    assert "error" not in got and "scope_note" not in got, got


@pytest.mark.parametrize(
    "exclude, full",
    [(["registry"], False), (["registry", "registry_user"], True)],
    ids=["registry-alone", "pair-under-full"],
)
def test_ctl_registry_user_is_noted_only_where_registry_drops_it(logged, exclude, full):
    """Without full, excluding registry drops registry_user too (tools.py); under
    full it doesn't, so each exclude of the pair changes the run."""
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, exclude=exclude, full=full)
    assert "error" not in got and "scope_note" not in got, got


@pytest.mark.parametrize(
    "include, exclude",
    [([" MFT "], [" Amcache "]), ([], [])],
    ids=["case-and-space", "empty"],
)
def test_ctl_a_name_as_the_cli_reads_it_and_an_empty_list_are_accepted(logged, include, exclude):
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, include=include, exclude=exclude)
    assert "error" not in got, got


# Written out by hand from tools.py (tiers, the include keeps tier 1, full runs
# every EZ tool) and ingest.py (plaso and custom names only when included or no
# include; evtx unless excluded), not from planned_run, which ingest() uses too.
# The default call runs amcache, shimcache, registry, registry_user, shellbags
# (tier 1), jumplists, lnk, recyclebin (tier 2), prefetch, srum, plaso, the eight
# custom artifacts and evtx; full adds mft, usn and timeline.
BY_HAND = [
    (
        {"include": ["amcache"]},
        "Amcache runs anyway (tier 1). This include limits the other artifacts to "
        "those named; not run: defender, firewall, httperr, iis, jumplists, lnk, plaso, "
        "prefetch, recyclebin, srum, ssh, tasks, transcripts, wer.",
    ),
    (
        {"include": ["amcache"], "exclude": ["lnk"]},
        "Amcache runs anyway (tier 1). This include limits the other artifacts to "
        "those named; not run: defender, firewall, httperr, iis, jumplists, plaso, "
        "prefetch, recyclebin, srum, ssh, tasks, transcripts, wer. Excluding lnk "
        "changes nothing: the include leaves it out.",
    ),
    (
        {"include": ["prefetch"]},
        "Prefetch runs anyway (by default). This include limits the other artifacts to "
        "those named; not run: defender, firewall, httperr, iis, jumplists, lnk, plaso, "
        "recyclebin, srum, ssh, tasks, transcripts, wer.",
    ),
    (
        {"include": ["mft"]},
        "This include limits the other artifacts to those named; not run: defender, "
        "firewall, httperr, iis, jumplists, lnk, plaso, prefetch, recyclebin, srum, ssh, "
        "tasks, transcripts, wer.",
    ),
    (
        {"include": ["mft"], "full": True},
        "Mft runs anyway (with full). This include limits the other artifacts to those "
        "named; not run: defender, firewall, httperr, iis, plaso, prefetch, srum, ssh, "
        "tasks, transcripts, wer.",
    ),
    ({"exclude": ["mft"]}, "Excluding mft changes nothing: it doesn't run without full."),
    (
        {"exclude": ["registry", "registry_user"]},
        "Excluding registry_user changes nothing: excluding registry already drops it.",
    ),
]


@pytest.mark.parametrize(
    "given, note",
    BY_HAND,
    ids=["amcache", "amcache-less-lnk", "prefetch", "mft", "mft-full", "less-mft", "reg-pair"],
)
def test_red_the_note_is_as_written_by_hand(logged, given, note):
    """Kills a planned_run mutant the planned_run-derived rows share with the code
    (they move together): planned_run's custom set emptied, or tools.py's include
    keeping tier 2 (`cfg.tier != 1` -> `cfg.tier > 2`)."""
    srv, evidence, _seen = logged
    got = _preview(srv, evidence, **{"full": False, **given})
    assert got.get("scope_note", "") == note, got


def _written(srv) -> list:
    """The entries the real writer put in the case's opensearch-mcp.jsonl."""
    log = srv._active_case()[1] / "audit" / "opensearch-mcp.jsonl"
    return [json.loads(line) for line in log.read_text().splitlines() if line.strip()]


def _text(summary) -> str:
    """A written result_summary's text (the writer keeps a dict, wraps a string)."""
    return " ".join(map(str, summary.values())) if isinstance(summary, dict) else str(summary)


# The default call's names, all included: one "runs anyway" clause each, a note
# past 500 characters
EVERY_DEFAULT = (
    "amcache shimcache registry registry_user shellbags jumplists lnk recyclebin "
    "prefetch srum plaso transcripts defender iis httperr tasks wer firewall ssh evtx"
).split()


@pytest.mark.parametrize(
    "given", [{"include": ["jumplist"]}, {"include": EVERY_DEFAULT}], ids=["refusal", "long-note"]
)
def test_red_the_written_entry_holds_the_params_and_the_whole_text(logged, monkeypatch, given):
    """The real audit writer, into the fixture's tmp case (the spawn stubbed): the
    entry on disk, not what the writer was given. Kills a writer that cuts or
    changes the entry (sift_common's _summarize cuts a string summary at 500)."""
    for name in ("VHIR_AUDIT_DIR", "VHIR_CASE_DIR"):
        monkeypatch.delenv(name, raising=False)
    srv, evidence, seen = logged
    got = _preview(srv, evidence, **given, **SECRET)
    text = got.get("error") or got.get("scope_note", "")
    assert text and ("error" in got or len(text) > 500), got
    (written,) = [e for e in _written(srv) if e.get("tool") == "idx_ingest"]
    assert written["params"] == json.loads(json.dumps(_entry(seen)["params"], default=str))
    assert SECRET["password"] not in json.dumps(written)
    assert text in _text(written["result_summary"]), written["result_summary"]


# The longest note, measured by the row below: the audit's bound
NOTE_BOUND = 1397
# Included and excluded: each "doesn't run" (the tier-1 tools and evtx)
BOTH = "amcache evtx registry registry_user shellbags shimcache".split()
# Excluded only: each "changes nothing", for the longest reason it can have
LEAVES = (
    "defender firewall httperr iis jumplists lnk plaso prefetch recyclebin srum ssh tasks "
    "transcripts wer"
).split()
WHY = {
    **dict.fromkeys(LEAVES, "the include leaves it out"),
    **dict.fromkeys(["mft", "timeline", "usn"], "it doesn't run without full"),
    "registry_user": "excluding registry already drops it",
}


@pytest.mark.parametrize("out", LEAVES)
def test_guard_the_longest_note_is_within_the_bound(logged, out):
    """GUARD, measured: the call that gives every accepted name its longest clause
    (full off; under full the EZ names' clauses are shorter), with one LEAVES name,
    `out`, left out of the exclude: its "changes nothing" clause (n+53) becomes
    the not-run clause (65+n), 12 longer; a second name out adds n+2 and loses
    n+55. The note is written out by construction and must be at most NOTE_BOUND,
    so the bound fails the day a clause grows or a name is added. The leg prints
    the length (-rP)."""
    srv, evidence, _seen = logged
    assert set(BOTH) | set(WHY) == ingest.ARTIFACT_NAMES - _never_run()
    excluded = sorted({*BOTH, *WHY} - {out})
    clauses = [f"{n} doesn't run: the exclude drops it" for n in BOTH]
    clauses += [f"this include limits the other artifacts to those named; not run: {out}"]
    clauses += [f"excluding {n} changes nothing: {WHY[n]}" for n in sorted(WHY) if n != out]
    want = ". ".join(_cap(c) for c in clauses) + "."
    got = _preview(srv, evidence, include=BOTH, exclude=excluded, full=False)
    note = got.get("scope_note", "")
    print(f"longest scope note ({out} out): {len(note)} characters ({len(want)} built)")
    assert note == want, got
    assert len(note) <= NOTE_BOUND, len(note)
