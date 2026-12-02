"""A run can be cancelled in the Hosts tab until it starts writing, while it
waits for a place among the running ingests: whether its hosts waited and
passed or it never waited for them. The cancelled run takes no place, and the
next run waiting for one starts. Values are synthetic."""

from __future__ import annotations

import contextlib
import fcntl
import functools
import os
import threading
import time

import pytest
from sift_common import host_gate
from sift_common import host_identity as hi
from test_host_gate_ingest import (
    RUN,
    SLOT_WAIT,
    _delimited,
    _end,
    _listed,
    _running,
    _slot_wait,
    _until,
    gate,  # noqa: F401 - the fixture
    others,  # noqa: F401 - the fixture
)

from opensearch_mcp import ingest_cli as cli
from opensearch_mcp import ingest_status

pytestmark = pytest.mark.host_gate


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    """Each row's HOME is its own: nothing it runs writes outside tmp_path."""
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


@contextlib.contextmanager
def _ended(g, t, run=RUN):
    """However the row ends, its run is cancelled and its thread joined
    before the fixture's patches are undone."""
    try:
        yield
    finally:
        with contextlib.suppress(hi.HostLogError):  # already cancelled, or it wrote
            host_gate.cancel(g.case_dir, run, "ex1")
        t.join(15)


def _no_lock_held(g):
    """Nothing holds the slots lock or the case lock. A slots lock that doesn't
    exist (no run took a place) is held by nothing; this creates no file."""
    slots = g.tmp / "status" / "slots.lock"
    if slots.exists():
        with open(slots) as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # nothing holds it
    with hi.case_lock(g.case_dir, shared=False):
        pass  # nor the case lock


def test_the_sift_common_in_use_has_the_place_wait_calls():
    """PIN: ingest_cli calls these. A sift-common without them fails here, by
    name, not with an AttributeError or TypeError inside an ingest."""
    names = ("start_writing", "record_place_wait")
    missing = [n for n in names if not callable(getattr(host_gate, n, None))]
    assert missing == [], f"{host_gate.__file__} lacks {missing}"


def test_a_run_cancelled_in_its_place_wait_leaves_the_place_to_the_next(gate, monkeypatch, others):  # noqa: F811
    """GUARD (os): this passes before the fix too. A CANCELLED status holds no
    place, so the next run starting is not new here; the fix's RED for a
    cancel in the place wait is sift's test_place_wait_cancel.py."""
    monkeypatch.setattr(cli, "_SLOT_POLL", 0.05, raising=False)
    first, *_ = _running(others, 3)
    command, args = _delimited(gate)
    t, out = gate.start(command, args)
    nxt = (gate.case_id, others("run-next"), "run-next")
    started: list[bool] = []
    stop = threading.Event()

    def take():  # another run, in its own process, waits for a place too
        waiting = functools.partial(
            ingest_status.write_status, *nxt, host_gate.AWAITING, [], {}, "t0", message=SLOT_WAIT
        )
        while not stop.is_set():
            if ingest_status.take_slot(*nxt, waiting):
                started.append(True)
                return
            time.sleep(0.05)

    taker = threading.Thread(target=take, daemon=True)
    with _ended(gate, t):
        try:
            gate.waiting()
            host_gate.start_now(gate.case_dir, RUN, "ex1")
            _until(lambda: _slot_wait(gate))
            taker.start()
            host_gate.cancel(gate.case_dir, RUN, "ex1")
            t.join(15)
            assert out == {"exit": 1} and gate.writes == []
            data = gate.status()
            assert data["status"] == host_gate.CANCELLED
            assert data["error"] == f"run {RUN} was cancelled in the Hosts tab"
            time.sleep(0.3)
            assert started == []  # three still run
            _end(first)
            taker.join(15)
            assert started == [True]  # the cancelled run held no place
            _no_lock_held(gate)
        finally:
            stop.set()
            if taker.is_alive():
                taker.join(15)


def test_a_run_with_no_host_wait_is_cancelled_in_its_place_wait(gate, monkeypatch, others):  # noqa: F811
    monkeypatch.setattr(cli, "_SLOT_POLL", 0.05, raising=False)
    _running(others, 3)
    command, args = _listed(gate)  # the host list names its hosts: no host wait
    t, out = gate.start(command, args)
    with _ended(gate, t):
        # its place wait is recorded after its status is written
        _until(lambda: hi.load(gate.case_dir).placing.get(RUN) and _slot_wait(gate))
        assert RUN not in hi.load(gate.case_dir).waits
        host_gate.cancel(gate.case_dir, RUN, "ex1")
        t.join(15)
        assert out == {"exit": 1} and gate.writes == []
        data = gate.status()
        assert data["status"] == host_gate.CANCELLED
        assert data["error"] == f"run {RUN} was cancelled in the Hosts tab"
        _no_lock_held(gate)


def test_a_cli_run_without_a_run_id_is_cancelled_before_it_writes(gate, monkeypatch, capsys):  # noqa: F811
    monkeypatch.delenv("VHIR_INGEST_RUN_ID")  # run from a shell: no place to wait for
    run = f"cli-{os.getpid()}"
    waited = host_gate.wait_for_hosts

    def wait_then_cancel(case_dir, run_id, *a, **k):  # the cancel comes before the start
        waited(case_dir, run_id, *a, **k)
        host_gate.cancel(case_dir, run_id, "ex1")

    monkeypatch.setattr(host_gate, "wait_for_hosts", wait_then_cancel)
    command, args = _delimited(gate)
    t, out = gate.start(command, args)
    with _ended(gate, t, run):
        _until(lambda: run in hi.load(gate.case_dir).waits)
        host_gate.start_now(gate.case_dir, run, "ex1")
        t.join(15)
        assert out == {"exit": 1} and gate.writes == []
        state = hi.load(gate.case_dir)
        assert run in state.cancelled and run in state.placing  # its start was never recorded
        assert f"Cancelled: run {run} was cancelled in the Hosts tab" in capsys.readouterr().err
        _no_lock_held(gate)


def test_a_cancel_after_the_run_started_writing_is_refused(gate):  # noqa: F811
    command, args = _delimited(gate)
    t, out = gate.start(command, args)
    gate.waiting()
    host_gate.start_now(gate.case_dir, RUN, "ex1")  # its hosts pass; a place is free
    t.join(15)
    assert out == {"ok": True} and gate.writes
    state = hi.load(gate.case_dir)
    assert RUN not in state.waits and RUN not in state.placing  # its start is recorded
    with pytest.raises(hi.HostLogError, match=f"no run '{RUN}' is waiting"):
        host_gate.cancel(gate.case_dir, RUN, "ex1")
    assert RUN not in hi.load(gate.case_dir).cancelled
