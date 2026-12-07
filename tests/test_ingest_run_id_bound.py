"""The ingest CLI takes VHIR_INGEST_RUN_ID only within its bounds.

A run id names the run's status and log files and is listed while the run
waits for its hosts: 1 to 64 letters, digits, ".", "_" or "-", the first a
letter or digit. One out of them is refused, at the CLI's start and at the
gate, before anything runs, and the refusal never echoes it. Every id the
package makes is within them, and an unset one still gives cli-<pid>.
"""

from __future__ import annotations

import os
import uuid
from unittest.mock import MagicMock, patch

import pytest
from sift_common import host_gate
from sift_common import host_identity as hi

from opensearch_mcp import ingest_cli as cli
from opensearch_mcp import server as srv

VAR = "VHIR_INGEST_RUN_ID"
OUT = {
    "40000": "r" * 40_000,
    "65": "r" * 65,
    "slash": "run/x",
    "dot": ".",
    "dotdot": "..",
    "dotx": ".x",
}
MADE = {  # each form the package makes, and the longest id within the bounds
    "uuid4": str(uuid.uuid4()),
    "cli-pid": f"cli-{os.getpid()}",
    "uuid4-image": f"{uuid.uuid4()}-3",
    "64": "r" * 64,
}


class Reached(Exception):
    """The step after the check: the run went on."""


@pytest.fixture
def started(monkeypatch):
    """cli.main() up to its first step after the check, which raises Reached."""

    def first_step():
        raise Reached

    monkeypatch.setattr(cli, "_install_terminal_status_guards", first_step)
    return cli.main


@pytest.fixture
def gated(monkeypatch, tmp_path):
    """cli._gate() up to its wait for hosts, which records the run's id and raises Reached."""
    waited: list[str] = []

    def wait(case_dir, run, units, on_wait, **kw):
        waited.append(run)
        raise Reached

    monkeypatch.setattr(cli, "_case_dir_for", lambda case_id: tmp_path)
    monkeypatch.setattr(hi, "unfinished_op", lambda case_dir: None)
    monkeypatch.setattr(host_gate, "wait_for_hosts", wait)
    return waited


@pytest.mark.parametrize("bad", list(OUT.values()), ids=list(OUT))
def test_a_run_id_out_of_bounds_is_refused_at_the_start(started, monkeypatch, capsys, bad):
    monkeypatch.setenv(VAR, bad)
    with pytest.raises(SystemExit) as e:
        started()
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert VAR in err and "letters, digits" in err
    assert len(bad) < 3 or bad not in err  # never echoed


@pytest.mark.parametrize("bad", list(OUT.values()), ids=list(OUT))
def test_a_run_id_out_of_bounds_given_to_the_gate_is_refused(gated, monkeypatch, capsys, bad):
    monkeypatch.delenv(VAR, raising=False)
    with pytest.raises(SystemExit) as e:
        cli._gate("c1", ["u1"], bad)
    assert e.value.code == 2 and gated == []  # it never waits under that id
    err = capsys.readouterr().err
    assert VAR in err and (len(bad) < 3 or bad not in err)


@pytest.mark.parametrize("bad", list(OUT.values()), ids=list(OUT))
def test_a_run_id_out_of_bounds_in_the_environment_is_refused_at_the_gate(gated, monkeypatch, bad):
    monkeypatch.setenv(VAR, bad)
    with pytest.raises(SystemExit) as e:
        cli._gate("c1", ["u1"])
    assert e.value.code == 2 and gated == []


@pytest.mark.parametrize("run", list(MADE.values()), ids=list(MADE))
def test_each_run_id_the_package_makes_goes_on(started, gated, monkeypatch, run):
    monkeypatch.setenv(VAR, run)
    with pytest.raises(Reached):
        started()
    with pytest.raises(Reached):
        cli._gate("c1", ["u1"])
    with pytest.raises(Reached):
        cli._gate("c1", ["u1"], run)
    assert gated == [run, run]


def test_with_no_run_id_the_gate_waits_as_cli_and_its_pid(started, gated, monkeypatch):
    monkeypatch.delenv(VAR, raising=False)
    with pytest.raises(Reached):
        started()
    with pytest.raises(Reached):
        cli._gate("c1", ["u1"])
    assert gated == [f"cli-{os.getpid()}"]


def test_an_mcp_launched_run_goes_on_under_the_id_its_launcher_gave(
    started, monkeypatch, tmp_path
):
    spawned: list[dict] = []

    def spawn(cmd, env, stdout, run_id):
        spawned.append(env)
        return MagicMock(pid=4242)

    monkeypatch.setattr(srv, "_get_active_case", lambda: "c1")
    with (
        patch("opensearch_mcp.server._spawn_ingest", side_effect=spawn),
        patch("opensearch_mcp.ingest_status.write_status"),
        patch("opensearch_mcp.ingest_status.read_active_ingests", return_value=[]),
        patch("opensearch_mcp.paths.vhir_dir", return_value=tmp_path),
    ):
        resp = srv._launch_enrich_background("c1")
    (env,) = spawned
    assert resp["status"] == "started" and env[VAR] == resp["run_id"]
    monkeypatch.setenv(VAR, env[VAR])
    with pytest.raises(Reached):
        started()
