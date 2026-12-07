"""The ingest CLI takes VHIR_INGEST_RUN_ID only within its bounds.

A run id names the run's status and log files and is listed while the run
waits for its hosts: 1 to 64 letters, digits, ".", "_" or "-", the first a
letter or digit. A caller's id (the variable as the run starts) takes at most
56 of them, leaving room for an archive image's "-" and number. One out of
them is refused, at the CLI's start, by each vhir plugin command and at the
gate, before anything is recorded, and the refusal never echoes it. Every id
the package makes is within them, and an unset one still gives cli-<pid>.

Every id and file name the package derives from a run id, at its longest
(a caller's id at most 56; a pid at most 7 digits, pid_max being at most 2**22):
- an archive image's run id <run>-<n>: 56 + 1 + 7 = 64, an archive holding at
  most 9,999,999 images (one holding more is refused before any image runs)
- the CLI's own cli-<pid>: 11; an enrich run's own enrich-<pid>: 14
- the status file <case>-<pid>-<run>.json: the run part cut to 80 by
  _status_path_safe; 64 fits whole
- the run's log ingest-logs/<run>.log: 68; the coverage map
  coverage-<run>.json: 78
- the Hayabusa staging stem hayabusa-<c12>-<u16>-<run>: 9 + 12 + 1 + 16 + 1 + 64 = 103
- the server's systemd unit vhir-ingest-<run[:12]>: 24 (the server's ids are uuid4)
- write_context.doc_id: a sha256 cut to 20, whatever its input

The package takes the variable from the environment only through
ingest_status.env_run_id. Its call sites: ingest_cli's main() and
cmd_enrich_intel (each as its first step), _run_step's wrapper (first, so for
cmd_scan, cmd_csv, cmd_ingest_json, cmd_ingest_delimited, cmd_ingest_accesslog
and cmd_ingest_memory, and so for each vhir plugin command), _gate, _scan_unit,
_resolve_case_id, _ingest_each_extracted, cmd_scan (twice), cmd_csv,
cmd_ingest_json, cmd_ingest_delimited, cmd_ingest_accesslog, cmd_enrich_intel,
cmd_ingest_memory; ingest.hayabusa_staging_stem; threat_intel.batch_lookup. An
archive's images set theirs through ingest_status.set_image_run_id.
ingest_status's liveness checks (_in_archive_run, _in_own_environ,
_is_process_alive) compare a known id with a process's /proc/<pid>/environ, or
with os.environ when /proc can't be read: they take no id.
"""

from __future__ import annotations

import argparse
import os
import sys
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
CALLER_OUT = {"57": "r" * 57, "64": "r" * 64}  # an image's id, never a caller's
MADE = {  # each form the package makes, and the longest caller's id within the bounds
    "uuid4": str(uuid.uuid4()),
    "cli-pid": f"cli-{os.getpid()}",
    "uuid4-image": f"{uuid.uuid4()}-3",
    "56": "r" * 56,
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
def test_a_run_id_out_of_bounds_in_the_environment_is_refused_at_the_gate(
    gated, monkeypatch, capsys, bad
):
    monkeypatch.setenv(VAR, bad)
    with pytest.raises(SystemExit) as e:
        cli._gate("c1", ["u1"])
    assert e.value.code == 2 and gated == []
    err = capsys.readouterr().err
    assert VAR in err and (len(bad) < 3 or bad not in err)


@pytest.mark.parametrize("bad", list(CALLER_OUT.values()), ids=list(CALLER_OUT))
def test_a_callers_run_id_over_56_is_refused_at_the_start_and_at_the_gate(
    started, gated, monkeypatch, capsys, bad
):
    monkeypatch.setenv(VAR, bad)
    with pytest.raises(SystemExit) as e:
        started()
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        cli._gate("c1", ["u1"])
    assert e.value.code == 2 and gated == []
    err = capsys.readouterr().err
    assert err.count(VAR) == 2 and "56" in err and bad not in err


def test_the_gate_takes_an_image_run_id_of_64_given_to_it(gated, monkeypatch):
    monkeypatch.delenv(VAR, raising=False)
    with pytest.raises(Reached):
        cli._gate("c1", ["u1"], "r" * 64)
    assert gated == ["r" * 64]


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


def _archive(monkeypatch, tmp_path, images, command):
    monkeypatch.setattr(cli, "_resolve_case_id", lambda case: "c1")
    with patch("opensearch_mcp.ingest_status.write_status") as status:
        args = argparse.Namespace(case="c1")
        cli._ingest_each_extracted(command, args, tmp_path / "a.7z", images, "")
    return status


def test_a_56_character_run_id_ingests_every_image_of_an_archive(gated, monkeypatch, tmp_path):
    base = "r" * 56
    monkeypatch.setenv(VAR, base)
    ran: list[str] = []

    def command(sub, examiner=""):
        with pytest.raises(Reached):
            cli._gate("c1", ["u1"])
        ran.append(sub.archive_member)

    images = [tmp_path / f"disk{n:02}.e01" for n in range(1, 13)]
    status = _archive(monkeypatch, tmp_path, images, command)
    assert gated == [f"{base}-{n}" for n in range(1, 13)]
    assert ran == [i.name for i in images]
    assert status.call_args.args[2:4] == (base, "complete")
    assert os.environ[VAR] == base


class _Many(list):
    """An archive's images, more than an image's number can take."""

    def __len__(self):
        return 10_000_000


def test_an_archive_of_more_images_than_a_run_id_can_number_is_refused(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setenv(VAR, "r" * 56)
    command = MagicMock()
    with pytest.raises(SystemExit) as e:
        _archive(monkeypatch, tmp_path, _Many(), command)
    assert e.value.code == 2 and not command.called
    assert "9,999,999" in capsys.readouterr().err


PLUGIN = {  # each vhir plugin command, and the arguments it takes besides --case
    "ingest": ["{path}"],
    "ingest-memory": ["{path}"],
    "ingest-json": ["{path}", "--hostname", "h1"],
    "ingest-delimited": ["{path}"],
    "ingest-accesslog": ["{path}", "--hostname", "h1"],
    "enrich-intel": [],
}


@pytest.mark.parametrize("bad", ["r" * 57, "run/x"], ids=["57", "slash"])
@pytest.mark.parametrize("command", list(PLUGIN))
def test_each_vhir_plugin_command_refuses_a_bad_run_id_with_nothing_recorded(
    monkeypatch, tmp_path, capsys, command, bad
):
    from opensearch_mcp import client, ingest_status, ops
    from opensearch_mcp import write_context as wc
    from opensearch_mcp.vhir_plugin import register

    parser = argparse.ArgumentParser()
    register(parser.add_subparsers(), set())
    evidence = tmp_path / "evidence.json"
    evidence.write_text("{}\n")
    given = [a.format(path=evidence) for a in PLUGIN[command]]
    args = parser.parse_args([command, *given, "--case", "c1"])
    recorded: list[str] = []

    def recorder(what):
        def record(*a, **kw):
            recorded.append(what)
            raise Reached

        return record

    monkeypatch.setattr(cli, "AuditWriter", recorder("an audit writer"))
    monkeypatch.setattr(ops, "write", recorder("an audit entry"))
    real, bound = ingest_status.write_status, set()
    for name, module in list(sys.modules.items()):  # it, and each module's own binding of it
        if name.startswith("opensearch_mcp") and getattr(module, "write_status", None) is real:
            monkeypatch.setattr(module, "write_status", recorder("a status"))
            bound.add(name.removeprefix("opensearch_mcp."))
    assert {"ingest_status", "ingest_cli", "ingest"} <= bound, bound
    monkeypatch.setattr(wc, "open_unit", recorder("a unit"))
    monkeypatch.setattr(cli, "get_client", recorder("a client"))
    monkeypatch.setattr(client, "get_client", recorder("a client"))
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path))
    monkeypatch.setenv(VAR, bad)
    with pytest.raises(SystemExit) as e:
        args.func(args, {"examiner": "tester"})
    assert (e.value.code, recorded) == (2, [])
    err = capsys.readouterr().err
    assert VAR in err and bad not in err
