"""The test suite never reaches a live cluster.

Each row runs pytest in a child process with this suite's conftest and settings, and
HOME set to a stand-in for the user's own home: its .vhir/opensearch.yaml names a
cluster on 127.0.0.1. Every row that could connect replaces the socket's connect with
a stub that records the address and refuses, so no connection is ever made: the
rows read what the stub, the guard or the child's report says."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LIVE = "https://127.0.0.1:9200"  # the stand-in home's cluster, on the live port
SCRATCH = "https://127.0.0.1:9201"  # a scratch cluster's address

# A child test: the default client, every connect stubbed. It prints each address
# a connect was attempted to, and the host the client was made for.
CONNECTS = """
import socket

ATTEMPTS = []


def stub(self, address):
    ATTEMPTS.append(address)
    raise ConnectionRefusedError("stub")


def {name}():
    real = socket.socket.connect
    socket.socket.connect = stub
    try:
        from opensearch_mcp.client import get_client

        try:
            client = get_client()
        except FileNotFoundError:
            client = None
        hosts = client.transport.hosts if client is not None else None
        print("HOSTS", hosts)
        if client is not None:
            try:
                client.info(request_timeout=1)
            except Exception:
                pass
    finally:
        socket.socket.connect = real
    print("ATTEMPTS", ATTEMPTS)
"""


def _home(tmp_path: Path, host: str) -> Path:
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    (home / ".vhir" / "opensearch.yaml").write_text(f"host: {host}\nuser: u\npassword: p\n")
    return home


def _env(home: Path, **env: str) -> dict:
    """A child's environment: no scratch cluster settings, HOME `home`, the tree
    under test on the path, and `env` added."""
    child = {k: v for k, v in os.environ.items() if not k.startswith("OPENSEARCH_MCP_")}
    path = os.pathsep.join([str(ROOT / "src"), str(ROOT / "tests")])  # the tree under test
    child.update(HOME=str(home), PYTHONPATH=path, **env)
    for var in ("SUDO_USER", "VHIR_CASE_DIR", "VHIR_AUDIT_DIR"):
        child.pop(var, None)
    return child


def _run(tmp_path: Path, body: str, *args: str, home: Path, **env: str):
    """pytest in a child process: this suite's conftest and pyproject settings, a
    test file of `body`, HOME `home`, and `env` added."""
    test = tmp_path / "test_child.py"
    test.write_text(body)
    child = _env(home, **env)
    cmd = [
        sys.executable, "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider",
        "-c", str(ROOT / "pyproject.toml"), "--rootdir", str(ROOT), "-p", "conftest",
        str(test), *args,
    ]  # fmt: skip
    done = subprocess.run(
        cmd, env=child, cwd=tmp_path, capture_output=True, text=True, timeout=120
    )
    return done.returncode, done.stdout + done.stderr


def _ports(out: str) -> list:
    line = next((x for x in out.splitlines() if x.startswith("ATTEMPTS ")), "")
    return [port for port in (9200, 4508) if f", {port})" in line]


def test_a_default_run_never_connects_to_the_cluster_the_user_s_home_names(tmp_path):
    rc, out = _run(tmp_path, CONNECTS.format(name="test_child"), home=_home(tmp_path, LIVE))
    assert rc == 0, out
    assert "ATTEMPTS " in out, out
    assert _ports(out) == [], out  # no connect to the live port was even attempted


def test_the_cluster_tests_are_left_out_of_a_default_run(tmp_path):
    body = "import pytest\n\n\n@pytest.mark.integration\ndef test_child():\n    pass\n"
    rc, out = _run(tmp_path, body, home=_home(tmp_path, LIVE))
    assert "1 deselected" in out and "passed" not in out, out


# The rows of two cluster test files that need no cluster: a default run keeps them.
NO_CLUSTER = {
    "test_ingest_counts.py": [
        "test_counting_never_fails_the_ingest",
        "test_an_answer_that_isnt_a_count_never_fails_the_ingest",
        "test_an_ingest_without_counts_has_no_counts_note",
    ],
    "test_intel_provider_merge.py": [
        "test_a_check_that_couldn_t_finish_says_so[count error]",
        "test_a_check_that_couldn_t_finish_says_so[failed shards]",
        "test_a_check_that_couldn_t_finish_says_so[timed out]",
        "test_a_field_caps_check_that_couldn_t_finish_says_so[field_caps error]",
        "test_a_field_caps_check_that_couldn_t_finish_says_so[field_caps failures]",
        "test_a_removed_provider_with_no_documents_gives_no_warning",
    ],
}


def test_a_default_run_keeps_the_rows_that_need_no_cluster(tmp_path):
    """Collected in a child with this suite's settings: in those two files, the rows
    above and only they are selected, the cluster rows are left out."""
    cmd = [
        sys.executable, "-m", "pytest", "-q", "--collect-only", "-p", "no:cacheprovider",
        "-c", str(ROOT / "pyproject.toml"), "--rootdir", str(ROOT),
        *(str(ROOT / "tests" / name) for name in NO_CLUSTER),
    ]  # fmt: skip
    done = subprocess.run(
        cmd, env=_env(_home(tmp_path, LIVE)), cwd=ROOT, capture_output=True, text=True, timeout=120
    )
    out = done.stdout + done.stderr
    selected = {line.strip() for line in done.stdout.splitlines() if "::" in line}
    expected = {f"tests/{name}::{row}" for name, rows in NO_CLUSTER.items() for row in rows}
    assert selected == expected, out
    assert done.returncode == 0, out


# A plugin for a child collect: it prints each selected item that uses a live-cluster
# fixture (one that makes the configured client and asks the cluster's health), and
# counts the items left out that use one.
LIVE_PROBE = """
import inspect

LEFT_OUT = []


def _live(item):
    info = getattr(item, "_fixtureinfo", None)
    found = []
    for name, defs in (info.name2fixturedefs if info is not None else {}).items():
        try:
            source = inspect.getsource(defs[-1].func) if defs else ""
        except (OSError, TypeError):
            source = ""
        if "get_client()" in source and "cluster.health()" in source:
            found.append(name)
    return sorted(found)


def pytest_deselected(items):
    LEFT_OUT.extend(item for item in items if _live(item))


def pytest_collection_finish(session):
    for item in session.items:
        if _live(item):
            print("LIVE", item.nodeid, _live(item))
    print("SELECTED", len(session.items), "LEFT_OUT_LIVE", len(LEFT_OUT))
"""


def test_a_default_run_selects_no_row_that_needs_a_cluster(tmp_path):
    """The whole suite collected in a child with its settings: no selected row uses a
    live-cluster fixture, and the probe does see such rows among those left out."""
    (tmp_path / "live_probe.py").write_text(LIVE_PROBE)
    env = _env(_home(tmp_path, LIVE))
    env["PYTHONPATH"] += os.pathsep + str(tmp_path)
    cmd = [
        sys.executable, "-m", "pytest", "-q", "-s", "--collect-only", "-p", "no:cacheprovider",
        "-c", str(ROOT / "pyproject.toml"), "--rootdir", str(ROOT), "-p", "live_probe",
        str(ROOT / "tests"),
    ]  # fmt: skip
    done = subprocess.run(cmd, env=env, cwd=ROOT, capture_output=True, text=True, timeout=300)
    lines = (done.stdout + done.stderr).splitlines()
    live = [line for line in lines if line.startswith("LIVE ")]
    counts = next((line.split() for line in lines if line.startswith("SELECTED ")), [])
    tail = "\n".join(lines[-20:])
    assert live == [], "\n".join(live)
    assert done.returncode == 0 and len(counts) == 4, tail
    assert int(counts[1]) > 0 and int(counts[3]) > 0, tail


@pytest.mark.parametrize("url", [LIVE, "http://127.0.0.1:4508"], ids=["9200", "4508"])
def test_an_opt_in_naming_a_live_port_is_refused(tmp_path, url):
    body = "def test_child():\n    pass\n"
    home = _home(tmp_path, SCRATCH)
    rc, out = _run(tmp_path, body, home=home, **_opt_in(url))
    assert rc != 0 and "passed" not in out, out
    assert "OPENSEARCH_MCP_TEST_URL" in out, out


def test_an_opt_in_naming_the_cluster_the_user_s_home_names_is_refused(tmp_path):
    body = "def test_child():\n    pass\n"
    rc, out = _run(tmp_path, body, home=_home(tmp_path, SCRATCH), **_opt_in(SCRATCH))
    assert rc != 0 and "passed" not in out, out
    assert "OPENSEARCH_MCP_TEST_URL" in out, out


@pytest.mark.parametrize(
    "url",
    [
        "https://127.1:9201",
        "https://0.0.0.0:9201",
        "https://[::ffff:127.0.0.1]:9201",
        "https://localhost.:9201",
    ],
    ids=["127.1", "0.0.0.0", "v4-mapped", "localhost-dot"],
)
def test_an_opt_in_naming_the_user_s_cluster_by_another_name_is_refused(tmp_path, url):
    body = "def test_child():\n    pass\n"
    rc, out = _run(tmp_path, body, home=_home(tmp_path, SCRATCH), **_opt_in(url))
    assert rc != 0 and "passed" not in out, out
    assert "OPENSEARCH_MCP_TEST_URL" in out, out


def _opt_in(url: str) -> dict:
    return {
        "OPENSEARCH_MCP_INTEGRATION": "1",
        "OPENSEARCH_MCP_TEST_URL": url,
        "OPENSEARCH_MCP_TEST_USER": "u",
        "OPENSEARCH_MCP_TEST_PASSWORD": "p",
    }


def test_the_cluster_tests_run_against_the_scratch_cluster_the_opt_in_names(tmp_path):
    marked = "\n\n@pytest.mark.integration\ndef test_child():\n    _child()\n"
    body = "import pytest\n" + CONNECTS.format(name="_child") + marked
    home = _home(tmp_path, LIVE)
    rc, out = _run(tmp_path, body, "-m", "integration", home=home, **_opt_in(SCRATCH))
    assert rc == 0 and "1 passed" in out, out
    hosts = next((x for x in out.splitlines() if x.startswith("HOSTS ")), "")
    assert "'port': 9201" in hosts and "'port': 9200" not in hosts, out
    assert _ports(out) == [], out


def test_the_guard_refuses_a_connection_to_a_live_port():
    """Checked first that the guard is in place, so no row here makes a real connect."""
    assert getattr(socket.socket.connect, "test_guard", False), socket.socket.connect
    for port in (9200, 4508):
        with socket.socket() as s, pytest.raises(ConnectionRefusedError, match="test guard"):
            s.connect(("127.0.0.1", port))
