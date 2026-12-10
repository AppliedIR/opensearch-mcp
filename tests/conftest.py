"""Shared fixtures for opensearch-mcp tests.

The suite runs against stand-ins and local test hosts. The cluster tests (marked
integration) run only against a scratch cluster, named for the run:

    OPENSEARCH_MCP_INTEGRATION=1 \\
    OPENSEARCH_MCP_TEST_URL=https://127.0.0.1:9201 \\
    OPENSEARCH_MCP_TEST_USER=admin OPENSEARCH_MCP_TEST_PASSWORD=... \\
    pytest -m integration

The scratch URL takes a port other than 9200 and 4508 (the installed cluster's and
gateway's) and differs from the URL in the user's own ~/.vhir/opensearch.yaml. A
default run leaves the cluster tests out (pyproject addopts), and in every run a
connection to port 9200 or 4508 is refused at the socket."""

from __future__ import annotations

import atexit
import errno
import ipaddress
import json
import os
import shutil
import socket
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import yaml
from _helpers import make_windows_tree

# Tests run under a temporary HOME: some write ingest status and audit entries
# for real. ingest_status._STATUS_DIR is read from HOME when the module is
# imported, so this runs when the root conftest is imported, before any test module.
_ORIGINAL_HOME = os.environ.get("HOME", "")
_TEST_HOME = tempfile.mkdtemp(prefix="opensearch-mcp-tests-home-")
atexit.register(shutil.rmtree, _TEST_HOME, ignore_errors=True)
os.environ["HOME"] = _TEST_HOME
# SUDO_USER too: under sudo, paths.vhir_home() takes that user's home, not HOME.
for _var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR", "SUDO_USER"):
    os.environ.pop(_var, None)

# The installed cluster's and gateway's ports: no test connects to either.
_GUARDED_PORTS = {9200, 4508}
_SCRATCH_VARS = (
    "OPENSEARCH_MCP_INTEGRATION",
    "OPENSEARCH_MCP_TEST_URL",
    "OPENSEARCH_MCP_TEST_USER",
    "OPENSEARCH_MCP_TEST_PASSWORD",
)


def _host(name: str) -> str:
    """A URL's host name, with every loopback spelling as one: localhost, any
    127.x, 0.0.0.0, ::, ::1 and ::ffff:127.x, short IPv4 forms (127.1) and a
    trailing dot included."""
    name = name.lower().rstrip(".")
    if name == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        try:  # a short IPv4 form, as the resolver reads it
            ip = ipaddress.ip_address(socket.inet_aton(name))
        except OSError:
            return name
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return "loopback" if ip.is_loopback or ip.is_unspecified else str(ip)


def _where(url: str) -> tuple[str, str, int] | None:
    """(scheme, host, port) of an http(s) URL, loopback names as one; None otherwise."""
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    return parts.scheme, _host(parts.hostname), port


def _users_cluster() -> str:
    """The cluster URL in the user's own ~/.vhir/opensearch.yaml ("" if none)."""
    config = Path(_ORIGINAL_HOME, ".vhir", "opensearch.yaml")
    if not _ORIGINAL_HOME or not config.is_file():
        return ""
    try:
        return str((yaml.safe_load(config.read_text()) or {}).get("host") or "")
    except Exception:
        return ""


def _scratch_refusal() -> str | None:
    """Why the scratch cluster settings can't be used; None when the run names none
    or names a usable one."""
    named = {v: os.environ.get(v, "") for v in _SCRATCH_VARS}
    if not any(named.values()):
        return None
    if named["OPENSEARCH_MCP_INTEGRATION"] != "1" or not all(named.values()):
        return "a cluster test run takes all of " + ", ".join(_SCRATCH_VARS) + " (=1 first)"
    where = _where(named["OPENSEARCH_MCP_TEST_URL"])
    if where is None:
        return "OPENSEARCH_MCP_TEST_URL takes an http(s) URL with a host"
    if where[2] in _GUARDED_PORTS:
        return f"OPENSEARCH_MCP_TEST_URL takes a scratch cluster's port, not {where[2]}"
    users = _where(_users_cluster())
    if users is not None and where == users:
        return "OPENSEARCH_MCP_TEST_URL takes a scratch cluster, not the one in your ~/.vhir"
    return None


_REFUSAL = _scratch_refusal()
if _REFUSAL is None and os.environ.get("OPENSEARCH_MCP_INTEGRATION") == "1":
    # the scratch cluster's settings, the only ones in the test HOME
    (Path(_TEST_HOME) / ".vhir").mkdir()
    (Path(_TEST_HOME) / ".vhir" / "opensearch.yaml").write_text(
        yaml.safe_dump(
            {
                "host": os.environ["OPENSEARCH_MCP_TEST_URL"].strip(),
                "user": os.environ["OPENSEARCH_MCP_TEST_USER"],
                "password": os.environ["OPENSEARCH_MCP_TEST_PASSWORD"],
            }
        )
    )


def pytest_configure(config):
    if _REFUSAL is not None:
        raise pytest.UsageError(f"Cluster tests not started: {_REFUSAL}.")


# Every connection made in this process to a guarded port is refused at the socket.
GUARD_REFUSED: list = []  # the addresses refused, in order
_connect, _connect_ex = socket.socket.connect, socket.socket.connect_ex


def _guarded(address) -> bool:
    port = address[1] if isinstance(address, tuple) and len(address) >= 2 else None
    if port in _GUARDED_PORTS:
        GUARD_REFUSED.append(address)
        return True
    return False


def _guarded_connect(self, address):
    if _guarded(address):
        raise ConnectionRefusedError(errno.ECONNREFUSED, f"test guard: port {address[1]}")
    return _connect(self, address)


def _guarded_connect_ex(self, address):
    return errno.ECONNREFUSED if _guarded(address) else _connect_ex(self, address)


_guarded_connect.test_guard = True
_guarded_connect_ex.test_guard = True
socket.socket.connect = _guarded_connect
socket.socket.connect_ex = _guarded_connect_ex


@pytest.fixture(autouse=True)
def _reset_enrichment():
    """Reset server.py enrichment globals before each test."""
    from opensearch_mcp.server import reset_enrichment_state

    reset_enrichment_state()
    yield
    reset_enrichment_state()


@pytest.fixture(scope="session", autouse=True)
def _case_dirs(tmp_path_factory):
    """Every record is stored with its machine, which lives in the case's host
    logs, and every read is scoped by the case's CASE.yaml: give each case id
    a test names a case directory with a CASE.yaml (an existing one under
    VHIR_CASES_DIR or the active case is used as it is). Session-wide, so
    module fixtures that ingest before the first test get one too.
    `@pytest.mark.no_case_dirs` restores the real lookup for one test."""
    from opensearch_mcp import write_context as wc

    root = tmp_path_factory.mktemp("cases")
    real = wc.case_dir_for

    def case_dir_for(case_id):
        if not case_id or Path(case_id).name != case_id:
            return None
        d = real(case_id) or root / case_id
        d.mkdir(parents=True, exist_ok=True)
        if not (d / "CASE.yaml").exists():
            (d / "CASE.yaml").write_text(f"case_id: {case_id}\n")
        return d

    case_dir_for.real = real
    wc.case_dir_for = case_dir_for
    try:
        yield root
    finally:
        wc.case_dir_for = real


@pytest.fixture(autouse=True)
def _case_for_every_ingest(request, monkeypatch):
    """Open a unit, and a step, for writes made outside an ingest run (inner
    parsers called directly). `@pytest.mark.no_case_dirs` turns this and the case-directory
    hook off, for rows about a missing case or a write with no run open."""
    from opensearch_mcp import write_context as wc

    if request.node.get_closest_marker("no_case_dirs"):
        monkeypatch.setattr(wc, "case_dir_for", wc.case_dir_for.real)
        yield
        return
    default = wc.open_unit(
        wc.case_dir_for("test-case"), "evidence/test-host", "TEST-HOST", source="test"
    )
    # a case made here has nothing from before 0.6.4: its first write doesn't
    # ask the client (often a stand-in) for pre-0.6.4 indices
    wc._imported.add(default.case_dir)
    wc.set_current(default)
    try:
        with wc.op("opensearch-test-001"):  # and a step its records are written under
            yield
    finally:
        wc.set_current(None)


@pytest.fixture(autouse=True)
def _nbd_not_loaded(monkeypatch):
    """Rows start with no nbd module loaded, whatever the machine's is: its
    max_part file is absent. A row about it writes its own."""
    from opensearch_mcp import containers

    monkeypatch.setattr(containers, "NBD_MAX_PART", Path("/nonexistent/nbd/max_part"))


@pytest.fixture(autouse=True)
def _templates_installed(request, monkeypatch):
    """A process's first write installs the index templates once. Rows about
    something else (often with a stand-in client) start as if that install had
    succeeded; `@pytest.mark.template_install` runs the real one, from a new
    process's empty cache."""
    from opensearch_mcp import mappings

    if request.node.get_closest_marker("template_install"):
        monkeypatch.setattr(mappings, "_INSTALLED", None, raising=False)
        yield
        return
    names = [n for n, _ in mappings._TEMPLATES_REGISTRY]
    done = {"status": "ok", "other_templates": {"installed": names, "failed": []}}
    monkeypatch.setattr(mappings, "_INSTALLED", done, raising=False)
    yield


@pytest.fixture(autouse=True)
def _inputs_traced(request, monkeypatch):
    """Ingest refuses an input that doesn't trace FULL to registered evidence.
    Rows about something else run the real gate and, where it would refuse
    (an input they never registered), go on with no roots, as before the gate;
    `@pytest.mark.evidence_gate` keeps its refusals."""
    if request.node.get_closest_marker("evidence_gate"):
        yield
        return
    from opensearch_mcp import ops

    real = ops.gate

    def gate(case_dir, path):
        try:
            return real(case_dir, path)
        except ops.Refused:
            return [], {}

    monkeypatch.setattr(ops, "gate", gate)
    yield


@pytest.fixture(autouse=True)
def _hosts_confirmed(request, monkeypatch):
    """Ingest waits until the examiner confirms each unit's hosts. Rows about
    something else run as if every host were confirmed; `@pytest.mark.host_gate`
    keeps the real gate. Workers started as their own process keep it too."""
    if request.node.get_closest_marker("host_gate"):
        yield
        return
    from sift_common import host_gate

    from opensearch_mcp import server

    monkeypatch.setattr(host_gate, "unresolved", lambda state, units: [])
    monkeypatch.setattr(server, "_GATE_ANSWER_SECONDS", 0.0)
    yield


@pytest.fixture(autouse=True)
def _stamp_fields_confirmed(request, monkeypatch):
    """A triage run writes stamps only into the indices it confirmed have the checked
    value mapped. Most stand-in clusters list no indices, so the run would confirm
    none. Rows about something else run as if every index a stamp reaches were
    confirmed: only that decision is replaced, and the mapping, its read of which
    indices have the field already, and the stamp writes still run.
    `@pytest.mark.stamp_gate` keeps the real decision."""
    if request.node.get_closest_marker("stamp_gate"):
        yield
        return
    from opensearch_mcp import ops

    monkeypatch.setattr(ops.StampingClient, "_into_confirmed", lambda self, index: [index])
    yield


@pytest.fixture
def windows_tree(tmp_path):
    """Create a full Windows directory structure under tmp_path and return it."""
    make_windows_tree(tmp_path)
    return tmp_path


@pytest.fixture
def mock_evtx_record():
    """Factory for creating mock pyevtx-rs records."""

    def _make(
        event_id=4624,
        channel="Security",
        computer="TEST01",
        timestamp="2024-01-15T10:00:00Z",
        event_data=None,
        user_data=None,
        record_id=1,
    ):
        system = {
            "EventID": event_id,
            "Channel": channel,
            "Computer": computer,
            "TimeCreated": {"#attributes": {"SystemTime": timestamp}},
            "Provider": {"#attributes": {"Name": "TestProvider"}},
        }
        event = {"System": system}
        if event_data is not None:
            event["EventData"] = event_data
        else:
            event["EventData"] = {"TargetUserName": "testuser"}
        if user_data is not None:
            event["UserData"] = user_data

        return {
            "event_record_id": record_id,
            "data": json.dumps({"Event": event}),
        }

    return _make
