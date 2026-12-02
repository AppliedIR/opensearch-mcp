"""When OpenSearch doesn't answer, or answers but refuses the user or the request, a
tool's reply says only what it saw and gives the examiner the one command that
shows the service's state. One that answers with any other HTTP error is said as
running: "not answering" is only for no answer at all. No reply tells anyone to
start it: the examiner decides that."""

from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from opensearchpy.exceptions import (
    AuthenticationException,
    AuthorizationException,
    ConnectionTimeout,
    NotFoundError,
    TransportError,
)
from opensearchpy.exceptions import ConnectionError as OSConnectionError

import opensearch_mcp
from opensearch_mcp import server as srv

STATUS = "Ask the examiner to run: vhir service status"
NEVER = "vhir service start"
SRC = Path(opensearch_mcp.__file__).parent


@pytest.fixture
def cluster(monkeypatch):
    """A client the first-use probe reaches; no template is written anywhere."""
    client = MagicMock()
    monkeypatch.setattr(srv, "_client", None)
    monkeypatch.setattr(srv, "_client_verified", False)
    monkeypatch.setattr(srv, "get_client", lambda: client)
    monkeypatch.setattr(srv, "_install_templates", lambda _client: None)
    return client


def test_a_cluster_that_does_not_answer_is_said_as_seen_with_the_status_command(cluster):
    cluster.cluster.health.side_effect = ConnectionRefusedError("connection refused")
    with pytest.raises(RuntimeError) as e:
        srv._get_os()
    text = str(e.value)
    assert text.startswith("OpenSearch is not answering: "), text
    assert "connection refused" in text, text
    assert text.endswith(STATUS), text
    for word in ("setup-opensearch.sh", "docker", NEVER, "not running"):
        assert word not in text, (word, text)
    assert srv._client is None  # the next call makes a new client and probes again


REFUSED = "OpenSearch answered but refused the credentials in ~/.vhir/opensearch.yaml: "
NOT_GRANTED = (
    "OpenSearch accepted the user in ~/.vhir/opensearch.yaml "
    "but it lacks permission for this request: "
)


@pytest.mark.parametrize(
    "refused, status, said, other",
    [
        (AuthenticationException, 401, REFUSED, NOT_GRANTED),
        (AuthorizationException, 403, NOT_GRANTED, REFUSED),
    ],
)
def test_a_cluster_that_refuses_the_request_is_said_as_answered(
    cluster, refused, status, said, other
):
    cluster.cluster.health.side_effect = refused(status, "security_exception", {})
    with pytest.raises(RuntimeError) as e:
        srv._get_os()
    text = str(e.value)
    assert text.startswith(said), text
    assert other.rstrip(": ") not in text, text
    assert str(status) in text, text
    assert text.endswith(STATUS), text
    for word in ("not answering", "setup-opensearch.sh", "docker", NEVER, "not running"):
        assert word not in text, (word, text)
    assert srv._client is None


RUNNING = "; it is running but could not serve this request."


def _body(kind):
    """The JSON body OpenSearch returns with an error, as opensearch-py keeps it."""
    cause = {"type": kind, "reason": "the reason " + kind}
    return {"error": {"root_cause": [cause], **cause}}


@pytest.mark.parametrize(
    "answered, said",
    [
        (
            TransportError(
                503,
                "cluster_manager_not_discovered_exception",
                _body("cluster_manager_not_discovered_exception"),
            ),
            "OpenSearch answered with HTTP 503 (cluster_manager_not_discovered_exception)"
            + RUNNING,
        ),
        (
            TransportError(500, "Internal Server Error", None),
            "OpenSearch answered with HTTP 500" + RUNNING,
        ),
        (
            TransportError(429, "circuit_breaking_exception", _body("circuit_breaking_exception")),
            "OpenSearch answered with HTTP 429 (circuit_breaking_exception)" + RUNNING,
        ),
        (
            NotFoundError(404, "index_not_found_exception", _body("index_not_found_exception")),
            "OpenSearch answered with HTTP 404 (index_not_found_exception)" + RUNNING,
        ),
        (NotFoundError(404, "Not Found", None), "OpenSearch answered with HTTP 404" + RUNNING),
    ],
    ids=["503-cluster-manager", "500-no-type", "429", "404", "404-no-body"],
)
def test_a_cluster_that_answers_with_an_error_is_said_as_running(cluster, answered, said):
    cluster.cluster.health.side_effect = answered
    with pytest.raises(RuntimeError) as e:
        srv._get_os()
    text = str(e.value)
    assert text == said, text
    for word in ("not answering", "setup-opensearch.sh", "docker", NEVER, "not running"):
        assert word not in text, (word, text)
    assert srv._client is None  # the next call makes a new client and probes again


@pytest.mark.parametrize(
    "unanswered",
    [
        OSConnectionError("N/A", "connection refused", ConnectionRefusedError()),
        ConnectionTimeout("TIMEOUT", "read timed out", TimeoutError()),
    ],
    ids=["connection-error", "timeout"],
)
def test_a_transport_failure_with_no_status_is_still_not_answering(cluster, unanswered):
    cluster.cluster.health.side_effect = unanswered
    with pytest.raises(RuntimeError) as e:
        srv._get_os()
    text = str(e.value)
    assert text.startswith("OpenSearch is not answering: "), text
    assert text.endswith(STATUS), text
    assert "answered with HTTP" not in text, text


def test_a_cluster_that_answers_gives_its_client(cluster):
    assert srv._get_os() is cluster
    assert srv._client_verified


def _start_commands(path: Path) -> list[tuple[int, str]]:
    """The string literals and f-string pieces in a module, docstrings left
    out, that name the start command."""
    tree = ast.parse(path.read_text(), filename=str(path))
    docs = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                docs.add(id(body[0].value))
    return [
        (node.lineno, node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docs
        and NEVER in " ".join(node.value.split()).lower()
    ]


def test_no_reply_in_the_package_names_the_start_command():
    found = {
        str(path.relative_to(SRC)): hits
        for path in sorted(SRC.rglob("*.py"))
        if (hits := _start_commands(path))
    }
    assert not found, found


def test_the_scan_finds_a_start_command_however_the_literal_is_written(tmp_path):
    planted = tmp_path / "planted.py"
    planted.write_text(
        '"""A docstring may say vhir service start."""\n'
        'a = "Ask the examiner to run: " "vhir service start opensearch"\n'
        'b = f"Run: vhir  service\\tSTART {a}"\n'
    )
    found = [text for _, text in _start_commands(planted)]
    assert len(found) == 2, found
    assert found[0] == "Ask the examiner to run: vhir service start opensearch", found
    assert found[1].startswith("Run: vhir  service\tSTART"), found
