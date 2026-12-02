"""When OpenSearch doesn't answer, or answers but refuses the user or the request, a
tool's reply says only what it saw and gives the examiner the one command that
shows the service's state. No reply tells anyone to start it: the examiner
decides that."""

from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from opensearchpy.exceptions import AuthenticationException, AuthorizationException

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
