"""The enrichment's reference step names the installed triage DB build.

windows-triage reports its build as db_version in get_health, the reply that
reads no counts. The reader asks that reply for that one key.
"""

import pytest

from opensearch_mcp import triage_remote

BUILD = "known_good.db: vanilla_windows_reference synced 2026-02-24 17:52:05; context.db: ..."


@pytest.fixture
def gateway(monkeypatch):
    calls = []

    def call_tool(name, args, timeout=None):
        calls.append(name)
        reply = gateway.replies.get(name, gateway.reply)
        if isinstance(reply, Exception):
            raise reply
        return reply

    gateway.reply, gateway.replies = {}, {}
    monkeypatch.setattr(triage_remote, "gateway_available", lambda: True)
    monkeypatch.setattr(triage_remote, "call_tool", call_tool)
    gateway.calls = calls
    return gateway


@pytest.mark.parametrize(
    "reply, named",
    [
        ({"status": "healthy", "db_version": BUILD}, BUILD),
        ({"status": "healthy", "version": "1.0"}, "unknown"),  # not the build's key
        ({"status": "healthy"}, "unknown"),
        (RuntimeError("gateway down"), "unknown"),
    ],
)
def test_the_step_names_the_build_from_the_health_reply(gateway, reply, named):
    gateway.reply = reply
    assert triage_remote._triage_versions().endswith(f"; windows-triage db {named}")
    assert gateway.calls == ["get_health"]  # never the reply that counts rows


PREFIXED = "windows-triage-mcp__get_health"


@pytest.mark.parametrize(
    "prefixed, named",
    [
        ({"status": "healthy", "db_version": BUILD}, BUILD),
        (RuntimeError(f"Tool not found: {PREFIXED}"), "unknown"),
    ],
    ids=["answers", "not-found"],
)
def test_the_build_is_read_when_another_backend_also_has_get_health(gateway, prefixed, named):
    # the gateway then knows only each backend's prefixed name
    gateway.replies = {
        "get_health": RuntimeError("Tool not found: get_health"),
        PREFIXED: prefixed,
    }
    assert triage_remote._triage_versions().endswith(f"; windows-triage db {named}")
    assert gateway.calls == ["get_health", PREFIXED]
