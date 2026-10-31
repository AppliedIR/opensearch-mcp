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
        if isinstance(gateway.reply, Exception):
            raise gateway.reply
        return gateway.reply

    gateway.reply = {}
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
