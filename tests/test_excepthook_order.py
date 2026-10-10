"""A worker that dies of an uncaught exception writes its traceback to the
log, flushed, before its status says failed: a reader who sees "failed" finds
the reason in the log tail."""

from __future__ import annotations

import atexit
import io
import json
import os
import sys

from opensearch_mcp import ingest_cli, ingest_status


class _Log(io.StringIO):
    flushed_at = -1

    def flush(self):
        self.flushed_at = len(self.getvalue())
        super().flush()


def test_the_traceback_is_in_the_log_before_the_status_says_failed(tmp_path, monkeypatch):
    pid = os.getpid()
    status = tmp_path / f"run-x-{pid}.json"
    status.write_text(json.dumps({"status": "running", "pid": pid}))
    monkeypatch.setattr(ingest_status, "_STATUS_DIR", tmp_path)
    monkeypatch.setattr(atexit, "register", lambda f: None)
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)  # restored after
    log = _Log()
    monkeypatch.setattr(sys, "stderr", log)
    seen = []
    real_replace = os.replace

    def replace(src, dst):  # the status write: what the log held then
        seen.append((log.getvalue(), log.flushed_at))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    ingest_cli._install_terminal_status_guards()
    try:
        raise RuntimeError("the image cannot be mounted")
    except RuntimeError:
        sys.excepthook(*sys.exc_info())
    ((text, flushed_at),) = seen
    assert "Traceback" in text and "the image cannot be mounted" in text
    assert flushed_at == len(text)  # flushed before the status write
    assert json.loads(status.read_text())["status"] == "failed"
