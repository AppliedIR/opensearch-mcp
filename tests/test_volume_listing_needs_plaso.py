"""When the interpreter the volume listing runs under has no dfVFS, the
container preview says the listing needs Plaso (log2timeline) installed and
how the product finds Plaso's interpreter, and points to Plaso's own
installation instructions."""

from __future__ import annotations

import re
import sys

import pytest

from opensearch_mcp import ingest_cli, parse_plaso, server


def _interpreter(tmp_path, body: str) -> str:
    path = tmp_path / "plaso-python"
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)
    return str(path)


@pytest.fixture
def no_dfvfs(monkeypatch, tmp_path):
    """A real Python with no site-packages, so the helper's dfVFS import fails."""
    python = _interpreter(tmp_path, f'exec "{sys.executable}" -S "$@"')
    monkeypatch.setattr(parse_plaso, "plaso_python", lambda: python)
    return python


@pytest.fixture
def preview(monkeypatch):
    monkeypatch.setattr(server, "_scan_case_dir", lambda case_id="", res=None: None)
    return lambda image: server._container_scan(image, "ewf", "")


def test_the_preview_says_the_listing_needs_plaso(no_dfvfs, preview, tmp_path):
    image = tmp_path / "disk.E01"
    image.write_bytes(b"\0" * 512)
    error = preview(image)["error"]
    assert "No module named" not in error
    assert "needs Plaso (log2timeline) installed" in error
    assert f"{no_dfvfs} has no dfVFS" in error
    assert "the first line (#!) of log2timeline.py on PATH" in error
    assert "/usr/bin/python3 when log2timeline.py isn't on PATH" in error
    assert "installation instructions at https://plaso.readthedocs.io" in error
    assert error.endswith("the image is parsed from its mounts only")


def test_the_message_names_no_install_source(no_dfvfs, tmp_path):
    _, error = parse_plaso.volume_inventory(tmp_path / "disk.raw")
    sources = r"\b(pip|pip3|pipx|apt|apt-get|ppa|gift|conda|brew|docker|snap)\b"
    assert re.search(sources, error, re.I) is None


def test_the_cli_warns_with_the_same_text(no_dfvfs, tmp_path):
    _, _, notes = ingest_cli._image_hosts(tmp_path / "disk.raw", "disk", None)
    ((offset, note),) = notes
    assert offset == -1 and "needs Plaso (log2timeline) installed" in note


def test_any_other_helper_failure_keeps_its_own_last_line(monkeypatch, tmp_path):
    python = _interpreter(tmp_path, "echo 'RuntimeError: missing chunk data' >&2; exit 1")
    monkeypatch.setattr(parse_plaso, "plaso_python", lambda: python)
    leaves, error = parse_plaso.volume_inventory(tmp_path / "disk.raw")
    assert leaves == []
    assert error == (
        "volumes not listed (RuntimeError: missing chunk data); "
        "the image is parsed from its mounts only"
    )
