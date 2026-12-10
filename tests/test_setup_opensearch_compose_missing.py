"""Without Docker Compose v2, setup-opensearch.sh stops and names the package.

The script's Docker check (cut from the real file) runs under bash with a
stand-in docker: no row touches a docker daemon.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / "scripts" / "setup-opensearch.sh").read_text()
CHECK = TEXT[TEXT.index("# --- 1. Check Docker") : TEXT.index("# --- 2. Generate password")]


def _run(tmp_path: Path, compose: bool) -> subprocess.CompletedProcess:
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    docker = bin_ / "docker"
    # `docker compose version` answers as asked; every other call works
    docker.write_text(
        '#!/bin/sh\nif [ "$1" = compose ]; then exit ' + ("0" if compose else "1") + "; fi\n"
        'if [ "$1" = --version ]; then echo "Docker version 27.5.1, build 9f9e405"; fi\n'
        "exit 0\n"
    )
    docker.chmod(0o755)
    prog = tmp_path / "prog.sh"
    prog.write_text("set -euo pipefail\n" + CHECK + "echo CHECK-PASSED\n")
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}
    return subprocess.run(["bash", str(prog)], capture_output=True, text=True, env=env, timeout=60)


def test_without_compose_the_setup_stops_naming_the_package(tmp_path):
    r = _run(tmp_path, compose=False)
    assert r.returncode == 1
    assert r.stdout.splitlines() == [
        "Error: Docker Compose (v2) is not available.",
        "Install it: sudo apt install docker-compose-v2 (Ubuntu), or Docker's",
        "docker-compose-plugin: https://docs.docker.com/compose/install/linux/",
    ]


def test_anchor_with_compose_the_check_passes(tmp_path):
    r = _run(tmp_path, compose=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines() == ["Docker 27.5.1", "CHECK-PASSED"]
