"""setup-opensearch.sh never writes a new admin password over data that has one.

OpenSearch keeps the admin password in its data volume from the first start.
With that volume kept and ~/.vhir/opensearch.yaml gone (an uninstall that
removed the config), a new password would be refused (401) and the cluster
would never report ready. The script stops before writing one and names the
two ways on: put the old file back, or delete the data. Its "not ready" error
names a refused password, and the compose project's own logs command.

The script's blocks (cut from the real file) run under bash with stand-in
docker, curl and sleep: no row touches a docker daemon, container or volume.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "setup-opensearch.sh"
TEXT = SCRIPT.read_text()
HEADER = TEXT[: TEXT.index("# --- 1. Check Docker")]
PASSWORD = TEXT[TEXT.index("# --- 2. Generate password") : TEXT.index("# --- 2b.")]
WAIT = TEXT[TEXT.index("# --- 3. Start OpenSearch") : TEXT.index("# --- Check snapshot support")]

_STUBS = {
    # `docker volume inspect NAME` succeeds only for $FAKE_VOLUME; every call logged
    "docker": '#!/bin/sh\necho "docker $*" >> "$CALLS"\n'
    'if [ "$1 $2" = "volume inspect" ]; then [ "$3" = "$FAKE_VOLUME" ]; exit $?; fi\n'
    "exit 0\n",
    # the health body, or the status code when asked for it with -w
    "curl": '#!/bin/sh\necho "curl $*" >> "$CALLS"\n'
    'case "$*" in *http_code*) printf %s "$FAKE_CODE";; *) printf %s "$FAKE_BODY";; esac\n',
    "sleep": "#!/bin/sh\nexit 0\n",
}


def _run(tmp_path, body, *, project=None, volume="", code="200", health="", config=None):
    here = shlex.quote(str(ROOT / "scripts"))
    header = HEADER.replace('SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"', f"SCRIPT_DIR={here}")
    if project is not None:
        header = header.replace('COMPOSE_PROJECT="docker"', f'COMPOSE_PROJECT="{project}"')
    prog = tmp_path / "prog.sh"
    prog.write_text(header + body)
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name, text in _STUBS.items():
        (bin_ / name).write_text(text)
        (bin_ / name).chmod(0o755)
    # the test's own python, which has yaml: the script reads opensearch.yaml with it
    (bin_ / "python3").write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n')
    (bin_ / "python3").chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    if config is not None:  # an opensearch.yaml already in place
        (home / ".vhir").mkdir()
        (home / ".vhir" / "opensearch.yaml").write_text(config)
    env = {
        **os.environ,
        "HOME": str(home),
        "PATH": f"{bin_}:{os.environ['PATH']}",
        "CALLS": str(tmp_path / "calls"),
        "FAKE_VOLUME": volume,
        "FAKE_CODE": code,
        "FAKE_BODY": health,
    }
    r = subprocess.run(["bash", str(prog)], capture_output=True, text=True, env=env, timeout=60)
    calls = tmp_path / "calls"
    return r, home / ".vhir" / "opensearch.yaml", calls.read_text() if calls.exists() else ""


def test_setup_names_its_compose_project_volume_and_file_once():
    assert 'COMPOSE_PROJECT="docker"' in HEADER
    up = re.compile(r"\bdocker compose\b.*\bup\b")
    ups = [ln.strip() for ln in TEXT.splitlines() if up.search(ln) and ln.lstrip()[:1] != "#"]
    assert ups == ['docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" up -d']
    vols = yaml.safe_load((ROOT / "docker/docker-compose.yml").read_text())["volumes"]
    assert re.search(r'^DATA_VOLUME_KEY="([^"]+)"$', HEADER, re.M).group(1) in vols


@pytest.mark.parametrize("project", ["docker", "lab2"])  # lab2: a custom install's names
def test_kept_data_and_no_config_stops_before_writing_a_password(tmp_path, project):
    volume = f"{project}_opensearch-data"
    r, cfg, calls = _run(tmp_path, PASSWORD + WAIT, project=project, volume=volume)
    assert r.returncode == 4, r.stdout + r.stderr
    assert not cfg.exists()
    assert " up -d" not in calls  # no compose up
    out = r.stdout
    assert volume in out and str(cfg) in out
    assert "Put the old opensearch.yaml back" in out
    down = [ln for ln in out.splitlines() if "down -v" in ln]
    compose = str(ROOT / "scripts" / ".." / "docker" / "docker-compose.yml")
    assert [shlex.split(ln.split(":", 1)[1]) for ln in down] == [
        ["docker", "compose", "-p", project, "-f", compose, "down", "-v"]
    ]
    assert "deletes every indexed case" in out


def test_a_rerun_with_its_config_and_data_uses_the_kept_password(tmp_path):
    # the ordinary re-run: opensearch.yaml and the data volume are both there
    config = "host: https://localhost:9200\nuser: admin\npassword: Vhir_kept\n"
    r, cfg, _ = _run(
        tmp_path,
        PASSWORD + 'echo "pw=$OS_PASSWORD"\n',
        volume="docker_opensearch-data",
        config=config,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"OpenSearch config exists: {cfg}" in r.stdout
    assert "pw=Vhir_kept" in r.stdout
    assert "Error" not in r.stdout + r.stderr
    assert cfg.read_text() == config


def test_a_fresh_install_still_writes_a_password(tmp_path):
    r, cfg, _ = _run(tmp_path, PASSWORD)  # no volume
    assert r.returncode == 0, r.stdout + r.stderr
    assert re.fullmatch(r"Vhir_[0-9a-f]{24}", yaml.safe_load(cfg.read_text())["password"])


def test_not_ready_names_a_refused_password_and_the_projects_logs(tmp_path):
    body = 'OS_PASSWORD="pw2"\n' + WAIT
    refused = '{"error":{"type":"security_exception","reason":"Unauthorized"}}'
    r, cfg, _ = _run(tmp_path, body, code="401", health=refused)
    assert r.returncode == 1
    out = r.stdout
    assert "401" in out and str(cfg) in out
    assert "docker logs vhir-opensearch" not in out
    compose = str(ROOT / "scripts" / ".." / "docker" / "docker-compose.yml")
    (logs,) = [ln for ln in out.splitlines() if ln.rstrip().endswith("logs opensearch")]
    want = ["docker", "compose", "-p", "docker", "-f", compose, "logs", "opensearch"]
    assert shlex.split(logs.split(":", 1)[1]) == want


@pytest.mark.parametrize("code", ["000", "403", "503"])  # no answer, forbidden, unavailable
def test_not_ready_with_another_status_says_nothing_of_a_refused_password(tmp_path, code):
    r, _, _ = _run(tmp_path, 'OS_PASSWORD="pw2"\n' + WAIT, code=code, health="")
    assert r.returncode == 1
    out = r.stdout
    assert "not ready after 180 seconds" in out
    assert "answered 401" not in out and "refuses the admin password" not in out, out
    assert [ln for ln in out.splitlines() if ln.rstrip().endswith("logs opensearch")]
