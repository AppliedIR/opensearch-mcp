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


def _run(tmp_path, body, *, project=None, volume="", code="200", health=""):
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
    home = tmp_path / "home"
    home.mkdir()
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
    ups = [ln.strip() for ln in TEXT.splitlines()
           if re.search(r"\bdocker compose\b.*\bup\b", ln) and not ln.lstrip().startswith("#")]  # fmt: skip
    assert ups == ['docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" up -d']
    vols = yaml.safe_load((ROOT / "docker/docker-compose.yml").read_text())["volumes"]
    assert re.search(r'^DATA_VOLUME_KEY="([^"]+)"$', HEADER, re.M).group(1) in vols


def test_kept_data_and_no_config_stops_before_writing_a_password(tmp_path):
    r, cfg, calls = _run(tmp_path, PASSWORD, volume="docker_opensearch-data")
    assert r.returncode == 4, r.stdout + r.stderr
    assert not cfg.exists()
    out = r.stdout
    assert "docker_opensearch-data" in out and str(cfg) in out
    assert "Put the old opensearch.yaml back" in out
    down = [ln for ln in out.splitlines() if "down -v" in ln]
    compose = str(ROOT / "scripts" / ".." / "docker" / "docker-compose.yml")
    assert [shlex.split(ln.split(":", 1)[1]) for ln in down] == [
        ["docker", "compose", "-p", "docker", "-f", compose, "down", "-v"]
    ]
    assert "deletes every indexed case" in out
    assert "docker volume inspect docker_opensearch-data" in calls


def test_the_stop_text_follows_another_project_name(tmp_path):
    r, cfg, calls = _run(tmp_path, PASSWORD, project="lab2", volume="lab2_opensearch-data")
    assert r.returncode == 4, r.stdout + r.stderr
    assert "lab2_opensearch-data" in r.stdout and " -p lab2 " in r.stdout
    assert "docker_opensearch-data" not in r.stdout
    assert not cfg.exists()


@pytest.mark.parametrize("volume", ["", "lab2_opensearch-data"])
def test_a_fresh_install_still_writes_a_password(tmp_path, volume):
    r, cfg, _ = _run(tmp_path, PASSWORD, volume=volume)  # no volume of this project
    assert r.returncode == 0, r.stdout + r.stderr
    assert re.fullmatch(r"Vhir_[0-9a-f]{24}", yaml.safe_load(cfg.read_text())["password"])


def test_a_kept_config_is_used_as_it_is(tmp_path):
    seed = 'mkdir -p "$VHIR_DIR"\nprintf "password: pw1\\n" > "$CONFIG_FILE"\n'
    body = seed + PASSWORD + 'echo "PW=$OS_PASSWORD"\n'
    r, cfg, _ = _run(tmp_path, body, volume="docker_opensearch-data")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PW=pw1" in r.stdout and cfg.read_text() == "password: pw1\n"


def test_not_ready_names_a_refused_password_and_the_projects_logs(tmp_path):
    body = 'OS_PASSWORD="pw2"\n' + WAIT
    r, cfg, _ = _run(tmp_path, body, code="401",
                     health='{"error":{"type":"security_exception","reason":"Unauthorized"}}')  # fmt: skip
    assert r.returncode == 1
    out = r.stdout
    assert "401" in out and str(cfg) in out
    assert "docker logs vhir-opensearch" not in out
    compose = str(ROOT / "scripts" / ".." / "docker" / "docker-compose.yml")
    (logs,) = [ln for ln in out.splitlines() if ln.rstrip().endswith("logs opensearch")]
    want = ["docker", "compose", "-p", "docker", "-f", compose, "logs", "opensearch"]
    assert shlex.split(logs.split(":", 1)[1]) == want


def test_not_ready_without_a_401_says_only_where_the_logs_are(tmp_path):
    r, _, _ = _run(tmp_path, 'OS_PASSWORD="pw1"\n' + WAIT, code="000", health="")
    assert r.returncode == 1
    assert "401" not in r.stdout and "refuses" not in r.stdout
    assert "logs opensearch" in r.stdout
