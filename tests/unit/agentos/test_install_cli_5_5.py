"""5.5 install, serve, doctor, and Docker/Compose validation tests (MOCK, no network)."""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from agentos.cli.main import app
from agentos.security.vault import MasterKey, Vault
from agentos.storage import open_storage

REPO_ROOT = Path(__file__).resolve().parents[3]
runner = CliRunner()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _isolated_env(monkeypatch, home: Path, extra: dict[str, str] | None = None) -> dict[str, Path]:
    vault = home / "vault.json"
    mk = home / "master.key"
    tok = home / "api.token"
    ddir = home / "data"
    monkeypatch.setenv("AGENTOS_VAULT_PATH", str(vault))
    monkeypatch.setenv("AGENTOS_MASTER_KEY_FILE", str(mk))
    monkeypatch.setenv("AGENTOS_API_TOKEN_FILE", str(tok))
    monkeypatch.setenv("AGENTOS_DATA_DIR", str(ddir))
    monkeypatch.delenv("AGENTOS_MASTER_KEY", raising=False)
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_REDIS_URI", raising=False)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    for k, v in (extra or {}).items():
        monkeypatch.setenv(k, v)
    return {"vault": vault, "mk": mk, "tok": tok, "data": ddir}


def test_cli_init_creates_project_storage_and_admin_without_echoing_secret(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    paths = _isolated_env(monkeypatch, home)
    proj = tmp_path / "myproj"
    secret_pw = "MySuperSecretAdminPass!99"

    res = runner.invoke(
        app,
        ["init", str(proj), "--username", "alice", "--password-stdin"],
        input=secret_pw + "\n",
    )
    assert res.exit_code == 0, res.output
    assert (proj / "agentos.config.yaml").is_file()
    assert (proj / ".agentos" / "state" / "schema_version.json").is_file()
    assert paths["mk"].is_file()
    assert str(proj) in res.output.replace("\n", "")
    assert secret_pw not in res.output
    assert paths["mk"].read_text(encoding="ascii").strip() not in res.output


def test_cli_doctor_checks_and_never_prints_secrets(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    paths = _isolated_env(monkeypatch, home)
    proj = tmp_path / "docproj"
    canary_env_secret = "sk-canary-doctor-env-secret-987654"
    canary_vault_secret = "sk-canary-doctor-vault-secret-123456"

    init_res = runner.invoke(
        app,
        ["init", str(proj), "--no-admin"],
    )
    assert init_res.exit_code == 0, init_res.output

    # Store a secret in the vault and an env key
    import asyncio

    async def _seed():
        s = await open_storage(str(proj), backend="file", vault_path=str(paths["vault"]))
        try:
            mk = MasterKey.load(path=paths["mk"], create=False)
            v = Vault(s.credentials, mk)
            await v.put("ANTHROPIC_API_KEY", canary_vault_secret, provider="anthropic")
        finally:
            await s.close()

    asyncio.run(_seed())
    monkeypatch.setenv("OPENAI_API_KEY", canary_env_secret)
    monkeypatch.setenv("AGENTOS_OFFLINE", "1")

    port = _free_port()
    res = runner.invoke(app, ["doctor", "--project", str(proj), "--port", str(port), "--json"])
    assert res.exit_code == 0, res.output
    assert canary_env_secret not in res.output
    assert canary_vault_secret not in res.output
    # the master key id ("kek-" + 16 random hex) can hold these digits by chance: leave it out first
    output_without_key_id = re.sub(r"kek-[0-9a-f]{16}", "kek-<id>", res.output)
    assert "987654" not in output_without_key_id and "123456" not in output_without_key_id

    data = json.loads(res.output)
    assert data["ok"] is True
    by_name = {c["name"]: c for c in data["checks"]}
    assert by_name["python"]["status"] == "ok"
    assert by_name["port"]["status"] == "ok"
    assert by_name["storage"]["status"] == "ok"
    assert by_name["vault"]["status"] == "ok"
    assert set(by_name["providers"]["keys"]) >= {"OPENAI_API_KEY", "ANTHROPIC_API_KEY"}
    assert "enabled" in by_name["offline_mode"]["detail"]
    assert by_name["migrations"]["status"] == "ok"


def test_cli_doctor_fails_on_corrupt_vault_or_missing_project(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    paths = _isolated_env(monkeypatch, home)

    # Missing project -> non-zero exit
    missing = tmp_path / "does_not_exist"
    r1 = runner.invoke(app, ["doctor", "--project", str(missing), "--port", str(_free_port())])
    assert r1.exit_code != 0

    # Corrupt vault -> non-zero exit
    proj = tmp_path / "badvault"
    runner.invoke(app, ["init", str(proj), "--no-admin"])
    paths["vault"].write_bytes(b"\x00" * 64)
    r2 = runner.invoke(app, ["doctor", "--project", str(proj), "--port", str(_free_port())])
    assert r2.exit_code != 0


def test_cli_serve_starts_health_and_stops_cleanly(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    paths = _isolated_env(monkeypatch, home)
    proj = tmp_path / "srvproj"
    assert runner.invoke(app, ["init", str(proj), "--no-admin"]).exit_code == 0

    port = _free_port()
    env = {
        **os.environ,
        "AGENTOS_FORBID_REAL_HOME": "1",
        "AGENTOS_MOCK_LLM": "1",
        "LITELLM_LOCAL_MODEL_COST_MAP": "True",
        "AGENTOS_SKIP_DOTENV": "1",
        "AGENTOS_PROJECT": str(proj),
        "AGENTOS_VAULT_PATH": str(paths["vault"]),
        "AGENTOS_MASTER_KEY_FILE": str(paths["mk"]),
        "AGENTOS_API_TOKEN_FILE": str(paths["tok"]),
        "AGENTOS_DATA_DIR": str(paths["data"]),
    }
    kwargs: dict = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "agentos.cli.app",
            "serve",
            "--project",
            str(proj),
            "--backend-port",
            str(port),
            "--no-browser",
            "--no-worker",
            "--skip-ui-build",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        **kwargs,
    )
    try:
        deadline = time.monotonic() + 120.0
        ok = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1) as resp:
                    if resp.status == 200:
                        ok = True
                        break
            except Exception:
                time.sleep(0.3)
        if not ok:
            out_preview = ""
            try:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
                else:
                    proc.terminate()
                out_bytes, _ = proc.communicate(timeout=5)
                out_preview = out_bytes.decode("utf-8", "replace")[-1000:]
            except Exception:
                pass
            pytest.fail(f"agentos serve did not become healthy (rc={proc.poll()}): {out_preview}")
    finally:
        if proc.poll() is None:
            try:
                if os.name == "nt":
                    import signal

                    proc.send_signal(signal.CTRL_BREAK_EVENT)
                else:
                    proc.terminate()
                proc.wait(timeout=10)
            except Exception:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
                else:
                    proc.kill()
                proc.wait(timeout=5)


def test_generate_env_script_creates_env_refuses_overwrite_and_never_prints_secrets(tmp_path):
    out_env = tmp_path / "deploy" / ".env"
    if os.name == "nt":
        cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
               str(REPO_ROOT / "scripts" / "generate-env.ps1"), "-OutFile", str(out_env)]
    else:
        cmd = ["sh", str(REPO_ROOT / "scripts" / "generate-env.sh"), str(out_env)]

    first = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert first.returncode == 0, first.stderr + first.stdout
    assert out_env.is_file()
    content = out_env.read_text(encoding="utf-8")
    assert "MONGO_INITDB_ROOT_PASSWORD=" in content
    assert "AGENTOS_REDIS_PASSWORD=" in content
    assert "AGENTOS_MASTER_KEY_FILE=/data/agentos/master.key" in content

    # Verify secret values were not printed to stdout/stderr
    for line in content.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            if "PASSWORD" in k or "URI" in k:
                assert v not in first.stdout and v not in first.stderr

    # Second run must refuse to overwrite
    second = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert second.returncode != 0
    assert out_env.read_text(encoding="utf-8") == content


def test_docker_and_compose_hardening_and_ci_smoke_job():
    dockerfile = (REPO_ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    froms = re.findall(r"^FROM\s+([^\s]+)", dockerfile, flags=re.M)
    assert len(froms) >= 2  # multi-stage
    for img in froms:
        assert "@sha256:" in img, f"Dockerfile FROM not pinned by digest: {img}"
    assert "USER 10001:10001" in dockerfile or re.search(r"^USER\s+\S+", dockerfile, re.M)
    assert "HEALTHCHECK" in dockerfile and "/api/health" in dockerfile

    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    for pattern in (".env", ".agentos", "venv", "tests", "docs/evidence"):
        assert pattern in dockerignore

    compose = yaml.safe_load((REPO_ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert {"agentos", "mongo", "redis", "ollama"} <= set(services)
    assert "mongo:8.2.12@sha256:" in services["mongo"]["image"]
    assert "redis:7.4.2-alpine@sha256:" in services["redis"]["image"]
    assert services["ollama"]["image"] == "ollama/ollama:0.40.19@sha256:7e8c7ba387b11b09dcce1eff1118b1ab433564ed263434a7730c209f2ee346f4"
    assert services["ollama"]["profiles"] == ["ollama"]
    mongo_hc = " ".join(str(x) for x in services["mongo"]["healthcheck"]["test"])
    assert " -p " not in mongo_hc and "--password" not in mongo_hc
    assert "process.env.MONGO_INITDB_ROOT_PASSWORD" in mongo_hc
    for svc_name, svc in services.items():
        for p in svc.get("ports", []):
            assert str(p).startswith("127.0.0.1:"), f"{svc_name} port not bound to 127.0.0.1: {p}"
    assert {"agentos-data", "mongo-data", "mongo-config", "redis-data"} <= set(compose["volumes"])

    ci = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    assert "docker-compose-smoke" in ci["jobs"]
