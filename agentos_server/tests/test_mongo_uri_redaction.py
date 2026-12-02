"""Security fix: the MongoDB password in AGENTOS_MONGO_URI never reaches logs, exception messages, tracebacks,
stdout/stderr or the doctor report.

MOCK: no MongoDB is needed. The canary URI points at 127.0.0.1:1 (nothing listens there), so every path fails
the way a real unreachable Mongo does. The canary values below are fake test strings, not secrets.
Each test also asserts the redacted host IS present, so a pass cannot come from the URI never being used.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import traceback
from pathlib import Path

import pytest

from agentos.core.locations import redact_secrets, redact_uri

CANARY_USER = "canaryuser5c1e"
CANARY_PW = "CanaryPw9d2fNotASecret"
CANARY_URI = f"mongodb://{CANARY_USER}:{CANARY_PW}@127.0.0.1:1/?replicaSet=rs0&authSource=admin"
REDACTED_HOST = "mongodb://***@127.0.0.1:1/"
REPO_ROOT = Path(__file__).resolve().parents[2]


def _assert_clean(text: str) -> None:
    assert CANARY_PW not in text
    assert f"{CANARY_USER}:" not in text


# --- helper unit tests -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "uri,expected",
    [
        ("mongodb://u:p@h:27017/db?replicaSet=rs0", "mongodb://***@h:27017/db?replicaSet=rs0"),
        ("mongodb+srv://u:p@cluster0.example.net/db", "mongodb+srv://***@cluster0.example.net/db"),
        ("mongodb://u:p@h1:1,h2:2,h3:3/?replicaSet=rs0", "mongodb://***@h1:1,h2:2,h3:3/?replicaSet=rs0"),
        ("mongodb://u:p@ss@h:1/", "mongodb://***@h:1/"),  # unescaped '@' in the password
        ("mongodb://u:p/ss@h:1/db", "mongodb://***@h:1/db"),  # unescaped '/' in the password
        ("mongodb://u:p%40ss@h:1/", "mongodb://***@h:1/"),
        ("mongodb://h:1/db", "mongodb://h:1/db"),  # no credentials: unchanged
        (
            "mongodb://h/?tlsCertificateKeyFilePassword=s3cr&authSource=admin",
            "mongodb://h/?tlsCertificateKeyFilePassword=***&authSource=admin",
        ),
        ("redis://:pw@h:6379/0", "redis://***@h:6379/0"),
        ("u:p@h:1", "***@h:1"),  # no scheme
        ("", ""),
        (None, ""),
    ],
)
def test_redact_uri(uri, expected):
    assert redact_uri(uri) == expected


def test_redact_secrets_masks_embedded_uris_and_literal_password():
    text = (
        f"boom at {CANARY_URI} and again {CANARY_PW} and encoded "
        f"mongodb://x:{CANARY_PW}@other:2/ plus redis://:{CANARY_PW}@r:6379"
    )
    out = redact_secrets(text, CANARY_URI)
    _assert_clean(out)
    assert REDACTED_HOST in out and "mongodb://***@other:2/" in out and "redis://***@r:6379" in out


def test_redact_secrets_masks_percent_encoded_password():
    uri = "mongodb://u:pa%24%24word1234@h:1/"
    out = redact_secrets("raw pa$$word1234 enc pa%24%24word1234", uri)
    assert "pa$$word1234" not in out and "pa%24%24word1234" not in out


# --- the canary paths --------------------------------------------------------------------------------------


@pytest.fixture
def canary_env(monkeypatch, tmp_path):
    pytest.importorskip("pymongo")
    monkeypatch.setenv("AGENTOS_MONGO_URI", CANARY_URI)
    monkeypatch.setenv("AGENTOS_MONGO_DB", "redaction_probe")
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return proj


@pytest.mark.asyncio
async def test_open_mongo_storage_raises_sanitized_error(canary_env):
    from agentos.storage.mongo import MongoUnavailableError, open_mongo_storage

    with pytest.raises(MongoUnavailableError) as ei:
        await open_mongo_storage(CANARY_URI, "redaction_probe", timeout_ms=300)
    err = ei.value
    full = "".join(traceback.format_exception(type(err), err, err.__traceback__))
    _assert_clean(full)
    _assert_clean(repr(err.args))
    assert REDACTED_HOST in str(err)
    assert err.__cause__ is None and err.__suppress_context__ is True


def test_server_startup_never_writes_the_password(canary_env, caplog, capsys):
    from fastapi.testclient import TestClient

    from agentos_server.app import create_app

    app = create_app(str(canary_env))
    # create_app may set up logging with propagate=False: attach caplog's handler to the app logger directly too
    app_logger = logging.getLogger("agentos_server.app")
    app_logger.addHandler(caplog.handler)
    try:
        with caplog.at_level(logging.DEBUG):
            with pytest.raises(RuntimeError) as ei:
                with TestClient(app):
                    pass
    finally:
        app_logger.removeHandler(caplog.handler)

    err = ei.value
    full = "".join(traceback.format_exception(type(err), err, err.__traceback__))
    _assert_clean(full)
    assert REDACTED_HOST in str(err)
    assert err.__cause__ is None and err.__suppress_context__ is True

    records = caplog.records
    assert any("Failed to connect to Mongo" in r.getMessage() for r in records)
    for r in records:
        _assert_clean(r.getMessage())
        _assert_clean(r.exc_text or "")
        if r.exc_info:
            _assert_clean("".join(traceback.format_exception(*r.exc_info)))

    out, errout = capsys.readouterr()
    _assert_clean(out)
    _assert_clean(errout)

    # nothing in the project folder (e.g. a log file) holds it either
    for p in canary_env.rglob("*"):
        if p.is_file():
            _assert_clean(p.read_text(encoding="utf-8", errors="replace"))


def test_cli_migrate_traceback_never_prints_the_password(canary_env):
    """Real subprocess: Typer's rich traceback used to print local variables, i.e. the full URI."""
    env = dict(os.environ)  # already isolated by the root conftest (temp home, AGENTOS_FORBID_REAL_HOME=1)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [sys.executable, "-c", "from agentos.app import main; main()", "migrate", "--project", str(canary_env)],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode != 0
    _assert_clean(proc.stdout)
    _assert_clean(proc.stderr)
    assert "MongoUnavailableError" in proc.stdout + proc.stderr
    assert "127.0.0.1:1" in proc.stdout + proc.stderr


@pytest.mark.asyncio
async def test_doctor_report_never_holds_the_password(canary_env):
    from agentos.cli.doctor import run_doctor

    res = await run_doctor(project=str(canary_env), port=1)
    text = json.dumps(res, default=str)
    _assert_clean(text)
    storage = [c for c in res["checks"] if c["name"] == "storage"]
    assert storage and storage[0]["status"] == "fail"
    assert REDACTED_HOST in storage[0]["detail"]
