"""5.5 schema migrations tests: numbered migrations, dry-run, file auto-backup, Mongo fail-closed."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from agentos.cli.main import app
from agentos.engine.flows.environments import policy_hash
from agentos.engine.flows.policy import SecurityPolicy
from agentos.storage.migrations import (
    LATEST_VERSION,
    PendingMigrationsError,
    check_migrations,
    run_migrations,
)
from agentos.storage import open_storage
from agentos.storage.models import FlowRecord
from agentos_server.app import create_app

runner = CliRunner()
POLICY = SecurityPolicy(internal_domains=["corp.local"])


def _flow(fid: str = "mig_flow") -> FlowRecord:
    return FlowRecord(
        id=fid,
        name=fid,
        entrypoint="trig",
        nodes={
            "trig": {"id": "trig", "type": "manual_trigger", "config": {}},
            "send": {"id": "send", "type": "send_email", "config": {}, "pinned_args": {"to": "ops@corp.local", "subject": "S"}},
        },
        edges=[{"source": "trig", "target": "send", "arg_mapping": {"body": "payload"}}],
    )


def _iso_env(monkeypatch, home: Path):
    monkeypatch.setenv("AGENTOS_VAULT_PATH", str(home / "vault.json"))
    monkeypatch.setenv("AGENTOS_MASTER_KEY_FILE", str(home / "master.key"))
    monkeypatch.setenv("AGENTOS_API_TOKEN_FILE", str(home / "api.token"))
    monkeypatch.setenv("AGENTOS_DATA_DIR", str(home / "data"))
    monkeypatch.delenv("AGENTOS_MASTER_KEY", raising=False)
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")


def test_fresh_install_initializes_schema_and_pre_55_dry_run_then_apply(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    _iso_env(monkeypatch, home)

    async def _check_fresh():
        fresh = tmp_path / "fresh"
        fresh.mkdir()
        (fresh / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
        s_fresh = await open_storage(str(fresh), backend="file", vault_path=str(home / "vault.json"))
        try:
            plan_fresh = await check_migrations(s_fresh)
            assert plan_fresh.fresh_install is True and not plan_fresh.has_pending
        finally:
            await s_fresh.close()

    asyncio.run(_check_fresh())

    proj = tmp_path / "legacy"
    proj.mkdir()
    (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")

    async def _seed_legacy():
        s = await open_storage(str(proj), backend="file", vault_path=str(home / "vault.json"))
        try:
            await s.flows.put_draft(_flow())
            await s.flows.publish("mig_flow", "sha", policy_hash(POLICY), published_by="alice", change_note="v1")
        finally:
            await s.close()

    asyncio.run(_seed_legacy())

    # CLI --dry-run lists pending migrations and leaves storage untouched
    dry = runner.invoke(app, ["migrate", "--project", str(proj), "--dry-run"])
    assert dry.exit_code == 0, dry.output
    assert "001_environments_4_3" in dry.output
    assert "Would migrate 1 pre-4.3 flow" in dry.output
    assert not (proj / ".agentos" / "state" / "schema_version.json").exists()

    # CLI apply runs migrations and backs up first in file mode
    apply_res = runner.invoke(app, ["migrate", "--project", str(proj)])
    assert apply_res.exit_code == 0, apply_res.output
    assert f"v0 -> v{LATEST_VERSION}" in apply_res.output
    assert list((proj / ".agentos" / "backups").glob("pre-migrate-*.tar.gz"))

    # Verify 4.3 migration worked and re-running is idempotent
    async def _verify():
        s2 = await open_storage(str(proj), backend="file", vault_path=str(home / "vault.json"))
        try:
            assert (await s2.deployments.get("mig_flow", "production")).version == 1
            plan_after = await check_migrations(s2)
            assert not plan_after.has_pending and plan_after.current_version == LATEST_VERSION
            _, res2 = await run_migrations(s2)
            assert res2.applied == []
        finally:
            await s2.close()

    asyncio.run(_verify())


def test_server_start_file_auto_backup_and_migrate(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    _iso_env(monkeypatch, home)

    proj = tmp_path / "srv_file"
    proj.mkdir()
    (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")

    async def _seed():
        s = await open_storage(str(proj), backend="file", vault_path=str(home / "vault.json"))
        try:
            await s.flows.put_draft(_flow("auto_mig"))
            await s.flows.publish("auto_mig", "sha", policy_hash(POLICY), published_by="alice", change_note="v1")
        finally:
            await s.close()

    asyncio.run(_seed())

    with TestClient(create_app(str(proj)), base_url="http://127.0.0.1") as client:
        assert client.get("/api/health").status_code == 200

    assert list((proj / ".agentos" / "backups").glob("pre-migrate-*.tar.gz"))
    assert (proj / ".agentos" / "state" / "schema_version.json").is_file()


@pytest.mark.asyncio
async def test_server_start_mongo_refuses_when_migrations_pending(tmp_path, monkeypatch):
    """Simulated Mongo backend with existing data & schema v0 refuses to start until `agentos migrate`."""
    home = tmp_path / "home"
    home.mkdir()
    _iso_env(monkeypatch, home)

    proj = tmp_path / "srv_mongo"
    proj.mkdir()
    (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")

    class _FakeColl:
        def __init__(self, doc=None, count=0):
            self._doc = doc
            self._count = count

        async def find_one(self, *_a, **_kw):
            return self._doc

        async def count_documents(self, *_a, **_kw):
            return self._count

    class _FakeDB:
        def __init__(self):
            self.schema_migrations = _FakeColl(doc={"_id": "schema_version", "version": 0})
            self.users = _FakeColl(count=1)
            self.audit = _FakeColl(count=0)
            self.audit_head = _FakeColl()
            self.audit_anchor = _FakeColl()
            self.knowledge_bases = _FakeColl(count=0)
            self.webhooks = _FakeColl(count=0)
            self.schedules = _FakeColl(count=0)
            self.leader_locks = _FakeColl()
            self.usage_ledger = _FakeColl()
            self.usage_settings = _FakeColl()
            self.notify_channels = _FakeColl()
            self.alert_rules = _FakeColl()
            self.alerts = _FakeColl()
            self.alert_outbox = _FakeColl()
            self.sandbox_settings = _FakeColl()
            self.review_items = _FakeColl()
            self.review_sampling_configs = _FakeColl()
            self.usernames = _FakeColl()
            self.sessions = _FakeColl()
            self.api_tokens = _FakeColl()
            self.access_settings = _FakeColl()
            for n in ("mfa", "mfa_used", "mfa_pending", "sso_pending", "sso_identities", "scim_tokens",
                      "saml_replay", "scim_groups"):  # 6.4 access collections
                setattr(self, f"access_{n}", _FakeColl())
            for n in ("workspaces", "workspace_members", "system_audit", "system_audit_head",
                      "system_audit_anchor"):  # 6.5 instance-wide collections
                setattr(self, n, _FakeColl())
            # 6.6a keyring (PyMongo returns a lazy collection for any attribute). Strict: refusing because of
            # pending migrations must not read or write key material first.
            self.keyring = _TouchedKeyring()

    key_touches: list = []

    class _TouchedKeyring:
        def __getattr__(self, name):
            key_touches.append(f"keyring.{name}")
            raise AssertionError(f"keyring.{name} used before the pending-migration refusal")

    from agentos.security.kms.manager import KeyManager

    _orig_load, _orig_check = KeyManager.load, KeyManager.check

    async def _load_spy(self):
        key_touches.append("KeyManager.load")
        return await _orig_load(self)

    def _check_spy(self, scopes):
        key_touches.append("KeyManager.check")
        return _orig_check(self, scopes)

    monkeypatch.setattr(KeyManager, "load", _load_spy)
    monkeypatch.setattr(KeyManager, "check", _check_spy)

    fake_db = _FakeDB()
    s = await open_storage(str(proj), backend="file", vault_path=str(home / "vault.json"))
    await s.flows.put_draft(_flow("mongo_mig"))
    s.backend = "mongo"
    s.runs._c = SimpleNamespace(database=fake_db)
    from agentos.storage.ports import SystemHandle  # 6.5: a Mongo Storage carries its instance-wide system handle
    s.system = SystemHandle(backend="mongo", db=fake_db, raw_db=fake_db)

    app_inst = create_app(str(proj), storage=s)
    with pytest.raises(PendingMigrationsError, match="agentos migrate"):
        with TestClient(app_inst, base_url="http://127.0.0.1"):
            pass
    assert key_touches == [], key_touches
    await s.close()


def test_auto_pre_migration_backup_excludes_env_and_secrets(tmp_path, monkeypatch):
    import gzip
    import tarfile

    home = tmp_path / "home"
    home.mkdir()
    _iso_env(monkeypatch, home)

    proj = tmp_path / "srv_file_sec"
    proj.mkdir()
    (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    canary = "sk-canary-automig-secret-999"
    (proj / ".env").write_text(f"OPENAI_API_KEY={canary}\n", encoding="utf-8")
    (proj / ".git").mkdir()
    (proj / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (proj / "venv").mkdir()
    (proj / "venv" / "pyvenv.cfg").write_text("home = C:/Python\n", encoding="utf-8")

    async def _seed():
        s = await open_storage(str(proj), backend="file", vault_path=str(home / "vault.json"))
        try:
            await s.flows.put_draft(_flow("auto_mig_sec"))
            await s.flows.publish("auto_mig_sec", "sha", policy_hash(POLICY), published_by="alice", change_note="v1")
        finally:
            await s.close()

    asyncio.run(_seed())

    with TestClient(create_app(str(proj)), base_url="http://127.0.0.1") as client:
        assert client.get("/api/health").status_code == 200

    baks = list((proj / ".agentos" / "backups").glob("pre-migrate-*.tar.gz"))
    assert len(baks) == 1
    decompressed = gzip.decompress(baks[0].read_bytes())
    assert canary.encode("utf-8") not in decompressed
    with tarfile.open(baks[0], "r:gz") as tf:
        names = tf.getnames()
        assert "manifest.json" in names
        for bad in (".env", ".git", "venv"):
            assert not any(bad in n for n in names)
        for m in tf.getmembers():
            if m.isfile():
                assert canary.encode("utf-8") not in tf.extractfile(m).read()

