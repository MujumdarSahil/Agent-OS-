"""5.5 LIVE Mongo: schema migrations and backup/restore on the Mongo backend.

Runs in CI's mongo-live job (AGENTOS_REQUIRE_LIVE_MONGO=1 turns a skip into a failure);
skipped locally without AGENTOS_MONGO_URI. Each test uses a throwaway database.
"""

from __future__ import annotations

import pytest
import pytest_asyncio

from agentos.governance.audit import AuditLog, audit_anchor_for, audit_store_for
from agentos.storage.backup import NonEmptyTargetError, create_backup, restore_backup
from agentos.engine.flows.environments import policy_hash
from agentos.engine.flows.policy import SecurityPolicy
from agentos.storage.migrations import LATEST_VERSION, PendingMigrationsError, check_migrations, run_migrations
from agentos.security.vault import MasterKey, Vault
from agentos.storage.models import FlowRecord
from tests.unit.agentos.test_storage_contract_1_2 import _live_mongo_storage

pytestmark = pytest.mark.asyncio
POLICY = SecurityPolicy(internal_domains=["corp.local"])


@pytest_asyncio.fixture
async def mongo():
    async for s in _live_mongo_storage():
        yield s


async def test_mongo_migrations_and_backup_restore(mongo, tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_MASTER_KEY_FILE", str(tmp_path / "master.key"))
    monkeypatch.delenv("AGENTOS_MASTER_KEY", raising=False)
    # 5.1 Part 0: restore_backup opens the database named by AGENTOS_MONGO_DB; point it at THIS fixture's throwaway
    # database so the refusal, the --force import and the vault + audit checks run against the seeded data (before,
    # it opened the empty default "agentos" database and the refusal never fired)
    db_name = mongo.runs._c.database.name
    assert db_name.startswith("agentos_test_") and db_name != "agentos"
    monkeypatch.setenv("AGENTOS_MONGO_DB", db_name)

    # Seed pre-5.5 flow + vault secret + audit entry
    flow = FlowRecord(
        id="mongo_bk_flow",
        name="mongo_bk_flow",
        entrypoint="trig",
        nodes={"trig": {"id": "trig", "type": "manual_trigger", "config": {}}},
    )
    await mongo.flows.put_draft(flow)
    await mongo.flows.publish("mongo_bk_flow", "sha", policy_hash(POLICY), published_by="alice", change_note="v1")

    plan = await check_migrations(mongo)
    assert plan.has_pending and not plan.fresh_install
    _, res = await run_migrations(mongo)
    assert res.to_version == LATEST_VERSION
    assert (await mongo.deployments.get("mongo_bk_flow", "production")).version == 1

    mk = MasterKey.load(create=True)
    vault = Vault(mongo.credentials, mk)
    await vault.put("OPENAI_API_KEY", "sk-mongo-live-secret-9999", provider="openai")
    await AuditLog(audit_store_for(mongo), mk.key, anchor=audit_anchor_for(mongo)).record(
        "secret.put", "secret", "OPENAI_API_KEY", actor="alice", source="cli"
    )

    out_tar = tmp_path / "mongo_backup.tar.gz"
    bres = await create_backup(out_path=str(out_tar), storage=mongo)
    assert bres.backend == "mongo" and bres.schema_version == LATEST_VERSION

    # Restore without --force onto non-empty DB fails
    with pytest.raises(NonEmptyTargetError):
        await restore_backup(archive_path=str(out_tar), project_path=str(tmp_path), force=False)

    # Restore with --force succeeds and verifies vault + audit chain
    rres = await restore_backup(archive_path=str(out_tar), project_path=str(tmp_path), force=True)
    assert rres.backend == "mongo"
    assert rres.vault_entries == 1
    assert rres.audit_verification["status"] == "ok"
    assert await Vault(mongo.credentials, mk).reveal("OPENAI_API_KEY") == "sk-mongo-live-secret-9999"
