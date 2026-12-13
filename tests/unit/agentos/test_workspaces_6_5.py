"""6.5 Part A: workspace isolation in the data layer (MOCK; the Mongo wrapper test is LIVE and skips without Mongo).

Covers: the workspace context fails closed; per-workspace keys (HKDF) and vault cross-decrypt refusal; File roots
and the workspace marker; the per-workspace proxy; the queue (jobs carry their workspace, lookups are filtered);
the worker refusing another workspace's job; the Mongo wrapper (filters injected, documents stamped, ids wrapped,
unsupported operations and instance-wide collections refused).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentos.storage.models import AgentRecord
from agentos.security.workspaces.context import (
    CrossWorkspaceError,
    NoWorkspaceContext,
    bind_workspace,
    current_workspace,
    unbound,
)
from agentos.security.workspaces.ids import InvalidWorkspaceId, validate_workspace_id

CANARY = "CANARY-ws-a-7f3e"


def _agent(name: str, goal: str = "goal") -> AgentRecord:
    return AgentRecord(name=name, role="Researcher", goal=goal)


# -- context --------------------------------------------------------------------------------------------------------
@pytest.mark.no_workspace
def test_no_workspace_bound_fails_closed():
    with pytest.raises(NoWorkspaceContext):
        current_workspace()
    with bind_workspace("acme"):
        assert current_workspace() == "acme"
        with unbound():
            with pytest.raises(NoWorkspaceContext):
                current_workspace()
        assert current_workspace() == "acme"
    with pytest.raises(NoWorkspaceContext):
        current_workspace()


@pytest.mark.parametrize("bad", ["", "ACME", "../x", "a/b", "a" * 41, "-a", "a b", "*", "$all"])
def test_workspace_ids_are_validated(bad):
    with pytest.raises(InvalidWorkspaceId):
        validate_workspace_id(bad)


# -- keys -------------------------------------------------------------------------------------------------------------
def test_derived_keys_differ_per_workspace_and_purpose():
    from agentos.security.vault import MasterKey
    from agentos.security.workspaces.keys import derive_key_bytes

    master = MasterKey.generate()
    keys = {(ws, p): derive_key_bytes(master.key, ws, p) for ws in ("default", "a", "b") for p in ("vault", "pii")}
    assert len(set(keys.values())) == 6
    assert master.key not in keys.values()  # no workspace uses the raw master key
    assert derive_key_bytes(master.key, "a", "vault") == keys[("a", "vault")]  # deterministic


@pytest.mark.asyncio
async def test_vault_record_of_one_workspace_does_not_decrypt_in_another(tmp_path):
    from agentos.security.vault import MasterKey, Vault, VaultError
    from agentos.storage.file import JsonFileMapRepository
    from agentos.storage.models import EncryptedSecretRecord
    from agentos.security.workspaces.keys import derive_master_key

    master = MasterKey.generate()
    repo_a = JsonFileMapRepository(tmp_path / "a.json", EncryptedSecretRecord, "name")
    va = Vault(repo_a, derive_master_key(master, "a", "vault"))
    await va.put("SLACK_TOKEN", CANARY)
    assert await va.reveal("SLACK_TOKEN") == CANARY
    # the same ciphertext opened with workspace b's key (a copied vault file) is refused, never decrypted
    vb = Vault(repo_a, derive_master_key(master, "b", "vault"))
    with pytest.raises(VaultError):
        await vb.reveal("SLACK_TOKEN")
    assert CANARY not in (tmp_path / "a.json").read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_default_vault_reads_legacy_master_key_records(tmp_path):
    """Before migration 005 default's records are under the raw master key: read, and re-encrypted by the migration."""
    from agentos.security.vault import MasterKey, Vault, VaultError
    from agentos.storage.file import JsonFileMapRepository
    from agentos.storage.models import EncryptedSecretRecord
    from agentos.security.workspaces.keys import derive_master_key

    master = MasterKey.generate()
    repo = JsonFileMapRepository(tmp_path / "v.json", EncryptedSecretRecord, "name")
    await Vault(repo, master).put("K", "legacy-value")
    v = Vault(repo, derive_master_key(master, "default", "vault"), legacy_master=master)
    assert await v.reveal("K") == "legacy-value"
    # a non-default workspace never accepts the raw master key
    with pytest.raises(VaultError):
        await Vault(repo, derive_master_key(master, "a", "vault")).reveal("K")


# -- File backend -----------------------------------------------------------------------------------------------------
def test_file_workspace_roots(tmp_path):
    from agentos.storage.file import workspace_root, workspace_vault_path

    assert Path(workspace_root(tmp_path, "default")) == tmp_path
    assert Path(workspace_root(tmp_path, "acme")) == (tmp_path / ".agentos" / "workspaces" / "acme").resolve()
    assert workspace_vault_path(tmp_path / "vault.json", "default") == tmp_path / "vault.json"
    assert workspace_vault_path(tmp_path / "vault.json", "acme") == tmp_path / "workspaces" / "acme" / "vault.json"
    with pytest.raises(InvalidWorkspaceId):
        workspace_root(tmp_path, "../escape")


@pytest.mark.asyncio
async def test_file_storage_records_do_not_cross_workspaces(tmp_path):
    from agentos.storage.file import open_file_storage

    a = open_file_storage(str(tmp_path), workspace_id="acme")
    b = open_file_storage(str(tmp_path), workspace_id="beta")
    d = open_file_storage(str(tmp_path))
    await a.agents.put(_agent("Planted", CANARY))
    assert [x.name for x in await a.agents.list()] == ["Planted"]
    assert await b.agents.list() == []
    assert await d.agents.list() == []
    assert await b.agents.get("Planted") is None
    assert a.workspace_id == "acme" and d.workspace_id == "default"
    assert a.credentials.path != d.credentials.path


def test_file_workspace_marker_mismatch_is_refused(tmp_path):
    from agentos.storage.file import WORKSPACE_MARKER, open_file_storage, workspace_root

    open_file_storage(str(tmp_path), workspace_id="acme")
    marker = Path(workspace_root(tmp_path, "acme")) / ".agentos" / WORKSPACE_MARKER
    assert json.loads(marker.read_text(encoding="utf-8"))["workspace_id"] == "acme"
    marker.write_text(json.dumps({"workspace_id": "beta"}), encoding="utf-8")  # a folder copied from elsewhere
    with pytest.raises(CrossWorkspaceError):
        open_file_storage(str(tmp_path), workspace_id="acme")


@pytest.mark.asyncio
async def test_storage_root_registry_and_per_workspace_storage(tmp_path):
    from agentos.storage.file import open_file_storage
    from agentos.security.workspaces.root import StorageRoot, WorkspaceExists

    root = StorageRoot.from_storage(open_file_storage(str(tmp_path)))
    assert await root.workspace_ids() == ["default"]
    await root.registry.create("acme", "Acme")
    with pytest.raises(WorkspaceExists):
        await root.registry.create("default", "x")
    with pytest.raises(ValueError):
        await root.registry.set_status("default", "archived")
    assert await root.workspace_ids() == ["default", "acme"]
    assert root.storage("acme") is root.storage("acme")
    assert root.storage("acme").workspace_id == "acme"
    await root.registry.set_status("acme", "archived")
    assert await root.workspace_ids() == ["default"]


# -- migration 005 ----------------------------------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_migration_005_file_reencrypts_default_vault_after_backup(tmp_path):
    from agentos.storage.migrations.workspaces_6_5 import apply
    from agentos.security.vault import MasterKey, Vault, VaultError
    from agentos.storage.file import open_file_storage
    from agentos.security.workspaces.keys import derive_master_key

    master = MasterKey.generate()
    vault_file = tmp_path / "vault" / "vault.json"
    st = open_file_storage(str(tmp_path / "proj"), vault_path=str(vault_file))
    await Vault(st.credentials, master).put("GROQ_API_KEY", CANARY)  # pre-6.5: raw master key
    out = await apply(st, master)
    assert "re-encrypted 1 vault entry" in out
    backup = vault_file.with_name("vault.pre-065.json")
    assert backup.exists() and CANARY not in backup.read_text(encoding="utf-8")
    recs = await st.credentials.list()
    assert [r.key_id for r in recs] == [derive_master_key(master, "default", "vault").key_id]
    assert await Vault(st.credentials, derive_master_key(master, "default", "vault")).reveal("GROQ_API_KEY") == CANARY
    with pytest.raises(VaultError):
        await Vault(st.credentials, master).reveal("GROQ_API_KEY")  # no longer under the raw key
    assert "re-encrypted 0 vault entries" in await apply(st, master)  # idempotent
    with pytest.raises(RuntimeError):
        await apply(open_file_storage(str(tmp_path / "proj"), workspace_id="acme"), master)


# -- per-workspace proxy ----------------------------------------------------------------------------------------------
@pytest.mark.no_workspace
def test_workspace_scoped_proxy():
    from agentos.security.workspaces.scoped import WorkspaceScoped

    class Svc:
        def __init__(self, ws):
            self.ws = ws

    p = WorkspaceScoped(Svc, "svc")
    with pytest.raises(NoWorkspaceContext):
        _ = p.ws
    p.shared = "cfg"  # unbound: configures every instance
    with bind_workspace("a"):
        assert p.ws == "a" and p.shared == "cfg"
        p.local = "only-a"
    with bind_workspace("b"):
        assert p.ws == "b" and p.shared == "cfg"
        assert not hasattr(p.current(), "local")
    assert p.for_workspace("a").local == "only-a"


# -- queue ------------------------------------------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_in_process_queue_jobs_carry_and_filter_workspace():
    from agentos.engine.queue.in_process import InProcessQueueBackend

    q = InProcessQueueBackend()
    with bind_workspace("acme"):
        job = await q.enqueue(run_id="r1", flow_id="f", version=1, inputs={"x": CANARY})
        assert job.workspace_id == "acme"
        assert (await q.get_job(job.job_id)) is not None
        assert (await q.get_job_by_run_id("r1")) is not None
    with bind_workspace("beta"):
        assert await q.get_job(job.job_id) is None
        assert await q.get_job_by_run_id("r1") is None
        # the same run id in another workspace is another job
        other = await q.enqueue(run_id="r1", flow_id="f", version=1, inputs={})
        assert other.job_id != job.job_id and other.workspace_id == "beta"


@pytest.mark.asyncio
async def test_worker_on_one_workspace_refuses_another_workspaces_job(tmp_path):
    from agentos.engine.flows.worker import FlowWorker
    from agentos.engine.queue.in_process import InProcessQueueBackend
    from agentos.storage.file import open_file_storage

    q = InProcessQueueBackend()
    with bind_workspace("beta"):
        await q.enqueue(run_id="r-beta", flow_id="f", version=1, inputs={})
    worker = FlowWorker(storage=open_file_storage(str(tmp_path), workspace_id="acme"), queue=q, worker_id="w")
    assert await worker.run_once() is None
    with bind_workspace("beta"):
        job = await q.get_job_by_run_id("r-beta")
    assert job is not None
    assert "workspace mismatch" in (job.last_error or "")


# -- Mongo wrapper (LIVE) ---------------------------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_mongo_wrapper_isolates_and_fails_closed():
    from agentos.storage.mongo import mongo_storage_for
    from agentos.storage.mongo.workspace import GlobalCollectionError, UnsupportedWorkspaceOperation
    from tests.unit.agentos.test_storage_contract_1_2 import _live_mongo_storage

    async for base in _live_mongo_storage():
        raw = base.system.raw_db
        a, b = mongo_storage_for(raw, "acme"), mongo_storage_for(raw, "beta")
        await a.agents.put(_agent("Planted", CANARY))
        await b.agents.put(_agent("Planted", "beta-goal"))  # same key, other workspace: no collision
        assert (await a.agents.get("Planted")).goal == CANARY
        assert (await b.agents.get("Planted")).goal == "beta-goal"
        assert [x.name for x in await base.agents.list()] == []  # default sees neither
        stored = await raw.agents.find({}).to_list(None)
        assert {d["workspace_id"] for d in stored} == {"acme", "beta"}
        assert all(isinstance(d["_id"], dict) and d["_id"]["w"] == d["workspace_id"] for d in stored)
        coll = a.agents._c
        with pytest.raises(CrossWorkspaceError):
            await coll.find_one({"workspace_id": "beta"})
        with pytest.raises(UnsupportedWorkspaceOperation):
            await coll.find_one({"$where": "true"})
        with pytest.raises(UnsupportedWorkspaceOperation):
            coll.aggregate([])
        with pytest.raises(GlobalCollectionError):
            coll.database.get_collection("users")
        idx = await raw.agents.index_information()
        assert all(v["key"][0][0] == "workspace_id" for k, v in idx.items() if k != "_id_")
