"""6.6a: master key in an external key manager.

Labels: AWS KMS tests run against moto (an in-process AWS emulator; labeled MOCK, not LIVE AWS). Vault Transit, GCP KMS
and Azure Key Vault run against the fakes in ``fakes.py`` (MOCK; GCP and Azure are not verified against the real
services). Everything else uses File storage in temporary directories.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from agentos.security.kms import KeyManager, KeyUnavailableError, LocalProvider
from agentos.security.kms.providers import (
    AwsKmsProvider,
    AzureKeyVaultProvider,
    GcpKmsProvider,
    VaultTransitProvider,
)
from tests.unit.agentos.kms.fakes import FakeAzureKeys, FakeGcpKms, FakeTransit

CANARY = "canary-6-6a-" + "Zq7xW3pL9vK2"  # a fake secret value; must never appear on disk in plaintext


class MemDocs:
    def __init__(self) -> None:
        self.d: dict[str, dict] = {}
        self.fail_put_after: int | None = None
        self.puts = 0

    async def list(self):
        import copy

        return copy.deepcopy(list(self.d.values()))

    async def put(self, doc):
        import copy

        self.puts += 1
        if self.fail_put_after is not None and self.puts > self.fail_put_after:
            raise RuntimeError("simulated crash")
        self.d[doc["id"]] = copy.deepcopy(doc)

    async def delete(self, id_):
        return self.d.pop(id_, None) is not None

    async def insert_if_absent(self, doc):
        if doc["id"] in self.d:
            return False
        self.d[doc["id"]] = doc
        return True


# --------------------------------------------------------------------------------------------------- fixtures
@pytest.fixture
def aws(monkeypatch):
    moto = pytest.importorskip("moto")
    pytest.importorskip("boto3")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AGENTOS_KMS_AWS_ENDPOINT", raising=False)
    with moto.mock_aws():
        import boto3

        c = boto3.client("kms", region_name="us-east-1")
        k1 = c.create_key(Description="agentos-test-1")["KeyMetadata"]["Arn"]
        k2 = c.create_key(Description="agentos-test-2")["KeyMetadata"]["Arn"]
        yield SimpleNamespace(client=c, key_id=k1, key_id2=k2)


@pytest.fixture
def inst(tmp_path, monkeypatch):
    """An isolated instance: home (master key, vault, token, data) and a File project, all under tmp_path."""
    home = tmp_path / "home"
    home.mkdir()
    for k, v in {"AGENTOS_VAULT_PATH": "vault.json", "AGENTOS_MASTER_KEY_FILE": "master.key",
                 "AGENTOS_API_TOKEN_FILE": "api.token", "AGENTOS_DATA_DIR": "data"}.items():
        monkeypatch.setenv(k, str(home / v))
    for k in ("AGENTOS_KMS_PROVIDER", "AGENTOS_KMS_KEY_ID", "AGENTOS_KMS_FALLBACK_LOCAL", "AGENTOS_MASTER_KEY",
              "AGENTOS_MONGO_URI", "AGENTOS_KMS_CACHE_TTL_S"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    project = tmp_path / "project"
    project.mkdir()
    (project / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return SimpleNamespace(home=home, project=str(project), root_dir=tmp_path)


async def _seed(project: str) -> None:
    """Local mode: a canary secret + audit entries in "default" and in workspace "acme", plus instance audit."""
    from agentos.governance.audit import AuditLog, audit_anchor_for, audit_store_for
    from agentos.security.kms.manager import key_manager_from_env
    from agentos.security.kms.ops import open_root, system_audit
    from agentos.security.vault import Vault
    from agentos.security.workspaces.keys import derive_master_key

    st, root = await open_root(project)
    try:
        await root.registry.create("acme", "Acme")
        km = key_manager_from_env(root.system)
        for ws in ("default", "acme"):
            s = root.storage(ws)
            wk = km.handle(ws)
            v = Vault(s.credentials, derive_master_key(wk, ws, "vault"), legacy_master=wk if ws == "default" else None)
            await v.put("canary", CANARY)
            await AuditLog(audit_store_for(s), wk, anchor=audit_anchor_for(s)).record(
                "secret.create", "secret", "canary", actor="test")
        await system_audit(root, km).record("workspace.create", "workspace", "acme", actor="test")
    finally:
        await st.close()


async def _verify(project: str) -> dict:
    from agentos.security.kms.manager import key_manager_from_env
    from agentos.security.kms.ops import open_root, verify_instance

    st, root = await open_root(project)
    try:
        km = key_manager_from_env(root.system, create_local=False)
        await km.load()
        return await verify_instance(root, km)
    finally:
        await st.close()


def _scan(root: Path, needles: list[bytes]) -> list[str]:
    hits = []
    for p in root.rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            for n in needles:
                if n in data:
                    hits.append(f"{p.relative_to(root)}")
    return hits


# --------------------------------------------------------------------------------------------- providers (MOCK)
def _providers(aws_fx=None):
    tr, gc, az = FakeTransit(), FakeGcpKms(), FakeAzureKeys()
    out = [
        ("vault", VaultTransitProvider("agentos", addr="http://127.0.0.1:8200", token=tr.token, http=tr), tr),
        ("gcp", GcpKmsProvider(next(iter(gc.keys)), client=gc), gc),
        ("azure", AzureKeyVaultProvider(next(iter(az.keys)), client_factory=az.factory), az),
    ]
    return out


@pytest.mark.parametrize("idx", [0, 1, 2], ids=["vault", "gcp", "azure"])
def test_fake_providers_round_trip_scope_binding_down_and_revoked(idx):
    name, prov, fake = _providers()[idx]
    dk = os.urandom(32)
    blob = prov.wrap(dk, "acme")
    assert dk not in blob
    assert prov.unwrap(blob, "acme") == dk
    with pytest.raises(KeyUnavailableError) as e:  # a wrapped key moved to another scope does not open
        prov.unwrap(blob, "other")
    assert e.value.code in ("scope_mismatch", "invalid_ciphertext", "unreachable")
    fake.down = True
    with pytest.raises(KeyUnavailableError) as e:
        prov.unwrap(blob, "acme")
    assert e.value.code == "unreachable"
    fake.down, fake.revoked = False, True
    with pytest.raises(KeyUnavailableError) as e:
        prov.unwrap(blob, "acme")
    assert e.value.code == "access_denied"
    assert dk.hex() not in str(e.value) and base64.b64encode(dk).decode() not in str(e.value)


def test_vault_transit_refuses_plain_http_to_a_remote_host():
    with pytest.raises(KeyUnavailableError) as e:
        VaultTransitProvider("agentos", addr="http://vault.example.com:8200", token="t")
    assert e.value.code == "misconfigured"


def test_vault_transit_key_rotation_inside_vault_keeps_old_ciphertexts():
    tr = FakeTransit()
    p = VaultTransitProvider("agentos", addr="http://127.0.0.1:8200", token=tr.token, http=tr)
    dk = os.urandom(32)
    old = p.wrap(dk, "default")
    tr.rotate("agentos")
    assert p.unwrap(old, "default") == dk and p.wrap(dk, "default").startswith(b"vault:v2:")


def test_aws_kms_moto_round_trip_scope_wrong_key_and_disabled(aws):
    p = AwsKmsProvider(aws.key_id)
    dk = os.urandom(32)
    blob = p.wrap(dk, "acme")
    assert p.unwrap(blob, "acme") == dk
    with pytest.raises(KeyUnavailableError) as e:  # EncryptionContext + payload tag: scope swap refused
        p.unwrap(blob, "default")
    assert e.value.code in ("invalid_ciphertext", "scope_mismatch")
    with pytest.raises(KeyUnavailableError) as e:
        AwsKmsProvider("arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000000").health()
    assert e.value.code in ("not_found", "access_denied")
    aws.client.disable_key(KeyId=aws.key_id)  # revoked permission / disabled key
    with pytest.raises(KeyUnavailableError) as e:
        p.wrap(dk, "acme")
    assert e.value.code in ("disabled", "access_denied")


# ------------------------------------------------------------------------------------------ KeyManager (MOCK)
def _km_with_fake(ttl=60.0):
    tr = FakeTransit()
    prov = VaultTransitProvider("agentos", addr="http://127.0.0.1:8200", token=tr.token, http=tr)
    now = [1000.0]
    km = KeyManager(MemDocs(), prov, ttl=ttl, clock=lambda: now[0])
    return km, tr, now


@pytest.mark.asyncio
async def test_kms_down_cache_ttl_then_fail_closed():
    km, tr, now = _km_with_fake(ttl=60.0)
    assert await km.ensure_scope("acme")
    dk = km.data_key("acme")
    tr.down = True
    assert km.data_key("acme") == dk  # cached for the TTL
    now[0] += 61
    with pytest.raises(KeyUnavailableError) as e:  # TTL expired, KMS down: fail closed, no local fallback
        km.data_key("acme")
    assert e.value.code == "unreachable" and km.fallback_uses == 0
    with pytest.raises(KeyUnavailableError) as e:
        km.data_key("nobody")
    assert e.value.code in ("no_data_key", "unreachable")


@pytest.mark.asyncio
async def test_explicit_local_fallback_is_used_only_when_configured_and_audited():
    from agentos.security.vault import MasterKey

    tr = FakeTransit()
    prov = VaultTransitProvider("agentos", addr="http://127.0.0.1:8200", token=tr.token, http=tr)
    events = []
    km = KeyManager(MemDocs(), prov, local=MasterKey(os.urandom(32)), fallback=True,
                    on_event=lambda a, d: events.append(a))
    await km.ensure_scope("acme")
    dk = km.data_key("acme")
    km.invalidate()
    tr.down = True
    assert km.data_key("acme") == dk and km.fallback_uses == 1 and "kms.fallback_used" in events
    with pytest.raises(KeyUnavailableError):  # fallback needs a local key
        KeyManager(MemDocs(), prov, fallback=True)


@pytest.mark.asyncio
async def test_rotation_rewraps_without_changing_keys_and_keeps_retired_until_purge():
    km, tr, _ = _km_with_fake()
    for s in ("_system", "default", "acme"):
        await km.ensure_scope(s)
    before = {s: km.data_key(s) for s in ("_system", "default", "acme")}
    audit = []

    async def _a(action, detail):
        audit.append(action)

    tr.rotate("agentos")
    res = await km.rotate(by="test", audit=_a)
    assert sorted(res["rotated"]) == ["_system", "acme", "default"]
    assert {s: km.data_key(s) for s in before} == before
    for rec in km._records.values():
        assert [v["state"] for v in rec["versions"]] == ["retired", "active"]
    assert audit[0] == "kms.rotate.start" and audit[-1] == "kms.rotate.complete"
    assert await km.purge_retired(by="test", audit=_a) == 3
    assert all(len(r["versions"]) == 1 for r in km._records.values())


@pytest.mark.asyncio
async def test_rotation_interrupted_mid_run_keeps_old_keys_working_and_next_rotation_completes():
    km, tr, _ = _km_with_fake()
    for s in ("_system", "default", "acme"):
        await km.ensure_scope(s)
    before = {s: km.data_key(s) for s in ("_system", "default", "acme")}
    km.docs.fail_put_after = km.docs.puts + 2  # crash while writing pending versions
    with pytest.raises(RuntimeError):
        await km.rotate(by="test")
    km.docs.fail_put_after = None
    await km.load()
    assert {s: km.data_key(s) for s in before} == before  # active versions untouched; pending ignored
    # KMS down mid-run: the rotation fails closed and nothing is flipped
    tr.down = True
    with pytest.raises(KeyUnavailableError):
        await km.rotate(by="test")
    tr.down = False
    await km.load()
    assert all(sum(v["state"] == "active" for v in r["versions"]) == 1 for r in km._records.values())
    await km.rotate(by="test")
    await km.load()
    assert {s: km.data_key(s) for s in before} == before
    assert all(sum(v["state"] == "pending" for v in r["versions"]) == 0 for r in km._records.values())


@pytest.mark.asyncio
async def test_swapped_keyring_records_do_not_open_under_another_scope():
    km, _tr, _ = _km_with_fake()
    await km.ensure_scope("acme")
    await km.ensure_scope("evil")
    km._records["acme"]["versions"][0]["wrapped"] = km._records["evil"]["versions"][0]["wrapped"]
    km.invalidate()
    with pytest.raises(KeyUnavailableError) as e:
        km.data_key("acme")
    assert e.value.code in ("scope_mismatch", "invalid_ciphertext")


def test_scope_key_handle_never_exports_or_reprs_key_material():
    from agentos.security.vault import MasterKey

    mk = MasterKey(os.urandom(32))
    km = KeyManager(MemDocs(), LocalProvider(mk), local=mk)
    h = km.handle("default")
    assert h.key == mk.key
    with pytest.raises(KeyUnavailableError):
        h.to_b64()
    assert mk.key.hex() not in repr(h) and base64.b64encode(mk.key).decode() not in repr(h)


# ------------------------------------------------------------- instance: startup, migration, backup (MOCK/moto)
@pytest.mark.asyncio
async def test_migration_round_trip_local_aws_local_keeps_vaults_and_audit_chains(inst, aws, monkeypatch):
    from agentos.security.kms.ops import migrate_instance

    await _seed(inst.project)
    v0 = await _verify(inst.project)
    assert v0["workspaces"]["default"]["vault_entries"] == 1 and v0["workspaces"]["acme"]["audit"] == "ok"
    keyring = Path(inst.project) / ".agentos" / "state" / "keyring.json"
    assert not keyring.exists()  # local mode, adopted keys: today's layout

    dry = await migrate_instance(project_path=inst.project, to="aws", key_id=aws.key_id, by="test", dry_run=True)
    assert dry["dry_run"] and {r["scope"] for r in dry["plan"]} >= {"_system", "default", "acme"}
    assert not keyring.exists()  # dry run wrote nothing

    bdir = inst.root_dir / "backups"
    res = await migrate_instance(project_path=inst.project, to="aws", key_id=aws.key_id, by="test",
                                 backup_dir=str(bdir), passphrase="correct horse battery staple")
    assert len(res["backups"]) == 2 and all(Path(b).exists() for b in res["backups"])
    assert keyring.exists() and res["local_key_removed"] is False

    monkeypatch.setenv("AGENTOS_KMS_PROVIDER", "aws")
    monkeypatch.setenv("AGENTOS_KMS_KEY_ID", aws.key_id)
    from agentos.security.kms.manager import key_manager_from_env
    from agentos.security.kms.ops import open_root

    st, root = await open_root(inst.project)
    try:  # the plaintext local key is still there: KMS mode refuses to start without the explicit fallback
        with pytest.raises(KeyUnavailableError) as e:
            key_manager_from_env(root.system, create_local=False)
        assert "plaintext_local_key_present" in e.value.code
    finally:
        await st.close()
    monkeypatch.setenv("AGENTOS_KMS_FALLBACK_LOCAL", "1")
    v1 = await _verify(inst.project)
    assert v1["workspaces"] == v0["workspaces"] or all(
        v1["workspaces"][w]["vault_entries"] == v0["workspaces"][w]["vault_entries"] for w in v0["workspaces"])

    back = await migrate_instance(project_path=inst.project, to="local", key_id=None, by="test")
    assert back["to"] == "local"
    import json

    assert json.loads(keyring.read_text(encoding="utf-8")).get("docs") == {}  # exact round trip: no records left
    for k in ("AGENTOS_KMS_PROVIDER", "AGENTOS_KMS_KEY_ID", "AGENTOS_KMS_FALLBACK_LOCAL"):
        monkeypatch.delenv(k)
    v2 = await _verify(inst.project)
    assert v2["workspaces"]["default"]["vault_entries"] == 1 and v2["system_audit"] == "ok"


@pytest.mark.asyncio
async def test_migration_with_local_key_removal_then_kms_only_start_backup_restore_and_canary_scan(
        inst, aws, monkeypatch):
    from agentos.storage.backup import create_backup, restore_backup
    from agentos.security.kms.manager import key_manager_from_env
    from agentos.security.kms.ops import migrate_instance, open_root

    await _seed(inst.project)
    mk_file = inst.home / "master.key"
    assert mk_file.exists()
    res = await migrate_instance(project_path=inst.project, to="aws", key_id=aws.key_id, by="test",
                                 backup_dir=str(inst.root_dir / "pre"), passphrase="pass phrase 6.6a",
                                 remove_local_key=True)
    assert res["local_key_removed"] and not mk_file.exists()
    monkeypatch.setenv("AGENTOS_KMS_PROVIDER", "aws")
    monkeypatch.setenv("AGENTOS_KMS_KEY_ID", aws.key_id)
    v = await _verify(inst.project)
    assert v["workspaces"]["acme"]["vault_entries"] == 1 and not mk_file.exists()  # KMS mode never creates one

    # collect every data key (to scan for them) and take a KMS-mode backup
    st, root = await open_root(inst.project)
    try:
        km = key_manager_from_env(root.system, create_local=False)
        dks = [km.data_key(s) for s in ("_system", "default", "acme")]
        with pytest.raises(Exception, match="refused in KMS mode"):
            await create_backup(storage=root.storage("default"), out_path=str(inst.root_dir / "x.agentos-backup"),
                                include_master_key=True, passphrase="p")
        out = inst.root_dir / "kms.agentos-backup"
        await create_backup(storage=root.storage("acme"), out_path=str(out))
    finally:
        await st.close()
    import tarfile

    with tarfile.open(out) as tf:
        names = tf.getnames()
    assert any(n.endswith("keyring/keyring.json") for n in names)
    assert not any("master_key" in n for n in names)

    needles = [CANARY.encode()] + [n for dk in dks for n in (dk, dk.hex().encode(), base64.b64encode(dk))]
    hits = _scan(inst.root_dir, needles)
    # the pre-migration backup is passphrase-encrypted (AES-GCM): no plaintext there either
    assert hits == [], hits

    # restore into a fresh project (same KMS key): verifies with the archive's keyring, vault + audit check pass
    fresh = inst.root_dir / "fresh"
    fresh.mkdir()
    (fresh / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    r = await restore_backup(archive_path=str(out), project_path=str(fresh), workspace_id="acme", force=True)
    assert r is not None
    assert (fresh / ".agentos" / "state" / "keyring.json").exists()

    # KMS down: the key manager fails closed (no local key exists to fall back to)
    aws.client.disable_key(KeyId=aws.key_id)
    st, root = await open_root(inst.project)
    try:
        with pytest.raises(KeyUnavailableError) as e:
            key_manager_from_env(root.system, create_local=False)
        assert e.value.code in ("disabled", "access_denied")
    finally:
        await st.close()


@pytest.mark.asyncio
async def test_kms_mode_startup_wrong_key_id_refused_and_no_data_key_for_unknown_scope(inst, aws, monkeypatch):
    from agentos.security.kms.manager import key_manager_from_env
    from agentos.security.kms.ops import migrate_instance, open_root

    await _seed(inst.project)
    await migrate_instance(project_path=inst.project, to="aws", key_id=aws.key_id, by="test",
                           backup_dir=str(inst.root_dir / "pre"), passphrase="pp", remove_local_key=True)
    monkeypatch.setenv("AGENTOS_KMS_PROVIDER", "aws")
    monkeypatch.setenv("AGENTOS_KMS_KEY_ID", "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-0000000000ff")
    st, root = await open_root(inst.project)
    try:
        with pytest.raises(KeyUnavailableError) as e:  # wrong key id: start-up refused
            key_manager_from_env(root.system, create_local=False)
        assert e.value.code in ("not_found", "access_denied")
        monkeypatch.setenv("AGENTOS_KMS_KEY_ID", aws.key_id2)  # a real key that did not wrap these data keys
        km = key_manager_from_env(root.system, create_local=False)  # health passes; old versions name key 1
        with pytest.raises(KeyUnavailableError) as e:
            km.data_key("brand-new")
        assert e.value.code == "no_data_key"
    finally:
        await st.close()


def test_server_kms_mode_wrong_key_refuses_start_and_kms_down_answers_503(inst, aws, monkeypatch):
    import asyncio

    from fastapi.testclient import TestClient

    from agentos.security.kms.ops import migrate_instance
    from agentos_server.app import create_app

    asyncio.run(_seed(inst.project))
    asyncio.run(migrate_instance(project_path=inst.project, to="aws", key_id=aws.key_id, by="test",
                                 backup_dir=str(inst.root_dir / "pre"), passphrase="pp", remove_local_key=True))
    monkeypatch.setenv("AGENTOS_KMS_PROVIDER", "aws")
    monkeypatch.setenv("AGENTOS_KMS_KEY_ID", "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-0000000000ee")
    monkeypatch.setenv("AGENTOS_API_TOKEN", "kms-test-token-6-6a")
    with pytest.raises(RuntimeError, match="Key manager"):
        create_app(project_path=inst.project)
    monkeypatch.setenv("AGENTOS_KMS_KEY_ID", aws.key_id)
    monkeypatch.setenv("AGENTOS_KMS_CACHE_TTL_S", "30")
    app = create_app(project_path=inst.project)
    h = {"Authorization": "Bearer kms-test-token-6-6a", "Host": "localhost"}
    with TestClient(app, base_url="http://localhost") as c:
        r = c.get("/api/v2/vault/keys", headers=h)
        assert r.status_code == 200, r.text
        assert "canary" in r.text and CANARY not in r.text
        aws.client.disable_key(KeyId=aws.key_id)
        app.state.keys.invalidate()  # as if the TTL expired
        assert c.get("/api/v2/vault/keys", headers=h).status_code == 200  # metadata only: no key needed
        r = c.post("/api/v2/vault/keys", headers=h, json={"name": "second", "secret": CANARY})  # needs the key
        # fail closed: the audit entry is written first and needs the key, so the action is refused before it runs
        assert r.status_code == 503 and r.json()["detail"] in (
            "Key manager unavailable", "Audit log unavailable: the action was not applied")
        names = [k["name"] for k in c.get("/api/v2/vault/keys", headers=h).json()]
        assert "second" not in names
        assert aws.key_id not in r.text


def test_cli_kms_status_local_mode_prints_no_key_material_and_migrate_to_same_key_is_refused(inst):
    import asyncio
    import json

    from typer.testing import CliRunner

    from agentos.cli.main import app as cli

    asyncio.run(_seed(inst.project))
    runner = CliRunner()
    r = runner.invoke(cli, ["kms", "status", "--project", inst.project])
    assert r.exit_code == 0, r.output
    st = json.loads(r.output)
    assert st["mode"] == "local" and st["provider"] == "local" and st["health"] == "ok" and st["scopes"] == []
    mk = (inst.home / "master.key").read_text(encoding="ascii").strip()
    assert mk not in r.output and base64.b64decode(mk).hex() not in r.output
    r = runner.invoke(cli, ["kms", "migrate", "--to", "local", "--project", inst.project])
    assert r.exit_code == 1 and "same key" in r.output
    r = runner.invoke(cli, ["kms", "migrate", "--to", "nope", "--key-id", "x", "--project", inst.project, "--dry-run"])
    assert r.exit_code == 1 and "unknown provider" in r.output


def _repack(src: Path, dst: Path, name_suffix: str, mutate) -> None:
    import io
    import tarfile

    gz = src.read_bytes()[:2] == b"\x1f\x8b"
    with tarfile.open(src) as tin, tarfile.open(dst, "w:gz" if gz else "w") as tout:
        for m in tin.getmembers():
            data = tin.extractfile(m).read() if m.isfile() else None
            if data is not None and m.name.endswith(name_suffix):
                data = mutate(data)
                m.size = len(data)
            tout.addfile(m, io.BytesIO(data) if data is not None else None)


@pytest.mark.asyncio
async def test_backup_with_tampered_keyring_is_refused_and_logs_never_hold_data_keys(inst, aws, monkeypatch, caplog):
    import json
    import logging

    from agentos.storage.backup import BackupError, create_backup, restore_backup
    from agentos.security.kms.manager import key_manager_from_env
    from agentos.security.kms.ops import migrate_instance, open_root

    caplog.set_level(logging.DEBUG)
    await _seed(inst.project)
    await migrate_instance(project_path=inst.project, to="aws", key_id=aws.key_id, by="test",
                           backup_dir=str(inst.root_dir / "pre"), passphrase="pp", remove_local_key=True)
    monkeypatch.setenv("AGENTOS_KMS_PROVIDER", "aws")
    monkeypatch.setenv("AGENTOS_KMS_KEY_ID", aws.key_id)
    st, root = await open_root(inst.project)
    try:
        km = key_manager_from_env(root.system, create_local=False)
        dks = [km.data_key(s) for s in ("_system", "default", "acme")]
        out = inst.root_dir / "acme.agentos-backup"
        await create_backup(storage=root.storage("acme"), out_path=str(out))
    finally:
        await st.close()

    def swap(data: bytes) -> bytes:  # attacker swaps acme's wrapped key for default's inside the archive
        recs = json.loads(data)
        by = {r["id"]: r for r in recs}
        if "default" in by:
            by["acme"]["versions"] = by["default"]["versions"]
        else:
            by["acme"]["versions"][-1]["wrapped"] = base64.b64encode(b"x" * 64).decode()
        return json.dumps(recs, sort_keys=True).encode()

    bad = inst.root_dir / "tampered.agentos-backup"
    _repack(out, bad, "keyring/keyring.json", swap)
    fresh = inst.root_dir / "fresh"
    fresh.mkdir()
    (fresh / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    with pytest.raises(BackupError):
        await restore_backup(archive_path=str(bad), project_path=str(fresh), workspace_id="acme", force=True)
    assert not (fresh / ".agentos" / "state" / "keyring.json").exists()  # nothing merged from a refused archive

    logs = "\n".join(r.getMessage() for r in caplog.records)
    for dk in dks:
        assert dk.hex() not in logs and base64.b64encode(dk).decode() not in logs
