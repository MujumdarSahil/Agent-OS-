"""5.5 backup and restore tests (MOCK, file mode round-trip, encryption, tampering, traversal)."""

from __future__ import annotations

import asyncio
import io
import json
import tarfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentos.audit import AuditLog, audit_anchor_for, audit_store_for
from agentos.backup import (
    BackupCryptoError,
    BackupIntegrityError,
    BackupTraversalError,
    NonEmptyTargetError,
    archive as backup_archive,
    create_backup,
    restore_backup,
)
from agentos.cli.main import app
from agentos.security.vault import MasterKey, Vault
from agentos.storage import open_storage
from agentos.storage.models import AgentRecord

runner = CliRunner()


def _iso_env(monkeypatch, home: Path):
    monkeypatch.setenv("AGENTOS_VAULT_PATH", str(home / "vault.json"))
    monkeypatch.setenv("AGENTOS_MASTER_KEY_FILE", str(home / "master.key"))
    monkeypatch.setenv("AGENTOS_API_TOKEN_FILE", str(home / "api.token"))
    monkeypatch.setenv("AGENTOS_DATA_DIR", str(home / "data"))
    monkeypatch.delenv("AGENTOS_MASTER_KEY", raising=False)
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")


def test_backup_restore_round_trip_file_mode_and_no_secret_in_output(tmp_path, monkeypatch):
    home = tmp_path / "home1"
    home.mkdir()
    _iso_env(monkeypatch, home)

    proj = tmp_path / "src_proj"
    assert runner.invoke(app, ["init", str(proj), "--no-admin"]).exit_code == 0

    secret_val = "sk-backup-roundtrip-secret-value-xyz"

    async def _seed():
        s = await open_storage(str(proj), backend="file", vault_path=str(home / "vault.json"))
        try:
            mk = MasterKey.load(path=home / "master.key", create=False)
            vault = Vault(s.credentials, mk)
            await vault.put("OPENAI_API_KEY", secret_val, provider="openai")
            await s.agents.put(AgentRecord(name="helper", role="Helper", goal="Assist", backstory="Kind"))
            log = AuditLog(audit_store_for(s), mk.key, anchor=audit_anchor_for(s))
            await log.record("agent.create", "agent", "helper", actor="alice", source="cli")
        finally:
            await s.close()

    asyncio.run(_seed())

    out_tar = tmp_path / "backup.tar.gz"
    res = runner.invoke(app, ["backup", "--project", str(proj), "--out", str(out_tar)])
    assert res.exit_code == 0, res.output
    assert "master key is NOT included" in res.output
    assert secret_val not in res.output
    assert (home / "master.key").read_text(encoding="ascii").strip() not in res.output

    with tarfile.open(out_tar, "r:gz") as tf:
        names = tf.getnames()
        assert not any("master.key" in n for n in names)
        assert "vault/vault.json" in names
        assert "project/.agentos/audit/audit.jsonl" in names
        assert "project/.agentos/state/audit_anchor.json" in names

    # Restore into a brand-new project dir + new vault path, keeping original master key
    home2 = tmp_path / "home2"
    home2.mkdir()
    monkeypatch.setenv("AGENTOS_VAULT_PATH", str(home2 / "vault.json"))
    dst = tmp_path / "dst_proj"
    dst.mkdir()

    res_restore = runner.invoke(app, ["restore", str(out_tar), "--project", str(dst)])
    assert res_restore.exit_code == 0, res_restore.output
    assert "Audit verification:     ok" in res_restore.output
    assert secret_val not in res_restore.output

    async def _verify():
        s2 = await open_storage(str(dst), backend="file", vault_path=str(home2 / "vault.json"))
        try:
            mk2 = MasterKey.load(path=home / "master.key", create=False)
            v2 = Vault(s2.credentials, mk2)
            assert await v2.reveal("OPENAI_API_KEY") == secret_val
            assert (await s2.agents.get("helper")) is not None
            av = await AuditLog(audit_store_for(s2), mk2.key, anchor=audit_anchor_for(s2)).verify()
            assert av["status"] == "ok" and av["entries_checked"] >= 1
        finally:
            await s2.close()

    asyncio.run(_verify())


def test_restore_refuses_non_empty_unless_force(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    _iso_env(monkeypatch, home)

    proj = tmp_path / "proj"
    assert runner.invoke(app, ["init", str(proj), "--no-admin"]).exit_code == 0
    out_tar = tmp_path / "b.tar.gz"
    asyncio.run(create_backup(project_path=str(proj), out_path=str(out_tar)))

    non_empty = tmp_path / "existing"
    non_empty.mkdir()
    (non_empty / "keep.txt").write_text("do not overwrite", encoding="utf-8")

    with pytest.raises(NonEmptyTargetError):
        asyncio.run(restore_backup(archive_path=str(out_tar), project_path=str(non_empty), force=False))
    assert (non_empty / "keep.txt").exists()

    res = asyncio.run(restore_backup(
        archive_path=str(out_tar),
        project_path=str(non_empty),
        vault_path=str(tmp_path / "v2.json"),
        force=True,
    ))
    assert res.backend == "file"
    assert (non_empty / "agentos.config.yaml").is_file()


def test_encrypted_backup_with_master_key_passphrase_and_tamper_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_archive, "SCRYPT_N", 2**12)
    home = tmp_path / "home"
    home.mkdir()
    _iso_env(monkeypatch, home)

    proj = tmp_path / "proj"
    assert runner.invoke(app, ["init", str(proj), "--no-admin"]).exit_code == 0

    async def _seed():
        s = await open_storage(str(proj), backend="file", vault_path=str(home / "vault.json"))
        try:
            mk = MasterKey.load(path=home / "master.key", create=False)
            await Vault(s.credentials, mk).put("GROQ_API_KEY", "gsk-secret-enc-test", provider="groq")
            await AuditLog(audit_store_for(s), mk.key, anchor=audit_anchor_for(s)).record(
                "secret.put", "secret", "GROQ_API_KEY", actor="alice", source="cli"
            )
        finally:
            await s.close()

    asyncio.run(_seed())

    enc_file = tmp_path / "backup.enc"
    passphrase = "CorrectHorseBattery!99"
    res = runner.invoke(
        app,
        ["backup", "--project", str(proj), "--out", str(enc_file), "--include-master-key", "--passphrase-stdin"],
        input=passphrase + "\n",
    )
    assert res.exit_code == 0, res.output
    assert passphrase not in res.output
    assert "gsk-secret-enc-test" not in res.output
    assert enc_file.read_bytes().startswith(b"AGOSBKP1\n")

    # Wrong passphrase refused
    home2 = tmp_path / "home2"
    home2.mkdir()
    _iso_env(monkeypatch, home2)
    dst = tmp_path / "dst"
    dst.mkdir()
    bad = runner.invoke(
        app,
        ["restore", str(enc_file), "--project", str(dst), "--passphrase-stdin"],
        input="wrong-passphrase\n",
    )
    assert bad.exit_code != 0
    assert not any(dst.iterdir())
    assert not (home2 / "master.key").exists()

    # Tampered ciphertext refused
    tampered = tmp_path / "tampered.enc"
    raw = bytearray(enc_file.read_bytes())
    raw[-5] ^= 0xFF
    tampered.write_bytes(bytes(raw))
    with pytest.raises(BackupCryptoError):
        asyncio.run(restore_backup(archive_path=str(tampered), project_path=str(dst), passphrase=passphrase))
    assert not any(dst.iterdir())

    # Correct passphrase restores master key, vault, and audit chain
    good = runner.invoke(
        app,
        ["restore", str(enc_file), "--project", str(dst), "--passphrase-stdin"],
        input=passphrase + "\n",
    )
    assert good.exit_code == 0, good.output
    assert "Master key restored:    yes" in good.output
    assert "Audit verification:     ok" in good.output
    assert passphrase not in good.output
    assert "gsk-secret-enc-test" not in good.output

    async def _verify():
        s2 = await open_storage(str(dst), backend="file", vault_path=str(home2 / "vault.json"))
        try:
            mk2 = MasterKey.load(path=home2 / "master.key", create=False)
            assert await Vault(s2.credentials, mk2).reveal("GROQ_API_KEY") == "gsk-secret-enc-test"
        finally:
            await s2.close()

    asyncio.run(_verify())


@pytest.mark.asyncio
async def test_tampered_plain_archive_and_path_traversal_refused(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    _iso_env(monkeypatch, home)

    # 1. Tampered plain tar.gz (sha256 mismatch)
    tampered_tar = tmp_path / "tampered.tar.gz"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        manifest = {
            "format_version": 1,
            "backend": "file",
            "schema_version": 2,
            "includes_master_key": False,
            "files": {"project/a.txt": {"sha256": "0" * 64, "size": 5}},
        }
        mb = json.dumps(manifest).encode()
        mi = tarfile.TarInfo("manifest.json")
        mi.size = len(mb)
        tf.addfile(mi, io.BytesIO(mb))
        fi = tarfile.TarInfo("project/a.txt")
        fi.size = 5
        tf.addfile(fi, io.BytesIO(b"hello"))
    tampered_tar.write_bytes(buf.getvalue())

    dst = tmp_path / "dst"
    dst.mkdir()
    with pytest.raises(BackupIntegrityError, match="Checksum mismatch"):
        await restore_backup(archive_path=str(tampered_tar), project_path=str(dst))
    assert not any(dst.iterdir())

    # 2. Path traversal entry refused before touching target
    trav_tar = tmp_path / "trav.tar.gz"
    buf2 = io.BytesIO()
    with tarfile.open(fileobj=buf2, mode="w:gz") as tf:
        fi = tarfile.TarInfo("project/../../escaped.txt")
        fi.size = 4
        tf.addfile(fi, io.BytesIO(b"evil"))
    trav_tar.write_bytes(buf2.getvalue())

    with pytest.raises(BackupTraversalError, match="traversal"):
        await restore_backup(archive_path=str(trav_tar), project_path=str(dst))
    assert not (tmp_path / "escaped.txt").exists()
    assert not any(dst.iterdir())
