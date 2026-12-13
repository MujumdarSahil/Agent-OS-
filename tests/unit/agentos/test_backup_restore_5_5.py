"""5.5 backup and restore tests (MOCK, file mode round-trip, encryption, tampering, traversal)."""

from __future__ import annotations

import asyncio
import io
import json
import tarfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentos.governance.audit import AuditLog, audit_anchor_for, audit_store_for
from agentos.storage.backup import (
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
    with pytest.raises(NonEmptyTargetError, match="non-AgentOS"):
        asyncio.run(restore_backup(archive_path=str(out_tar), project_path=str(non_empty), force=True))
    assert (non_empty / "keep.txt").exists()

    # Once it is an AgentOS project, --force succeeds and preserves old contents in a sibling pre-restore dir
    (non_empty / ".agentos").mkdir()
    res = asyncio.run(restore_backup(
        archive_path=str(out_tar),
        project_path=str(non_empty),
        vault_path=str(tmp_path / "v2.json"),
        force=True,
    ))
    assert res.backend == "file"
    assert res.pre_restore_dir is not None
    assert (Path(res.pre_restore_dir) / "keep.txt").read_text(encoding="utf-8") == "do not overwrite"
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


def test_backup_allowlist_excludes_secrets_env_git_venv(tmp_path, monkeypatch):
    import gzip

    home = tmp_path / "home"
    home.mkdir()
    _iso_env(monkeypatch, home)

    proj = tmp_path / "proj"
    assert runner.invoke(app, ["init", str(proj), "--no-admin"]).exit_code == 0

    canary_env = "sk-canary-env-never-backup-12345"
    canary_local = "gsk-canary-local-never-backup-999"
    canary_inner = "sk-canary-inside-agents-67890"
    (proj / ".env").write_text(f"OPENAI_API_KEY={canary_env}\n", encoding="utf-8")
    (proj / ".env.local").write_text(f"GROQ_API_KEY={canary_local}\n", encoding="utf-8")
    (proj / ".git").mkdir()
    (proj / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    (proj / "venv").mkdir()
    (proj / "venv" / "pyvenv.cfg").write_text("home = C:/Python\n", encoding="utf-8")
    (proj / "node_modules" / "pkg").mkdir(parents=True)
    (proj / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
    (proj / "notes.txt").write_text("unrelated user note\n", encoding="utf-8")
    (proj / "agents").mkdir(exist_ok=True)
    (proj / "agents" / "helper.yaml").write_text("name: helper\n", encoding="utf-8")
    (proj / "agents" / "leaked.txt").write_text(f"OPENAI_API_KEY={canary_inner}\n", encoding="utf-8")
    (proj / "agents" / "secret.key").write_text("private-key-material\n", encoding="utf-8")

    out_tar = tmp_path / "safe_backup.tar.gz"
    res = runner.invoke(app, ["backup", "--project", str(proj), "--out", str(out_tar)])
    assert res.exit_code == 0, res.output
    collapsed = " ".join(res.output.split())
    assert "skipped" in collapsed.lower()
    assert "agents/leaked.txt" in collapsed
    assert "agents/secret.key" in collapsed
    assert "your .env was NOT backed up (it holds plaintext keys); back it up separately" in collapsed
    for canary in (canary_env, canary_local, canary_inner):
        assert canary not in res.output

    decompressed_tar = gzip.decompress(out_tar.read_bytes())
    for canary in (canary_env, canary_local, canary_inner):
        assert canary.encode("utf-8") not in decompressed_tar

    with tarfile.open(out_tar, "r:gz") as tf:
        names = set(tf.getnames())
        assert "manifest.json" in names
        assert "project/agentos.config.yaml" in names
        assert "project/agents/helper.yaml" in names
        for forbidden in (".env", ".env.local", ".git", "venv", "node_modules", "notes.txt", "leaked.txt", "secret.key"):
            assert not any(forbidden in n for n in names), f"Forbidden entry backed up: {forbidden} in {names}"
        inspected_manifest = False
        for member in tf.getmembers():
            if member.isfile():
                data = tf.extractfile(member).read()
                if member.name == "manifest.json":
                    inspected_manifest = True
                for canary in (canary_env, canary_local, canary_inner):
                    assert canary.encode("utf-8") not in data
        assert inspected_manifest


def _make_signed_backup(tmp_path, monkeypatch, name: str = "src"):
    home = tmp_path / f"{name}_home"
    home.mkdir()
    _iso_env(monkeypatch, home)
    proj = tmp_path / f"{name}_proj"
    assert runner.invoke(app, ["init", str(proj), "--no-admin"]).exit_code == 0
    (proj / "agents").mkdir(exist_ok=True)
    (proj / "agents" / "new_agent.yaml").write_text("name: new_agent\n", encoding="utf-8")
    out_tar = tmp_path / f"{name}.tar.gz"
    assert runner.invoke(app, ["backup", "--project", str(proj), "--out", str(out_tar)]).exit_code == 0
    return home, proj, out_tar


def test_restore_force_refuses_non_agentos_dir(tmp_path, monkeypatch):
    _, _, out_tar = _make_signed_backup(tmp_path, monkeypatch, "src_nonproj")

    non_proj = tmp_path / "user_repo"
    (non_proj / ".git").mkdir(parents=True)
    (non_proj / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (non_proj / "src").mkdir()
    (non_proj / "src" / "main.py").write_text("print('keep me')\n", encoding="utf-8")
    (non_proj / "notes.txt").write_text("important notes\n", encoding="utf-8")

    refused = runner.invoke(app, ["restore", str(out_tar), "--project", str(non_proj), "--force"])
    assert refused.exit_code != 0
    assert (non_proj / ".git" / "HEAD").read_text(encoding="utf-8") == "ref: refs/heads/main\n"
    assert (non_proj / "src" / "main.py").read_text(encoding="utf-8") == "print('keep me')\n"
    assert (non_proj / "notes.txt").read_text(encoding="utf-8") == "important notes\n"
    assert not list(tmp_path.glob("user_repo.pre-restore-*"))


def test_restore_force_project_creates_pre_restore_and_warns_non_agentos(tmp_path, monkeypatch):
    _, _, out_tar = _make_signed_backup(tmp_path, monkeypatch, "src_pre")

    existing_proj = tmp_path / "existing_proj"
    assert runner.invoke(app, ["init", str(existing_proj), "--no-admin"]).exit_code == 0
    (existing_proj / "agents").mkdir(exist_ok=True)
    (existing_proj / "agents" / "old_marker.yaml").write_text("old: true\n", encoding="utf-8")
    (existing_proj / ".env").write_text("KEEP_LOCAL=1\n", encoding="utf-8")
    (existing_proj / ".git").mkdir()
    (existing_proj / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (existing_proj / "venv").mkdir()
    (existing_proj / "venv" / "pyvenv.cfg").write_text("home = /usr\n", encoding="utf-8")

    ok = runner.invoke(app, ["restore", str(out_tar), "--project", str(existing_proj), "--force"])
    assert ok.exit_code == 0, ok.output
    no_ws = "".join(ok.output.split())
    assert "pre-restore-" in no_ws
    for non_aos in (".env", ".git", "venv"):
        assert non_aos in no_ws

    pre_dirs = list(tmp_path.glob("existing_proj.pre-restore-*"))
    assert len(pre_dirs) == 1
    # 5.1 Part 0: the CLI prints paths with soft_wrap, so the full path sits on ONE output line even on the default
    # 80-column CliRunner console (Rich used to split long tmp paths, which broke this test on CI)
    assert any(str(pre_dirs[0]) in line for line in ok.output.splitlines()), ok.output
    assert (pre_dirs[0] / "agents" / "old_marker.yaml").read_text(encoding="utf-8") == "old: true\n"
    assert (pre_dirs[0] / ".env").read_text(encoding="utf-8") == "KEEP_LOCAL=1\n"
    assert (pre_dirs[0] / ".git" / "HEAD").read_text(encoding="utf-8") == "ref: refs/heads/main\n"
    assert (pre_dirs[0] / "venv" / "pyvenv.cfg").read_text(encoding="utf-8") == "home = /usr\n"
    assert (existing_proj / "agents" / "new_agent.yaml").is_file()


def test_manifest_hmac_edited_file_recomputed_checksum_refused(tmp_path, monkeypatch):
    import hashlib

    _, _, out_tar = _make_signed_backup(tmp_path, monkeypatch, "src_edit")
    with tarfile.open(out_tar, "r:gz") as tf:
        manifest = json.loads(tf.extractfile("manifest.json").read().decode("utf-8"))
        assert "manifest_hmac" in manifest

    edited_tar = tmp_path / "edited_rehashed.tar.gz"
    new_cfg = b"preferred_tags:\n  - hacked\n"
    buf = io.BytesIO()
    with tarfile.open(out_tar, "r:gz") as src_tf, tarfile.open(fileobj=buf, mode="w:gz") as dst_tf:
        manifest["files"]["project/agentos.config.yaml"] = {
            "sha256": hashlib.sha256(new_cfg).hexdigest(),
            "size": len(new_cfg),
        }
        mb = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        mi = tarfile.TarInfo("manifest.json")
        mi.size = len(mb)
        dst_tf.addfile(mi, io.BytesIO(mb))
        for m in src_tf.getmembers():
            if m.name == "manifest.json":
                continue
            payload = new_cfg if m.name == "project/agentos.config.yaml" else src_tf.extractfile(m).read()
            ti = tarfile.TarInfo(m.name)
            ti.size = len(payload)
            dst_tf.addfile(ti, io.BytesIO(payload))
    edited_tar.write_bytes(buf.getvalue())

    dst = tmp_path / "dst_edited"
    dst.mkdir()
    res_tamper = runner.invoke(app, ["restore", str(edited_tar), "--project", str(dst)])
    assert res_tamper.exit_code != 0
    assert not any(dst.iterdir())


def test_manifest_hmac_wrong_key_refused(tmp_path, monkeypatch):
    _, _, out_tar = _make_signed_backup(tmp_path, monkeypatch, "src_wrongkey")

    wrong_home = tmp_path / "wrong_home"
    wrong_home.mkdir()
    MasterKey.load(path=wrong_home / "master.key", create=True)
    monkeypatch.setenv("AGENTOS_MASTER_KEY_FILE", str(wrong_home / "master.key"))
    monkeypatch.setenv("AGENTOS_VAULT_PATH", str(wrong_home / "vault.json"))

    dst = tmp_path / "dst_wrongkey"
    dst.mkdir()
    res_wrong = runner.invoke(app, ["restore", str(out_tar), "--project", str(dst)])
    assert res_wrong.exit_code != 0
    assert not any(dst.iterdir())


def test_manifest_hmac_correct_key_ok_and_allow_unverified(tmp_path, monkeypatch):
    home, _, out_tar = _make_signed_backup(tmp_path, monkeypatch, "src_ok")

    # Missing master key refused without --allow-unverified, permitted with warning if --allow-unverified
    missing_home = tmp_path / "missing_home"
    missing_home.mkdir()
    monkeypatch.setenv("AGENTOS_MASTER_KEY_FILE", str(missing_home / "nonexistent.key"))
    monkeypatch.setenv("AGENTOS_VAULT_PATH", str(missing_home / "vault.json"))
    dst3 = tmp_path / "dst_nokey"
    dst3.mkdir()
    assert runner.invoke(app, ["restore", str(out_tar), "--project", str(dst3)]).exit_code != 0
    assert not any(dst3.iterdir())

    res_unverified = runner.invoke(app, ["restore", str(out_tar), "--project", str(dst3), "--allow-unverified"])
    assert res_unverified.exit_code == 0, res_unverified.output
    assert "warning" in res_unverified.output.lower()
    assert (dst3 / "agentos.config.yaml").is_file()

    # Correct master key -> restores cleanly without warnings
    monkeypatch.setenv("AGENTOS_MASTER_KEY_FILE", str(home / "master.key"))
    monkeypatch.setenv("AGENTOS_VAULT_PATH", str(tmp_path / "home_ok" / "vault.json"))
    dst4 = tmp_path / "dst_ok"
    dst4.mkdir()
    res_ok = runner.invoke(app, ["restore", str(out_tar), "--project", str(dst4)])
    assert res_ok.exit_code == 0, res_ok.output
    assert (dst4 / "agents" / "new_agent.yaml").is_file()


def test_restore_rejects_extra_unlisted_archive_entry(tmp_path, monkeypatch):
    _, _, out_tar = _make_signed_backup(tmp_path, monkeypatch, "src_extra")

    # Inject an extra file NOT listed in the signed manifest.json
    injected_tar = tmp_path / "injected.tar.gz"
    extra_bytes = b"unexpected-injected-payload"
    buf = io.BytesIO()
    with tarfile.open(out_tar, "r:gz") as src_tf, tarfile.open(fileobj=buf, mode="w:gz") as dst_tf:
        for m in src_tf.getmembers():
            payload = src_tf.extractfile(m).read()
            ti = tarfile.TarInfo(m.name)
            ti.size = len(payload)
            dst_tf.addfile(ti, io.BytesIO(payload))
        ei = tarfile.TarInfo("project/injected.txt")
        ei.size = len(extra_bytes)
        dst_tf.addfile(ei, io.BytesIO(extra_bytes))
    injected_tar.write_bytes(buf.getvalue())

    dst = tmp_path / "dst_injected"
    dst.mkdir()
    res = runner.invoke(app, ["restore", str(injected_tar), "--project", str(dst)])
    assert res.exit_code != 0
    assert not any(dst.iterdir())
    assert not (dst / "injected.txt").exists()


def test_restore_atomic_rollback_on_audit_failure(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    _iso_env(monkeypatch, home)

    proj = tmp_path / "src_proj"
    assert runner.invoke(app, ["init", str(proj), "--no-admin"]).exit_code == 0

    async def _seed_and_corrupt():
        s = await open_storage(str(proj), backend="file", vault_path=str(home / "vault.json"))
        try:
            mk = MasterKey.load(path=home / "master.key", create=False)
            await Vault(s.credentials, mk).put("OPENAI_API_KEY", "sk-atomic-source-secret", provider="openai")
            log = AuditLog(audit_store_for(s), mk.key, anchor=audit_anchor_for(s))
            await log.record("agent.create", "agent", "a1", actor="alice", source="cli")
        finally:
            await s.close()
        audit_file = proj / ".agentos" / "audit" / "audit.jsonl"
        lines = audit_file.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[0])
        entry["actor"] = "tampered-actor"
        audit_file.write_text(json.dumps(entry) + "\n", encoding="utf-8")

    asyncio.run(_seed_and_corrupt())

    bad_tar = tmp_path / "bad_audit.tar.gz"
    assert runner.invoke(app, ["backup", "--project", str(proj), "--out", str(bad_tar)]).exit_code == 0

    # Prepare an existing target project + vault to confirm byte-identical rollback
    dst_parent = tmp_path / "target_root"
    dst_parent.mkdir()
    dst = dst_parent / "dst_proj"
    dst_vault = home / "dst_vault.json"
    monkeypatch.setenv("AGENTOS_VAULT_PATH", str(dst_vault))
    assert runner.invoke(app, ["init", str(dst), "--no-admin"]).exit_code == 0
    (dst / "agentos.config.yaml").write_text("existing: preserve_me\n", encoding="utf-8")
    async def _seed_dst():
        s = await open_storage(str(dst), backend="file", vault_path=str(dst_vault))
        try:
            mk = MasterKey.load(path=home / "master.key", create=False)
            await Vault(s.credentials, mk).put("EXISTING_KEY", "existing-value-keep", provider="custom")
        finally:
            await s.close()

    asyncio.run(_seed_dst())

    def _snapshot(root: Path) -> dict[str, bytes]:
        return {
            p.relative_to(root).as_posix(): p.read_bytes()
            for p in sorted(root.rglob("*"))
            if p.is_file()
        }

    before_proj = _snapshot(dst)
    before_vault = dst_vault.read_bytes()
    before_mk = (home / "master.key").read_bytes()

    res = runner.invoke(app, ["restore", str(bad_tar), "--project", str(dst), "--force"])
    assert res.exit_code != 0
    assert _snapshot(dst) == before_proj
    assert dst_vault.read_bytes() == before_vault
    assert (home / "master.key").read_bytes() == before_mk
    assert [p.name for p in dst_parent.iterdir()] == ["dst_proj"]

