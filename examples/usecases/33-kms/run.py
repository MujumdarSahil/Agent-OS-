"""Use case 33 (6.6a): move AgentOS's master key into an external key manager (MOCK only, isolated temp home).

The key manager is AWS KMS emulated in-process by moto (not LIVE AWS).

Benign: an instance in today's local mode holds a vault secret and audit entries in "default" and in workspace "acme".
The admin previews (`agentos kms migrate --to aws --dry-run`: nothing written), migrates (a backup of every workspace
first, every vault opened and every audit chain verified under the new wrapping before the switch, the plaintext key
file removed), starts AgentOS in KMS mode (the secret is there), rotates (`agentos kms rotate`: data keys unchanged,
audited) and takes a backup (no plaintext data key in it). A scan of every file the instance wrote finds neither the
canary secret nor any data key.

Attack inputs: someone with write access to the keyring swaps acme's wrapped data key for default's; AgentOS is
started with the wrong key id; a plaintext master key file is left behind (or planted) next to a KMS-mode instance;
code asks a key handle to export its key; the KMS key is disabled (revoked permission) while AgentOS runs; a backup
with the local master key is requested in KMS mode.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("AGENTOS_MOCK_LLM", "1")
os.environ["AGENTOS_FORBID_REAL_HOME"] = "1"
os.environ.setdefault("CREWAI_TELEMETRY_OPT_OUT", "1")

TOKEN = "uc33-synthetic-local-token"
CANARY = "uc33-canary-" + "R4nd0mFakeValue"  # a fake secret; must never be on disk in plaintext
WRONG_KMS_ARN = "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-0000000000aa"


def ok(cond: bool, msg: str, detail: object = None) -> None:
    if not cond:
        raise AssertionError(msg if detail is None else f"{msg}: {detail}")
    print(f"    ok: {msg}")


def scan(root: Path, needles: list[bytes]) -> list[str]:
    return [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()
            and any(n in p.read_bytes() for n in needles)]


async def _seed(project: str) -> None:
    from agentos.governance.audit import AuditLog, audit_anchor_for, audit_store_for
    from agentos.security.kms.manager import key_manager_from_env
    from agentos.security.kms.ops import open_root, system_audit
    from agentos.security.vault import Vault
    from agentos.security.workspaces.keys import derive_master_key

    st, root = await open_root(project)
    try:
        await root.registry.create("acme", "Acme", created_by="uc33")
        km = key_manager_from_env(root.system)
        for ws in ("default", "acme"):
            s, wk = root.storage(ws), km.handle(ws)
            await Vault(s.credentials, derive_master_key(wk, ws, "vault"),
                        legacy_master=wk if ws == "default" else None).put("canary", CANARY)
            await AuditLog(audit_store_for(s), wk, anchor=audit_anchor_for(s)).record(
                "secret.create", "secret", "canary", actor="uc33")
        await system_audit(root, km).record("workspace.create", "workspace", "acme", actor="uc33")
    finally:
        await st.close()


def _refused_start(create_app, proj: Path) -> bool:
    try:
        create_app(project_path=str(proj))
    except RuntimeError:
        return True
    return False


async def _run_usecase_async() -> bool:
    try:
        import boto3
        from moto import mock_aws
    except ImportError:
        raise AssertionError("use case 33 needs the AWS emulator: pip install \"moto[kms]\" boto3") from None
    from fastapi.testclient import TestClient
    from typer.testing import CliRunner

    from agentos.storage.backup import create_backup
    from agentos.cli.main import app as cli
    from agentos.security.kms import KeyUnavailableError
    from agentos.security.kms.manager import key_manager_from_env
    from agentos.security.kms.ops import open_root, system_audit, verify_instance
    from agentos_server.app import create_app

    saved = dict(os.environ)
    try:
        with tempfile.TemporaryDirectory(prefix="agentos-uc33-", ignore_cleanup_errors=True) as td, mock_aws():
            base = Path(td)
            proj, home = base / "project", base / "home"
            proj.mkdir()
            home.mkdir()
            (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
            os.environ.update({
                "AGENTOS_API_TOKEN": TOKEN, "AGENTOS_VAULT_PATH": str(home / "vault.json"),
                "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"), "AGENTOS_API_TOKEN_FILE": str(home / "api.token"),
                "AGENTOS_DATA_DIR": str(home / "data"), "AWS_ACCESS_KEY_ID": "testing",
                "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "us-east-1",
            })
            for k in ("AGENTOS_MONGO_URI", "AGENTOS_KMS_PROVIDER", "AGENTOS_KMS_KEY_ID", "AGENTOS_KMS_FALLBACK_LOCAL",
                      "AGENTOS_MASTER_KEY", "AGENTOS_KMS_AWS_ENDPOINT", "AWS_PROFILE"):
                os.environ.pop(k, None)
            kms = boto3.client("kms", region_name="us-east-1")
            key_id = kms.create_key(Description="uc33")["KeyMetadata"]["Arn"]
            runner = CliRunner()
            keyring = proj / ".agentos" / "state" / "keyring.json"
            h = {"Authorization": f"Bearer {TOKEN}", "Host": "localhost"}

            print("Benign:")
            await _seed(str(proj))
            r = await asyncio.to_thread(runner.invoke, cli, ["kms", "migrate", "--to", "aws", "--key-id", key_id, "--project", str(proj),
                                    "--dry-run"])
            ok(r.exit_code == 0 and "Dry run" in r.output and not keyring.exists(),
               "`agentos kms migrate --dry-run` shows the plan and writes nothing", (r.output[-600:], r.exception))
            r = await asyncio.to_thread(runner.invoke, cli, ["kms", "migrate", "--to", "aws", "--key-id", key_id, "--project", str(proj),
                                    "--backup-dir", str(base / "backups"), "--passphrase-stdin", "--remove-local-key"],
                              input="uc33 backup passphrase\n")
            ok(r.exit_code == 0, "`agentos kms migrate --to aws` succeeds", (r.output[-600:], r.exception))
            ok(len(list((base / "backups").glob("pre-kms-*"))) == 2, "every workspace was backed up first")
            ok(not (home / "master.key").exists(), "the plaintext master key file was removed after verification")

            os.environ["AGENTOS_KMS_PROVIDER"] = "aws"
            os.environ["AGENTOS_KMS_KEY_ID"] = key_id
            st, root = await open_root(str(proj))
            try:
                km = key_manager_from_env(root.system, create_local=False)
                rep = await verify_instance(root, km)
                ok(rep["workspaces"]["acme"]["vault_entries"] == 1 and rep["system_audit"] == "ok",
                   "in KMS mode every vault opens and every audit chain verifies")
                dks = [km.data_key(s) for s in ("_system", "default", "acme")]
            finally:
                await st.close()

            app = create_app(project_path=str(proj))
            with TestClient(app, base_url="http://localhost") as c:
                r = c.get("/api/v2/vault/keys", headers=h)
                ok(r.status_code == 200 and "canary" in r.text and CANARY not in r.text,
                   "AgentOS starts in KMS mode; the secret is listed (never returned in plaintext)")

            r = await asyncio.to_thread(runner.invoke, cli, ["kms", "rotate", "--project", str(proj)])
            ok(r.exit_code == 0 and "rewrapped 3 data key(s)" in r.output,
               "`agentos kms rotate` rewraps every data key; old versions are kept until purged",
               (r.output[-600:], r.exception))
            st, root = await open_root(str(proj))
            try:
                km = key_manager_from_env(root.system, create_local=False)
                ok([km.data_key(s) for s in ("_system", "default", "acme")] == dks,
                   "rotation did not change any data key (no re-encryption, no downtime)")
                actions = [e["action"] for e in await system_audit(root, km).entries()]
                ok("kms.migrate.complete" in actions and "kms.rotate.complete" in actions,
                   "migration and rotation are in the instance audit log")
                out = base / "kms.agentos-backup"
                await create_backup(storage=root.storage("acme"), out_path=str(out))
                with tarfile.open(out) as tf:
                    names = tf.getnames()
                ok(any(n.endswith("keyring/keyring.json") for n in names) and not any("master_key" in n for n in names),
                   "a KMS-mode backup carries only KMS-wrapped data keys")
            finally:
                await st.close()
            needles = [CANARY.encode()] + [n for dk in dks for n in (dk, dk.hex().encode(), base64.b64encode(dk))]
            ok(scan(base, needles) == [], "no file on disk holds the canary or any data key in plaintext")

            print("Attack inputs:")
            good = keyring.read_text(encoding="utf-8")
            raw = json.loads(good)
            raw["docs"]["acme"]["versions"][-1]["wrapped"] = raw["docs"]["default"]["versions"][-1]["wrapped"]
            keyring.write_text(json.dumps(raw), encoding="utf-8")
            st, root = await open_root(str(proj))
            try:
                try:
                    key_manager_from_env(root.system, create_local=False)
                    ok(False, "a swapped wrapped key must not open")
                except KeyUnavailableError as e:
                    ok(e.code in ("scope_mismatch", "invalid_ciphertext"),
                       f"attack: a wrapped key swapped into another workspace does not open ({e.code}); start refused")
            finally:
                await st.close()
            keyring.write_text(good, encoding="utf-8")

            os.environ["AGENTOS_KMS_KEY_ID"] = WRONG_KMS_ARN
            ok(_refused_start(create_app, proj), "attack: started with the wrong key id, AgentOS refuses to start")
            os.environ["AGENTOS_KMS_KEY_ID"] = key_id

            (home / "master.key").write_text(base64.b64encode(os.urandom(32)).decode() + "\n", encoding="ascii")
            ok(_refused_start(create_app, proj),
               "attack: a plaintext master key file next to a KMS-mode instance refuses to start")
            (home / "master.key").unlink()

            app = create_app(project_path=str(proj))
            with TestClient(app, base_url="http://localhost") as c:
                try:
                    app.state.keys.handle("default").to_b64()
                    ok(False, "export must be refused")
                except KeyUnavailableError:
                    ok(True, "attack: a key handle refuses to export its key")
                kms.disable_key(KeyId=key_id)
                app.state.keys.invalidate()  # as if the cache TTL expired
                r = c.post("/api/v2/vault/keys", headers=h, json={"name": "late", "secret": CANARY})
                names = [k["name"] for k in c.get("/api/v2/vault/keys", headers=h).json()]
                ok(r.status_code == 503 and "late" not in names,
                   "attack: KMS key revoked while running: the write is refused (503, fail closed), nothing stored")
            kms.enable_key(KeyId=key_id)
            st, root = await open_root(str(proj))
            try:
                try:
                    await create_backup(storage=root.storage("default"), out_path=str(base / "mk.agentos-backup"),
                                        include_master_key=True, passphrase="x")
                    ok(False, "include-master-key must be refused in KMS mode")
                except Exception as e:
                    ok("refused in KMS mode" in str(e), "attack: a backup with a local master key is refused in KMS mode")
            finally:
                await st.close()
    finally:
        os.environ.clear()
        os.environ.update(saved)
    print("USE CASE 33: PASS (MOCK, AWS KMS emulated by moto)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
