"""Archive backup & restore for AgentOS (5.5).

File mode:
  Archives project configuration, v1 entities (agents, crews, missions, tools,
  mcp_plugins, federated_missions, checkpoints), ``.agentos/`` state/flows/runs/
  events/knowledge/audit/anchor (excluding ``.agentos/backups``), and the encrypted
  vault file (``vault.json``).

Mongo mode:
  Exports all AgentOS collections as EJSON (``bson.json_util``) including encrypted
  ``credentials``, ``audit``, ``audit_head``, ``audit_anchor``, and ``schema_migrations``.

Security invariants:
- Master key is NOT included unless ``include_master_key=True``, which requires a
  passphrase and encrypts the entire archive with ``scrypt`` + ``AES-256-GCM``.
- Restore refuses non-empty targets unless ``force=True``.
- Restore validates every tar member against path traversal / symlinks and verifies
  all SHA-256 checksums in ``manifest.json`` before writing a single byte to target.
- After restore, runs the 3.1 audit chain + anchor verification.
- No secret, key, or passphrase is ever logged or returned in messages.
"""

from __future__ import annotations

import base64
import binascii
import datetime as _dt
import hashlib
import io
import json
import os
import shutil
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from agentos.core.home_guard import check_path
from agentos.storage.atomic import atomic_write_bytes, atomic_write_text

BACKUP_MAGIC = b"AGOSBKP1\n"
_AAD = b"agentos-backup:v1"
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
MAX_SCRYPT_N = 2**20
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32

MONGO_COLLECTIONS: tuple[str, ...] = (
    "agents",
    "squads",
    "missions",
    "tools",
    "mcp_servers",
    "provider_configs",
    "credentials",
    "runs",
    "events",
    "event_counters",
    "checkpoints",
    "flows",
    "flow_counters",
    "webhooks",
    "schedules",
    "settings",
    "flow_deployments",
    "flow_deployment_history",
    "flow_env_settings",
    "environment_settings",
    "system_settings",
    "users",
    "usernames",
    "sessions",
    "api_tokens",
    "access_settings",
    "audit",
    "audit_head",
    "audit_anchor",
    "usage_ledger",
    "usage_settings",
    "notify_channels",
    "alert_rules",
    "alerts",
    "alert_outbox",
    "sandbox_settings",
    "review_items",
    "review_sampling_configs",
    "flow_test_cases",
    "flow_test_runs",
    "flow_test_settings",
    "knowledge_bases",
    "knowledge_documents",
    "knowledge_chunks",
    "schema_migrations",
)


class BackupError(RuntimeError):
    """Base error for backup and restore."""


class BackupCryptoError(BackupError):
    """Encrypted backup could not be decrypted (wrong passphrase or damaged envelope)."""


class BackupIntegrityError(BackupError):
    """Archive manifest or SHA-256 verification failed."""


class BackupTraversalError(BackupError):
    """Archive member attempted path traversal or unsafe file type."""


class NonEmptyTargetError(BackupError):
    """Target directory or database is not empty and --force was not given."""


@dataclass
class BackupResult:
    out_path: str
    backend: str
    schema_version: int
    file_count: int
    includes_master_key: bool
    encrypted: bool


@dataclass
class RestoreResult:
    backend: str
    schema_version: int
    files_restored: int
    master_key_restored: bool
    audit_verification: dict[str, Any]
    vault_entries: int = 0


# ------------------------------------------------------------------ Encryption (scrypt + AES-256-GCM)


def _derive_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    kdf = Scrypt(salt=salt, length=KEY_BYTES, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_backup(tar_gz_bytes: bytes, passphrase: str) -> bytes:
    if not passphrase:
        raise BackupCryptoError("A non-empty passphrase is required to encrypt the backup")
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    n, r, p = int(SCRYPT_N), int(SCRYPT_R), int(SCRYPT_P)
    key = _derive_key(passphrase, salt, n, r, p)
    ct = AESGCM(key).encrypt(nonce, tar_gz_bytes, _AAD)
    header = json.dumps({
        "v": 1,
        "kdf": "scrypt",
        "n": n,
        "r": r,
        "p": p,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return BACKUP_MAGIC + header + b"\n" + ct


def is_encrypted_backup(raw: bytes) -> bool:
    return raw.startswith(BACKUP_MAGIC)


def decrypt_backup(raw: bytes, passphrase: str) -> bytes:
    if not raw.startswith(BACKUP_MAGIC):
        raise BackupCryptoError("Not an encrypted AgentOS backup")
    if not passphrase:
        raise BackupCryptoError("Passphrase is required to decrypt this backup")
    rest = raw[len(BACKUP_MAGIC):]
    nl = rest.find(b"\n")
    if nl == -1:
        raise BackupCryptoError("Encrypted backup header is malformed")
    try:
        hdr = json.loads(rest[:nl].decode("utf-8"))
        if hdr.get("v") != 1 or hdr.get("kdf") != "scrypt":
            raise ValueError("unsupported envelope")
        n, r, p = int(hdr["n"]), int(hdr["r"]), int(hdr["p"])
        if not (2 <= n <= MAX_SCRYPT_N and 1 <= r <= 32 and 1 <= p <= 4):
            raise ValueError("scrypt parameters out of range")
        salt = base64.b64decode(hdr["salt"])
        nonce = base64.b64decode(hdr["nonce"])
    except (ValueError, KeyError, TypeError, binascii.Error) as e:
        raise BackupCryptoError("Encrypted backup header is invalid") from e

    ct = rest[nl + 1:]
    key = _derive_key(passphrase, salt, n, r, p)
    try:
        return AESGCM(key).decrypt(nonce, ct, _AAD)
    except InvalidTag as e:
        raise BackupCryptoError("Wrong passphrase or tampered encrypted backup") from e


# ------------------------------------------------------------------ Helpers


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_arcname(name: str) -> PurePosixPath:
    if not name or "\x00" in name or "\\" in name:
        raise BackupTraversalError(f"Unsafe archive entry path: {name!r}")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        raise BackupTraversalError(f"Absolute archive entry path refused: {name!r}")
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or "." in p.parts:
        raise BackupTraversalError(f"Path traversal in archive entry refused: {name!r}")
    return p


def _build_tar_gz(entries: dict[str, bytes], manifest: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        mi = tarfile.TarInfo(name="manifest.json")
        mi.size = len(manifest_bytes)
        mi.mode = 0o600
        tf.addfile(mi, io.BytesIO(manifest_bytes))

        for arcname in sorted(entries):
            _validate_arcname(arcname)
            data = entries[arcname]
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mode = 0o600 if arcname.startswith(("vault/", "master_key/")) else 0o644
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _iter_project_files(project_dir: Path) -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    if not project_dir.exists():
        return out
    backups_dir = (project_dir / ".agentos" / "backups").resolve()
    for root, dirs, files in os.walk(project_dir, followlinks=False):
        root_path = Path(root)
        # Prune .agentos/backups, __pycache__, and symlinks
        pruned: list[str] = []
        for d in sorted(dirs):
            dp = root_path / d
            if d == "__pycache__" or dp.is_symlink():
                continue
            if dp.resolve() == backups_dir:
                continue
            pruned.append(d)
        dirs[:] = pruned
        for fname in sorted(files):
            fp = root_path / fname
            if fp.is_symlink() or fname.endswith((".lock", ".tmp")):
                continue
            rel = fp.relative_to(project_dir).as_posix()
            out.append((f"project/{rel}", fp))
    return out


# ------------------------------------------------------------------ Backup


async def create_backup(
    *,
    project_path: Optional[str] = None,
    out_path: str,
    storage: Any = None,
    vault_path: Optional[str] = None,
    master_key_path: Optional[str] = None,
    include_master_key: bool = False,
    passphrase: Optional[str] = None,
) -> BackupResult:
    """Create a verified (and optionally passphrase-encrypted) backup archive."""
    from agentos.core.locations import open_app_storage, resolve_project_dir
    from agentos.migrations.runner import check_migrations
    from agentos.security.vault import MasterKey, default_master_key_path
    from agentos.storage.file import JsonFileMapRepository, default_vault_path

    if include_master_key and not passphrase:
        raise BackupCryptoError("--include-master-key requires a passphrase")

    out_target = Path(out_path).resolve()
    check_path(out_target, "backup output path")

    close_storage = False
    if storage is None:
        proj_dir = resolve_project_dir(project_path)
        storage = await open_app_storage(proj_dir)
        close_storage = True
    else:
        proj_dir = storage.location or resolve_project_dir(project_path)

    try:
        plan = await check_migrations(storage)
        schema_version = plan.latest_version if plan.fresh_install else plan.current_version
        backend = getattr(storage, "backend", "file")
        entries: dict[str, bytes] = {}

        if backend == "mongo":
            from agentos.storage.mongo.backup import export_mongo_collections

            db = storage.runs._c.database
            exported = await export_mongo_collections(db, MONGO_COLLECTIONS)
            for cname, raw_json in exported.items():
                entries[f"mongo/{cname}.json"] = raw_json
        else:
            pdir = Path(proj_dir).resolve()
            check_path(pdir, "project folder")
            for arcname, fpath in _iter_project_files(pdir):
                entries[arcname] = fpath.read_bytes()

            if vault_path:
                vp = Path(vault_path)
            elif isinstance(getattr(storage, "credentials", None), JsonFileMapRepository):
                vp = storage.credentials.path
            else:
                vp = default_vault_path()
            check_path(vp, "vault file")
            if vp.exists():
                entries["vault/vault.json"] = vp.read_bytes()

        if include_master_key:
            mk_path = Path(master_key_path) if master_key_path else None
            mk = MasterKey.load(path=mk_path, create=False)
            entries["master_key/master.key"] = (mk.to_b64() + "\n").encode("ascii")

        files_meta = {
            arcname: {"sha256": _sha256_bytes(raw), "size": len(raw)}
            for arcname, raw in sorted(entries.items())
        }
        manifest = {
            "format_version": 1,
            "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "backend": backend,
            "schema_version": schema_version,
            "includes_master_key": bool(include_master_key),
            "files": files_meta,
        }
        tar_bytes = _build_tar_gz(entries, manifest)
        final_bytes = encrypt_backup(tar_bytes, passphrase) if include_master_key else tar_bytes
        atomic_write_bytes(out_target, final_bytes, private=True)
        return BackupResult(
            out_path=str(out_target),
            backend=backend,
            schema_version=schema_version,
            file_count=len(entries),
            includes_master_key=bool(include_master_key),
            encrypted=bool(include_master_key),
        )
    finally:
        if close_storage:
            await storage.close()


# ------------------------------------------------------------------ Restore


def _parse_and_verify_archive(raw: bytes, passphrase: Optional[str]) -> tuple[dict[str, Any], dict[str, bytes]]:
    if is_encrypted_backup(raw):
        tar_bytes = decrypt_backup(raw, passphrase or "")
    else:
        tar_bytes = raw

    entries: dict[str, bytes] = {}
    manifest_raw: Optional[bytes] = None
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if member.isdir():
                    _validate_arcname(member.name.rstrip("/"))
                    continue
                if not member.isfile() or member.issym() or member.islnk():
                    raise BackupTraversalError(f"Unsupported archive entry type for {member.name!r}")
                _validate_arcname(member.name)
                fobj = tf.extractfile(member)
                if fobj is None:
                    raise BackupIntegrityError(f"Could not read archive entry {member.name!r}")
                data = fobj.read()
                if member.name == "manifest.json":
                    manifest_raw = data
                else:
                    if member.name in entries:
                        raise BackupIntegrityError(f"Duplicate archive entry {member.name!r}")
                    entries[member.name] = data
    except (tarfile.TarError, EOFError, OSError) as e:
        raise BackupIntegrityError(f"Backup archive is corrupt or unreadable: {e}") from e

    if manifest_raw is None:
        raise BackupIntegrityError("Backup archive is missing manifest.json")
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise BackupIntegrityError(f"Invalid manifest.json in backup: {e}") from e

    if not isinstance(manifest, dict) or manifest.get("format_version") != 1:
        raise BackupIntegrityError("Unsupported backup manifest format_version")
    files_spec = manifest.get("files")
    if not isinstance(files_spec, dict):
        raise BackupIntegrityError("Backup manifest missing files map")

    if set(entries.keys()) != set(files_spec.keys()):
        raise BackupIntegrityError("Backup archive contents do not match manifest file list")

    for arcname, meta in files_spec.items():
        data = entries[arcname]
        if not isinstance(meta, dict):
            raise BackupIntegrityError(f"Invalid manifest metadata for {arcname!r}")
        if len(data) != meta.get("size") or _sha256_bytes(data) != meta.get("sha256"):
            raise BackupIntegrityError(f"Checksum mismatch for {arcname!r} (archive tampered or corrupt)")

    return manifest, entries


def _is_dir_non_empty(path: Path) -> bool:
    if not path.exists():
        return False
    return any(True for _ in path.iterdir())


async def restore_backup(
    *,
    archive_path: str,
    project_path: Optional[str] = None,
    vault_path: Optional[str] = None,
    master_key_path: Optional[str] = None,
    force: bool = False,
    passphrase: Optional[str] = None,
) -> RestoreResult:
    """Verify and restore a backup archive, then verify the 3.1 audit chain."""
    from agentos.audit import AuditLog, audit_anchor_for, audit_store_for
    from agentos.core.locations import mongo_settings, open_app_storage, resolve_project_dir
    from agentos.security.vault import MasterKey, default_master_key_path, verify_vault_file
    from agentos.storage.file import default_vault_path

    src = Path(archive_path).resolve()
    if not src.is_file():
        raise BackupError(f"Backup file not found: {src}")

    raw = src.read_bytes()
    manifest, entries = _parse_and_verify_archive(raw, passphrase)
    backend = manifest.get("backend")
    if backend not in ("file", "mongo"):
        raise BackupIntegrityError(f"Unknown backup backend: {backend!r}")

    master_key_restored = False
    mk_bytes = entries.get("master_key/master.key")
    mk_target = Path(master_key_path) if master_key_path else default_master_key_path()
    check_path(mk_target, "master key file")

    if backend == "file":
        target_dir = Path(resolve_project_dir(project_path)).resolve()
        check_path(target_dir, "project folder")
        vp = Path(vault_path) if vault_path else default_vault_path()
        check_path(vp, "vault file")

        if not force:
            if _is_dir_non_empty(target_dir):
                raise NonEmptyTargetError(f"Target project directory {target_dir} is not empty; pass --force to overwrite.")
            if vp.exists() and vp.resolve().parent != target_dir:
                raise NonEmptyTargetError(f"Target vault file {vp} already exists; pass --force to overwrite.")
            if mk_bytes is not None and mk_target.exists():
                raise NonEmptyTargetError(f"Target master key file {mk_target} already exists; pass --force to overwrite.")

        # Validate every relative destination stays strictly inside target_dir
        project_writes: list[tuple[Path, bytes]] = []
        for arcname, data in entries.items():
            if not arcname.startswith("project/"):
                continue
            rel = arcname[len("project/"):]
            dest = (target_dir / rel).resolve()
            if dest != target_dir and target_dir not in dest.parents:
                raise BackupTraversalError(f"Refused destination outside target project: {arcname!r}")
            project_writes.append((dest, data))

        if force and target_dir.exists():
            for child in list(target_dir.iterdir()):
                if child.name == ".agentos":
                    backups = child / "backups"
                    for sub in list(child.iterdir()):
                        if sub == backups:
                            continue
                        if sub.is_dir() and not sub.is_symlink():
                            shutil.rmtree(sub)
                        else:
                            sub.unlink(missing_ok=True)
                elif child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink(missing_ok=True)

        target_dir.mkdir(parents=True, exist_ok=True)
        for dest, data in project_writes:
            atomic_write_bytes(dest, data)

        if "vault/vault.json" in entries:
            atomic_write_bytes(vp, entries["vault/vault.json"], private=True)

        if mk_bytes is not None:
            atomic_write_text(mk_target, mk_bytes.decode("ascii"), private=True, encoding="ascii")
            master_key_restored = True

        storage = await open_app_storage(str(target_dir))
        try:
            mk = MasterKey.load(path=mk_target if mk_bytes is not None or mk_target.exists() else None, create=False)
            vault_entries = verify_vault_file(vp, mk)
            audit_res = await AuditLog(
                audit_store_for(storage),
                mk.key,
                anchor=audit_anchor_for(storage),
            ).verify()
        finally:
            await storage.close()

        return RestoreResult(
            backend="file",
            schema_version=int(manifest.get("schema_version") or 0),
            files_restored=len(project_writes) + int("vault/vault.json" in entries),
            master_key_restored=master_key_restored,
            audit_verification=audit_res,
            vault_entries=vault_entries,
        )

    # Mongo mode
    from agentos.security.vault import decrypt_secret
    from agentos.storage.models import EncryptedSecretRecord
    from agentos.storage.mongo.backup import import_mongo_collections

    m = mongo_settings()
    if m is None:
        raise BackupError("MongoDB backup restore requires AGENTOS_MONGO_URI to be set")

    storage = await open_app_storage(resolve_project_dir(project_path))
    try:
        db = storage.runs._c.database
        if not force:
            for cname in MONGO_COLLECTIONS:
                if await db[cname].count_documents({}, limit=1) > 0:
                    raise NonEmptyTargetError(
                        f"Target MongoDB collection {cname!r} is not empty; pass --force to overwrite."
                    )
            if mk_bytes is not None and mk_target.exists():
                raise NonEmptyTargetError(f"Target master key file {mk_target} already exists; pass --force to overwrite.")

        payloads = {
            cname: entries[f"mongo/{cname}.json"]
            for cname in MONGO_COLLECTIONS
            if f"mongo/{cname}.json" in entries
        }
        restored_count = await import_mongo_collections(db, payloads, MONGO_COLLECTIONS, force=force)

        if mk_bytes is not None:
            atomic_write_text(mk_target, mk_bytes.decode("ascii"), private=True, encoding="ascii")
            master_key_restored = True

        mk = MasterKey.load(path=mk_target if mk_bytes is not None or mk_target.exists() else None, create=False)
        creds = await storage.credentials.list()
        for rec in creds:
            decrypt_secret(mk, EncryptedSecretRecord.model_validate(rec))
        audit_res = await AuditLog(
            audit_store_for(storage),
            mk.key,
            anchor=audit_anchor_for(storage),
        ).verify()

        return RestoreResult(
            backend="mongo",
            schema_version=int(manifest.get("schema_version") or 0),
            files_restored=restored_count,
            master_key_restored=master_key_restored,
            audit_verification=audit_res,
            vault_entries=len(creds),
        )
    finally:
        await storage.close()
