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
import hmac
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from agentos.governance.audit.chain import _SECRET_PATTERNS as _AUDIT_SECRET_PATTERNS
from agentos.security.home_guard import check_path
from agentos.storage.atomic import atomic_write_bytes, atomic_write_text

BACKUP_MAGIC = b"AGOSBKP1\n"
_AAD = b"agentos-backup:v1"
_MANIFEST_HMAC_INFO = b"agentos-backup-manifest-v1"
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
MAX_SCRYPT_N = 2**20
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32

_ALLOWED_ENTITY_DIRS: tuple[str, ...] = (
    "agents",
    "crews",
    "missions",
    "tools",
    "mcp_plugins",
    "federated_missions",
    "checkpoints",
    "memory",
)
def _backup_system_db(storage: Any) -> Any:
    """6.5: instance-wide collections belong to the backup of workspace "default" only (None for any other)."""
    if getattr(storage, "workspace_id", "default") != "default":
        return None
    system = getattr(storage, "system", None)
    return getattr(system, "db", None)


_EXCLUDED_DIR_NAMES = frozenset({".git", "venv", ".venv", "node_modules", "__pycache__"})
_EXCLUDED_FILE_SUFFIXES = (".lock", ".tmp", ".key", ".pem", ".p12", ".pfx", ".jks")
_EXCLUDED_FILE_NAMES = frozenset({"master.key", "id_rsa", "id_ed25519"})
_BINARY_SKIP_CONTENT_SUFFIXES = frozenset({".db", ".sqlite", ".sqlite3", ".png", ".jpg", ".jpeg", ".pdf", ".gz", ".zip"})
_ENV_ASSIGN_SECRET_RE = re.compile(
    r"(?m)^\s*(?:export\s+)?[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|PRIVATE_KEY|PASSWORD|PASSPHRASE)\s*=\s*\S+"
)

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
    # 6.4: MFA records (TOTP secrets sealed with the master key), recovery-code hashes, SSO identity links, SCIM token
    # hashes. NOT backed up: access_mfa_pending, access_sso_pending, access_saml_replay (short-lived; must not replay).
    "access_mfa",
    "access_mfa_used",
    "access_sso_identities",
    "access_scim_tokens",
    "access_scim_groups",
    "audit",
    "audit_head",
    "audit_anchor",
    "usage_ledger",
    "usage_settings",
    # 5.1: OAuth apps / connections / inbox cursors (metadata only; tokens are vault entries in "credentials").
    # oauth_pending is NOT backed up: in-flight authorizations expire in 10 minutes and must never be replayable.
    "oauth_apps",
    "oauth_connections",
    "oauth_cursors",
    # 5.2: remote approvals. slack_replay and approval_refs are NOT backed up (short-lived; a restored email
    # reference or replay key must never become usable again).
    "approval_settings",
    "approval_claims",
    "approval_messages",
    "identity_links",
    "approval_config",
    "notify_channels",
    "alert_rules",
    "alerts",
    "alert_outbox",
    "sandbox_settings",
    "user_preferences",
    "review_items",
    "review_sampling_configs",
    "flow_test_cases",
    "flow_test_runs",
    "flow_test_settings",
    "knowledge_bases",
    "knowledge_documents",
    "knowledge_chunks",
    "retention_settings",
    "backup_history",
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
    skipped_count: int = 0
    env_present: bool = False
    skipped_secret_paths: list[str] = field(default_factory=list)


@dataclass
class RestoreResult:
    backend: str
    schema_version: int
    files_restored: int
    master_key_restored: bool
    audit_verification: dict[str, Any]
    vault_entries: int = 0
    pre_restore_dir: Optional[str] = None
    removed_non_agentos: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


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


def _derive_manifest_hmac_key(master_key_bytes: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_MANIFEST_HMAC_INFO,
    ).derive(master_key_bytes)


def _canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    payload = {k: v for k, v in manifest.items() if k != "manifest_hmac"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sign_manifest(manifest: dict[str, Any], master_key_bytes: bytes) -> str:
    key = _derive_manifest_hmac_key(master_key_bytes)
    return hmac.new(key, _canonical_manifest_bytes(manifest), hashlib.sha256).hexdigest()


def _verify_manifest_hmac(manifest: dict[str, Any], master_key_bytes: bytes) -> bool:
    expected = manifest.get("manifest_hmac")
    if not isinstance(expected, str) or not expected:
        return False
    actual = _sign_manifest(manifest, master_key_bytes)
    return hmac.compare_digest(expected.lower(), actual.lower())


def _is_secret_filename(path: Path) -> bool:
    name = path.name
    lower = name.lower()
    if name == ".env" or name.startswith(".env."):
        return True
    if lower in _EXCLUDED_FILE_NAMES or lower.endswith(_EXCLUDED_FILE_SUFFIXES):
        return True
    return False


def _has_secret_content(path: Path, raw: bytes) -> bool:
    if path.suffix.lower() in _BINARY_SKIP_CONTENT_SUFFIXES or b"\x00" in raw[:4096]:
        return False
    text = raw.decode("utf-8", errors="ignore")
    for pat in _AUDIT_SECRET_PATTERNS:
        if pat.search(text):
            return True
    if _ENV_ASSIGN_SECRET_RE.search(text):
        return True
    return False


def _count_tree_files(root: Path) -> int:
    total = 0
    for _, _, fs in os.walk(root, followlinks=False):
        total += len(fs)
    return max(1, total)


def _collect_project_files(project_dir: Path) -> tuple[list[tuple[str, Path]], int, bool, list[str]]:
    out: list[tuple[str, Path]] = []
    skipped = 0
    env_present = False
    skipped_secret_paths: list[str] = []
    if not project_dir.exists():
        return out, skipped, env_present, skipped_secret_paths

    backups_dir = (project_dir / ".agentos" / "backups").resolve()
    allowed_roots = set(_ALLOWED_ENTITY_DIRS) | {".agentos"}

    for child in sorted(project_dir.iterdir(), key=lambda p: p.name):
        if child.name == ".env":
            env_present = True
        if child.is_symlink():
            skipped += 1
            continue
        if child.is_file():
            if child.name != "agentos.config.yaml":
                skipped += 1
                continue
            if _is_secret_filename(child):
                skipped += 1
                skipped_secret_paths.append(child.name)
                continue
            try:
                raw = child.read_bytes()
            except OSError:
                skipped += 1
                continue
            if _has_secret_content(child, raw):
                skipped += 1
                skipped_secret_paths.append(child.name)
                continue
            out.append(("project/agentos.config.yaml", child))
            continue
        if not child.is_dir():
            skipped += 1
            continue
        if child.name not in allowed_roots:
            skipped += _count_tree_files(child)
            continue

        for root, dirs, files in os.walk(child, followlinks=False):
            root_path = Path(root)
            pruned: list[str] = []
            for d in sorted(dirs):
                dp = root_path / d
                if dp.resolve() == backups_dir:
                    continue
                if d == "workspaces" and root_path.resolve() == (project_dir / ".agentos").resolve():
                    continue  # 6.5: other workspaces' data is never part of workspace "default"'s backup
                if d == "__pycache__":
                    continue
                if dp.is_symlink():
                    skipped += 1
                    continue
                if d in _EXCLUDED_DIR_NAMES:
                    skipped += _count_tree_files(dp)
                    continue
                pruned.append(d)
            dirs[:] = pruned
            for fname in sorted(files):
                fp = root_path / fname
                rel = fp.relative_to(project_dir).as_posix()
                if fname == ".env":
                    env_present = True
                if fp.is_symlink() or fname.endswith((".lock", ".tmp")):
                    skipped += 1
                    continue
                if _is_secret_filename(fp):
                    skipped += 1
                    skipped_secret_paths.append(rel)
                    continue
                try:
                    raw = fp.read_bytes()
                except OSError:
                    skipped += 1
                    continue
                if _has_secret_content(fp, raw):
                    skipped += 1
                    skipped_secret_paths.append(rel)
                    continue
                out.append((f"project/{rel}", fp))
    return out, skipped, env_present, skipped_secret_paths


def _iter_project_files(project_dir: Path) -> list[tuple[str, Path]]:
    files, _, _, _ = _collect_project_files(project_dir)
    return files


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
    workspace_id: Optional[str] = None,
) -> BackupResult:
    """Create a verified (and optionally passphrase-encrypted) backup archive. 6.5: of ONE workspace (``None``: the
    workspace of ``storage``, "default" when the app storage is opened here); its id is in the signed manifest."""
    from agentos.storage.locations import open_app_storage, resolve_project_dir
    from agentos.storage.migrations.runner import check_migrations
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
    opened = storage
    if workspace_id is not None and workspace_id != getattr(storage, "workspace_id", "default"):
        from agentos.security.workspaces.ids import InvalidWorkspaceId, validate_workspace_id
        from agentos.security.workspaces.root import StorageRoot

        try:
            validate_workspace_id(workspace_id)
            root = StorageRoot.from_storage(storage)
            known = await root.registry.get(workspace_id) is not None
        except InvalidWorkspaceId:
            known = False
        if not known:
            if close_storage:
                await opened.close()
            raise BackupError(f"Unknown workspace {workspace_id!r}")
        storage = root.storage(workspace_id)
        proj_dir = storage.location
        vault_path = None  # never another workspace's vault: this workspace's own (derived) vault file

    try:
        plan = await check_migrations(opened)
        schema_version = plan.latest_version if plan.fresh_install else plan.current_version
        backend = getattr(storage, "backend", "file")
        entries: dict[str, bytes] = {}

        if backend == "mongo":
            from agentos.storage.mongo.backup import export_mongo_collections

            db = storage.runs._c.database
            exported = await export_mongo_collections(db, MONGO_COLLECTIONS, system_db=_backup_system_db(storage))
            for cname, raw_json in exported.items():
                entries[f"mongo/{cname}.json"] = raw_json
            skipped_count = 0
            env_present = False
            skipped_secret_paths = []
        else:
            pdir = Path(proj_dir).resolve()
            check_path(pdir, "project folder")
            proj_files, skipped_count, env_present, skipped_secret_paths = _collect_project_files(pdir)
            for arcname, fpath in proj_files:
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

        kms_meta: Optional[dict[str, Any]] = None
        if _kms_mode():
            # 6.6a: no local master key exists in KMS mode; the archive carries the keyring (wrapped data keys only,
            # covered by the signed manifest) and is signed with the "_system" data key obtained from the KMS
            if include_master_key:
                raise BackupCryptoError("--include-master-key is refused in KMS mode: there is no local master key "
                                        "(the archive carries only KMS-wrapped data keys)")
            from agentos.security.kms import SYSTEM_SCOPE
            from agentos.security.workspaces.root import StorageRoot

            km = await _kms_manager(StorageRoot.from_storage(opened).system)
            ws_id = getattr(storage, "workspace_id", "default")
            recs = [r for sid, r in sorted(km._records.items())
                    if ws_id == "default" or sid in (ws_id, SYSTEM_SCOPE)]
            entries[KEYRING_ENTRY] = json.dumps(recs, sort_keys=True).encode("utf-8")
            sign_key = km.data_key(SYSTEM_SCOPE)
            kms_meta = {"provider": km.provider.name, "key_id": km.provider.key_id}
        else:
            mk_path = Path(master_key_path) if master_key_path else None
            mk = MasterKey.load(path=mk_path, create=True)
            sign_key = mk.key
            if include_master_key:
                entries["master_key/master.key"] = (mk.to_b64() + "\n").encode("ascii")

        files_meta = {
            arcname: {"sha256": _sha256_bytes(raw), "size": len(raw)}
            for arcname, raw in sorted(entries.items())
        }
        manifest: dict[str, Any] = {
            "format_version": 1,
            "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "backend": backend,
            "schema_version": schema_version,
            "includes_master_key": bool(include_master_key),
            "workspace_id": getattr(storage, "workspace_id", "default"),  # 6.5 (signed with the manifest)
            "files": files_meta,
        }
        if kms_meta is not None:
            manifest["kms"] = kms_meta  # 6.6a: which external key wrapped the data keys (signed)
        manifest["manifest_hmac"] = _sign_manifest(manifest, sign_key)
        tar_bytes = _build_tar_gz(entries, manifest)
        final_bytes = encrypt_backup(tar_bytes, passphrase) if include_master_key else tar_bytes
        atomic_write_bytes(out_target, final_bytes, private=True)
        try:
            from agentos.governance.compliance.models import BackupRecord
            from agentos.governance.compliance.store import compliance_store_for

            await compliance_store_for(storage).record_backup(
                BackupRecord(
                    id=f"bkp_{_sha256_bytes(final_bytes)[:16]}",
                    created_at=manifest["created_at"],
                    backend=backend,
                    schema_version=schema_version,
                    file_count=len(entries),
                    encrypted=bool(include_master_key),
                    includes_master_key=bool(include_master_key),
                    archive_name=out_target.name,
                    actor="backup",
                )
            )
        except Exception:
            pass
        return BackupResult(
            out_path=str(out_target),
            backend=backend,
            schema_version=schema_version,
            file_count=len(entries),
            includes_master_key=bool(include_master_key),
            encrypted=bool(include_master_key),
            skipped_count=skipped_count,
            env_present=env_present,
            skipped_secret_paths=skipped_secret_paths,
        )
    finally:
        if close_storage:
            await opened.close()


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
                    if manifest_raw is not None:
                        raise BackupIntegrityError("Duplicate manifest.json in backup archive")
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


def _is_agentos_project_dir(path: Path) -> bool:
    return (path / "agentos.config.yaml").exists() or (path / ".agentos").exists()


def _next_pre_restore_dir(target_dir: Path) -> Path:
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = target_dir.parent / f"{target_dir.name}.pre-restore-{stamp}"
    if not base.exists():
        return base
    for i in range(1, 1000):
        cand = target_dir.parent / f"{target_dir.name}.pre-restore-{stamp}-{i}"
        if not cand.exists():
            return cand
    raise BackupError(f"Could not allocate unique pre-restore backup directory near {target_dir}")


KEYRING_ENTRY = "keyring/keyring.json"  # 6.6a: KMS mode only; wrapped data keys, never plaintext


def _kms_mode() -> bool:
    return (os.environ.get("AGENTOS_KMS_PROVIDER") or "local").strip().lower() != "local"


async def _kms_manager(system: Any) -> Any:
    from agentos.security.kms.manager import key_manager_from_env

    km = key_manager_from_env(system)
    await km.load()
    return km


class _ArchiveDocs:
    """Read-only docs over the keyring records carried in an archive."""

    def __init__(self, recs: list) -> None:
        self._d = {r["id"]: r for r in recs if isinstance(r, dict) and isinstance(r.get("id"), str)}

    async def list(self) -> list[dict[str, Any]]:
        return list(self._d.values())


async def _instance_keyring(project_path: Optional[str], backend: str) -> tuple[Any, Any]:
    from agentos.storage.locations import open_app_storage, resolve_project_dir
    from agentos.security.kms import keyring_docs_for
    from agentos.security.workspaces.root import StorageRoot

    if backend == "mongo":
        st = await open_app_storage(resolve_project_dir(project_path))
        return keyring_docs_for(StorageRoot.from_storage(st).system), st
    from agentos.integrations.notify.store import FileDocs

    proj = Path(resolve_project_dir(project_path)).resolve()
    return FileDocs(proj / ".agentos" / "state" / "keyring.json"), None


def _archive_keyring(entries: dict[str, bytes]) -> list:
    try:
        recs = json.loads(entries.get(KEYRING_ENTRY, b"[]").decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BackupIntegrityError("Backup keyring entry is not valid JSON") from None
    if not isinstance(recs, list):
        raise BackupIntegrityError("Backup keyring entry is not a list")
    return recs


async def _kms_verify_archive(manifest: dict[str, Any], entries: dict[str, bytes], workspace_id: str,
                              project_path: Optional[str], backend: str) -> tuple[Any, list[str]]:
    """6.6a: verify the manifest HMAC with the "_system" data key (instance keyring first, the archive's keyring on a
    fresh instance); return the restored workspace's data key (as a MasterKey) for the vault / audit checks."""
    from agentos.security.kms import SYSTEM_SCOPE, KeyManager, KeyUnavailableError, provider_from_env
    from agentos.security.vault import MasterKey

    recs = _archive_keyring(entries)
    docs, opened = await _instance_keyring(project_path, backend)
    try:
        prov = provider_from_env(None)
        inst = KeyManager(docs, prov)
        await inst.load()
        arch = KeyManager(_ArchiveDocs(recs), prov)
        await arch.load()
        signer = inst if SYSTEM_SCOPE in inst._records else arch
        try:
            sk = signer.data_key(SYSTEM_SCOPE)
        except KeyUnavailableError as e:
            raise BackupIntegrityError(f"Cannot verify this backup: key manager unavailable "
                                       f"({e.provider} key {e.key_id!r}: {e.code})") from None
        if not _verify_manifest_hmac(manifest, sk):
            raise BackupIntegrityError("Backup manifest HMAC verification failed (tampered, or signed under another "
                                       "instance's key)")
        src = arch if workspace_id in arch._records else inst
        try:
            dk = src.data_key(workspace_id)
        except KeyUnavailableError as e:
            raise BackupIntegrityError(f"Cannot open workspace {workspace_id!r} of this backup: key manager "
                                       f"unavailable ({e.provider} key {e.key_id!r}: {e.code})") from None
        return MasterKey(dk), []
    finally:
        if opened is not None:
            await opened.close()


async def _merge_archive_keyring(archive_path: str, passphrase: Optional[str], project_path: Optional[str]) -> int:
    """6.6a: after a verified restore, add the archive's keyring records for scopes the instance does not have yet
    (an existing instance record is never overwritten)."""
    _manifest, entries = _parse_and_verify_archive(Path(archive_path).resolve().read_bytes(), passphrase)
    recs = _archive_keyring(entries)
    if not recs:
        return 0
    docs, opened = await _instance_keyring(project_path, _manifest.get("backend") or "file")
    try:
        n = 0
        for rec in recs:
            if isinstance(rec, dict) and isinstance(rec.get("id"), str) and await docs.insert_if_absent(rec):
                n += 1
        return n
    finally:
        if opened is not None:
            await opened.close()


def _verify_archive_signature(
    manifest: dict[str, Any],
    mk_bytes: Optional[bytes],
    mk_target: Path,
    *,
    allow_unverified: bool,
) -> tuple[Any, list[str]]:
    """Verify manifest HMAC BEFORE writing anything; return (MasterKey | None, warnings)."""
    from agentos.security.vault import MasterKey, VaultError

    warnings: list[str] = []
    if mk_bytes is not None:
        try:
            mk = MasterKey.from_b64(mk_bytes.decode("ascii"))
        except (ValueError, UnicodeDecodeError) as e:
            raise BackupIntegrityError("Backup contains an invalid master key entry") from e
        if not _verify_manifest_hmac(manifest, mk.key):
            raise BackupIntegrityError("Backup manifest HMAC verification failed (tampered or unsigned encrypted archive)")
        return mk, warnings

    local_mk = None
    try:
        local_mk = MasterKey.load(path=mk_target if mk_target.exists() else None, create=False)
    except VaultError:
        # Either missing master key or malformed file; if file exists and is corrupt, re-raise.
        if mk_target.exists():
            raise
        local_mk = None

    has_sig = isinstance(manifest.get("manifest_hmac"), str) and bool(manifest.get("manifest_hmac"))
    if local_mk is None:
        if allow_unverified:
            warnings.append(
                "WARNING: No master key available; restoring archive WITHOUT HMAC verification (--allow-unverified). "
                "Archive authenticity, vault secrets, and audit chain are NOT verified."
            )
            return None, warnings
        raise BackupIntegrityError(
            "Cannot verify backup manifest signature: master key is not available. "
            "Provide the master key or pass --allow-unverified."
        )

    if not has_sig:
        if allow_unverified:
            warnings.append(
                "WARNING: Archive manifest has no HMAC signature; restoring anyway (--allow-unverified)."
            )
            return local_mk, warnings
        raise BackupIntegrityError("Backup manifest HMAC signature is missing (archive may be tampered)")

    if not _verify_manifest_hmac(manifest, local_mk.key):
        raise BackupIntegrityError(
            "Backup manifest HMAC verification failed (wrong master key or tampered archive)"
        )
    return local_mk, warnings


async def restore_backup(**kwargs: Any) -> "RestoreResult":
    """Verify and restore a backup archive (see ``_restore_backup``). 6.6a: in KMS mode the archive's keyring records
    are added for scopes this instance does not have yet, after the restore verified cleanly."""
    res = await _restore_backup(**kwargs)
    if _kms_mode():
        await _merge_archive_keyring(kwargs["archive_path"], kwargs.get("passphrase"), kwargs.get("project_path"))
    return res


async def _restore_backup(
    *,
    archive_path: str,
    project_path: Optional[str] = None,
    vault_path: Optional[str] = None,
    master_key_path: Optional[str] = None,
    force: bool = False,
    passphrase: Optional[str] = None,
    allow_unverified: bool = False,
    workspace_id: str = "default",
) -> RestoreResult:
    """Verify and restore a backup archive atomically, then verify vault & 3.1 audit chain. 6.5: into ONE workspace;
    an archive of another workspace is refused before anything is written (archives from before 6.5: "default")."""
    from agentos.governance.audit import AuditLog, audit_anchor_for, audit_store_for
    from agentos.storage.locations import mongo_settings, open_app_storage, resolve_project_dir
    from agentos.security.vault import MasterKey, default_master_key_path, verify_vault_file
    from agentos.storage import open_storage
    from agentos.storage.file import default_vault_path

    src = Path(archive_path).resolve()
    if not src.is_file():
        raise BackupError(f"Backup file not found: {src}")

    from agentos.security.workspaces.ids import validate_workspace_id
    from agentos.security.workspaces.keys import derive_master_key

    validate_workspace_id(workspace_id)
    raw = src.read_bytes()
    manifest, entries = _parse_and_verify_archive(raw, passphrase)
    archive_ws = manifest.get("workspace_id") or "default"
    if archive_ws != workspace_id:
        raise BackupIntegrityError(f"This backup is of workspace {archive_ws!r}; it cannot be restored into "
                                   f"workspace {workspace_id!r} (restore never crosses workspaces)")
    backend = manifest.get("backend")
    if backend not in ("file", "mongo"):
        raise BackupIntegrityError(f"Unknown backup backend: {backend!r}")

    master_key_restored = False
    mk_bytes = entries.get("master_key/master.key")
    mk_target = Path(master_key_path) if master_key_path else default_master_key_path()
    check_path(mk_target, "master key file")

    if _kms_mode():
        # 6.6a: verify with the "_system" data key from the KMS (the instance's keyring first; the archive's on a
        # fresh instance), and check vault / audit with the restored workspace's own data key
        if mk_bytes is not None:
            raise BackupError("This archive contains a local master key; restore it with AGENTOS_KMS_PROVIDER=local")
        verify_mk, warnings = await _kms_verify_archive(manifest, entries, workspace_id, project_path, backend)
    else:
        verify_mk, warnings = _verify_archive_signature(
            manifest,
            mk_bytes,
            mk_target,
            allow_unverified=allow_unverified,
        )

    if backend == "file":
        from agentos.storage.file import workspace_root, workspace_vault_path

        target_dir = Path(workspace_root(str(Path(resolve_project_dir(project_path)).resolve()), workspace_id)).resolve()
        check_path(target_dir, "project folder")
        vp = workspace_vault_path(Path(vault_path) if vault_path else default_vault_path(), workspace_id)
        check_path(vp, "vault file")

        if _is_dir_non_empty(target_dir):
            if not force:
                raise NonEmptyTargetError(
                    f"Target project directory {target_dir} is not empty; pass --force to overwrite."
                )
            if not _is_agentos_project_dir(target_dir):
                raise NonEmptyTargetError(
                    f"Refusing --force on non-AgentOS directory {target_dir} "
                    "(neither agentos.config.yaml nor .agentos/ is present)."
                )
        if not force:
            if vp.exists() and vp.resolve().parent != target_dir and target_dir not in vp.resolve().parents:
                raise NonEmptyTargetError(f"Target vault file {vp} already exists; pass --force to overwrite.")
            if mk_bytes is not None and mk_target.exists():
                raise NonEmptyTargetError(f"Target master key file {mk_target} already exists; pass --force to overwrite.")

        # Validate every relative destination stays strictly inside target_dir and prepare staging writes
        rel_writes: list[tuple[str, bytes]] = []
        for arcname, data in entries.items():
            if not arcname.startswith("project/"):
                continue
            rel = arcname[len("project/"):]
            dest = (target_dir / rel).resolve()
            if dest != target_dir and target_dir not in dest.parents:
                raise BackupTraversalError(f"Refused destination outside target project: {arcname!r}")
            rel_writes.append((rel, data))

        target_dir.parent.mkdir(parents=True, exist_ok=True)
        stage_root = Path(
            tempfile.mkdtemp(prefix=f".{target_dir.name}.restore-tmp-", dir=str(target_dir.parent))
        )
        stage_proj = stage_root / "project"
        stage_proj.mkdir(parents=True, exist_ok=True)
        stage_vault = stage_root / "vault.json"

        try:
            for rel, data in rel_writes:
                stage_dest = (stage_proj / rel).resolve()
                if stage_dest != stage_proj and stage_proj not in stage_dest.parents:
                    raise BackupTraversalError(f"Refused staged destination outside staging dir: {rel!r}")
                atomic_write_bytes(stage_dest, data)

            has_vault_entry = "vault/vault.json" in entries
            if has_vault_entry:
                atomic_write_bytes(stage_vault, entries["vault/vault.json"], private=True)

            # Verify vault + audit chain inside staging folder BEFORE touching target_dir, vp, or mk_target
            vault_verify_path = stage_vault if has_vault_entry else vp
            storage = await open_storage(str(stage_proj), backend="file", vault_path=str(vault_verify_path)) \
                if workspace_id == "default" else None  # 6.5: a workspace folder carries its own marker
            try:
                if verify_mk is not None:
                    vmk = verify_mk if workspace_id == "default" else derive_master_key(verify_mk, workspace_id, "vault")
                    vault_entries = verify_vault_file(vault_verify_path, vmk,
                                                      legacy=verify_mk if workspace_id == "default" else None) \
                        if vault_verify_path.exists() else 0
                    if storage is not None:
                        a_store, a_anchor = audit_store_for(storage), audit_anchor_for(storage)
                    else:
                        from agentos.governance.audit.store import FileAnchorStore, FileAuditStore

                        a_store, a_anchor = FileAuditStore(str(stage_proj)), FileAnchorStore(str(stage_proj))
                    audit_res = await AuditLog(a_store, verify_mk.key, anchor=a_anchor).verify()
                    if audit_res.get("status") == "broken":
                        raise BackupIntegrityError(
                            f"Audit chain verification failed ({audit_res.get('reason') or 'tampered or broken chain'}); "
                            "restore aborted before modifying target."
                        )
                else:
                    vault_entries = 0
                    if has_vault_entry:
                        try:
                            vdata = json.loads(entries["vault/vault.json"].decode("utf-8"))
                            vault_entries = len(vdata) if isinstance(vdata, dict) else 0
                        except (ValueError, UnicodeDecodeError) as e:
                            raise BackupIntegrityError(f"Corrupt vault.json in archive: {e}") from e
                    audit_res = {
                        "status": "unverified",
                        "entries_checked": 0,
                        "reason": "master key missing (--allow-unverified)",
                    }
            finally:
                if storage is not None:
                    await storage.close()

            # Staging verified cleanly; perform atomic swap into target_dir, then write mk (if any) and vault LAST.
            pre_restore_dir: Optional[Path] = None
            removed_non_agentos: list[str] = []
            had_non_empty_target = _is_dir_non_empty(target_dir)
            if target_dir.exists():
                if had_non_empty_target:
                    owned = set(_ALLOWED_ENTITY_DIRS) | {".agentos", "agentos.config.yaml"}
                    removed_non_agentos = sorted(
                        child.name for child in target_dir.iterdir() if child.name not in owned
                    )
                    pre_restore_dir = _next_pre_restore_dir(target_dir)
                    os.replace(target_dir, pre_restore_dir)
                else:
                    target_dir.rmdir()

            try:
                os.replace(stage_proj, target_dir)
                if mk_bytes is not None:
                    atomic_write_text(mk_target, mk_bytes.decode("ascii"), private=True, encoding="ascii")
                    master_key_restored = True
                if has_vault_entry:
                    atomic_write_bytes(vp, entries["vault/vault.json"], private=True)
            except Exception:
                # Roll back directory swap if replacement failed mid-commit
                if pre_restore_dir is not None and pre_restore_dir.exists() and not target_dir.exists():
                    os.replace(pre_restore_dir, target_dir)
                raise

            if removed_non_agentos and pre_restore_dir is not None:
                warnings.append(
                    f"WARNING: The following non-AgentOS item(s) were NOT backed up and remain only in "
                    f"{pre_restore_dir} (copy back manually if needed): {', '.join(removed_non_agentos)}"
                )

            return RestoreResult(
                backend="file",
                schema_version=int(manifest.get("schema_version") or 0),
                files_restored=len(rel_writes) + int(has_vault_entry),
                master_key_restored=master_key_restored,
                audit_verification=audit_res,
                vault_entries=vault_entries,
                pre_restore_dir=str(pre_restore_dir) if pre_restore_dir is not None else None,
                removed_non_agentos=removed_non_agentos,
                warnings=warnings,
            )
        finally:
            shutil.rmtree(stage_root, ignore_errors=True)

    # Mongo mode
    from agentos.security.vault import decrypt_secret
    from agentos.storage.models import EncryptedSecretRecord
    from agentos.storage.mongo.backup import backup_collections, count_mongo_documents, import_mongo_collections

    m = mongo_settings()
    if m is None:
        raise BackupError("MongoDB backup restore requires AGENTOS_MONGO_URI to be set")

    app_storage = await open_app_storage(resolve_project_dir(project_path))
    storage = app_storage
    if workspace_id != "default":
        from agentos.security.workspaces.root import StorageRoot

        root = StorageRoot.from_storage(app_storage)
        if await root.registry.get(workspace_id) is None:
            await app_storage.close()
            raise BackupError(f"Unknown workspace {workspace_id!r}: create it first, then restore into it")
        storage = root.storage(workspace_id)
    try:
        db = storage.runs._c.database
        sysdb = _backup_system_db(storage)
        db_name = getattr(db, "name", m[1])
        if not force:
            for cname in backup_collections(MONGO_COLLECTIONS, sysdb):
                if await count_mongo_documents(db, cname, sysdb) > 0:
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
        restored_count = await import_mongo_collections(db, payloads, MONGO_COLLECTIONS, force=force, system_db=sysdb)

        try:
            if mk_bytes is not None:
                atomic_write_text(mk_target, mk_bytes.decode("ascii"), private=True, encoding="ascii")
                master_key_restored = True

            if verify_mk is not None:
                creds = await storage.credentials.list()
                ws_mk = verify_mk if workspace_id == "default" else derive_master_key(verify_mk, workspace_id, "vault")
                for rec in creds:
                    try:
                        decrypt_secret(ws_mk, EncryptedSecretRecord.model_validate(rec))
                    except Exception:
                        if workspace_id != "default":
                            raise
                        decrypt_secret(verify_mk, EncryptedSecretRecord.model_validate(rec))  # pre-6.5 record
                audit_res = await AuditLog(
                    audit_store_for(storage),
                    verify_mk.key,
                    anchor=audit_anchor_for(storage),
                ).verify()
                if audit_res.get("status") == "broken":
                    raise BackupIntegrityError(
                        f"Audit chain verification failed ({audit_res.get('reason') or 'tampered or broken chain'})"
                    )
                vault_entries = len(creds)
            else:
                creds = await storage.credentials.list()
                vault_entries = len(creds)
                audit_res = {
                    "status": "unverified",
                    "entries_checked": 0,
                    "reason": "master key missing (--allow-unverified)",
                }
        except Exception as e:
            raise BackupIntegrityError(
                f"MongoDB restore imported {restored_count} collection(s) into database {db_name!r}, "
                f"then post-import verification failed: {e}. "
                f"Full multi-collection MongoDB rollback is not performed; database {db_name!r} currently holds "
                "the imported snapshot (re-restore from a clean archive or drop the affected collections)."
            ) from e

        return RestoreResult(
            backend="mongo",
            schema_version=int(manifest.get("schema_version") or 0),
            files_restored=restored_count,
            master_key_restored=master_key_restored,
            audit_verification=audit_res,
            vault_entries=vault_entries,
            warnings=warnings,
        )
    finally:
        await app_storage.close()
