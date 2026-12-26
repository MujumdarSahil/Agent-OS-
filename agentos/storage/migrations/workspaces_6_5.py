"""6.5 migration 005: existing data becomes workspace ``default``.

Mongo: every workspace collection (everything except the instance-wide ones) is re-keyed in place:
  1. the credential and PII token collections are copied to ``migration_backup_065_*`` first (instance-wide, never
     reachable from a workspace);
  2. indexes that do not lead with ``workspace_id`` are dropped (old global unique indexes would otherwise forbid
     the same flow id / webhook hash / audit prev_hash in two workspaces);
  3. each document without ``workspace_id`` is re-inserted as ``_id = {"w": "default", "k": <old _id>}``,
     ``workspace_id = "default"`` and the old document deleted (idempotent: a re-run after a crash finds the new
     document already there and only deletes the old one);
  4. the workspace-scoped indexes are created.
Both backends: vault entries and PII tokens of ``default`` still sealed under the raw master key are re-encrypted
under the keys derived for ``default`` (owner decision 2026-12-09). The File backend's data does not move (``default``
keeps the project layout); the runner's automatic pre-migration backup covers it.
"""

from __future__ import annotations

import logging
from typing import Any, Optional

log = logging.getLogger(__name__)

BACKUP_PREFIX = "migration_backup_065_"
SECRET_COLLECTIONS = ("credentials", "pii_tokens")


def _master_key() -> Any:
    from agentos.security.vault import MasterKey

    try:
        return MasterKey.load(create=False)
    except Exception:  # no master key: nothing can have been encrypted with it
        return None


async def preview(storage: Any) -> str:
    if getattr(storage, "backend", "file") == "mongo":
        return ("Would move every workspace collection to workspace 'default' (workspace_id field, workspace-scoped "
                "keys and indexes), back up the credential and PII token collections, and re-encrypt them under the "
                "'default' workspace keys")
    return "Would re-encrypt the vault and PII tokens of workspace 'default' under its derived keys (no files move)"


async def _rekey_mongo(raw_db: Any) -> tuple[int, int]:
    from agentos.storage.mongo.workspace import rekey_legacy_to_default  # pymongo stays inside the Mongo adapter

    return await rekey_legacy_to_default(raw_db, BACKUP_PREFIX, SECRET_COLLECTIONS)


async def _reencrypt_default(storage: Any, master: Any) -> tuple[int, int]:
    """(vault entries, PII tokens) re-encrypted from the raw master key to the 'default' derived keys."""
    from agentos.security.pii.tokens import COLLECTION, PiiTokenVault
    from agentos.security.vault import decrypt_secret, encrypt_secret
    from agentos.security.workspaces.keys import derive_master_key

    vkey = derive_master_key(master, "default", "vault")
    n_vault = 0
    records = await storage.credentials.list()
    vault_file = getattr(storage.credentials, "path", None)
    if vault_file is not None and any(r.key_id == master.key_id for r in records):
        # owner decision 2026-12-09: back up before re-encrypting (still ciphertext under the raw master key)
        import shutil
        from pathlib import Path

        src = Path(vault_file)
        dst = src.with_name(src.stem + ".pre-065" + src.suffix)
        if src.exists() and not dst.exists():
            shutil.copy2(src, dst)
    for rec in records:
        if rec.key_id != master.key_id:
            continue
        secret = decrypt_secret(master, rec)
        new = encrypt_secret(vkey, rec.name, secret, rec.provider)
        await storage.credentials.put(new.model_copy(update={"created_at": rec.created_at}))
        n_vault += 1

    if getattr(storage, "backend", "file") == "mongo":
        from agentos.integrations.oauth.store import _LazyMongoDocs

        docs: Any = _LazyMongoDocs(storage.runs._c.database, COLLECTION)
    else:
        from pathlib import Path

        from agentos.integrations.notify.store import FileDocs

        docs = FileDocs(Path(storage.location) / ".agentos" / "state" / f"{COLLECTION}.json")
    pkey = derive_master_key(master, "default", "pii").key
    pv = PiiTokenVault(docs, pkey, master.key)
    n_pii = 0
    for doc in await docs.list():
        if pv.needs_reencrypt(doc):
            await pv.reencrypt(doc)
            n_pii += 1
    return n_vault, n_pii


def _access(storage: Any) -> Any:
    from agentos.security.access import AccessService, access_store_for

    # the key only derives CSRF tokens, which a migration never issues
    return AccessService(access_store_for(storage), b"migration-006-no-csrf")


async def preview_members(storage: Any) -> str:
    return ("Would make every existing user an explicit member of workspace 'default' with their current role, and "
            "give the oldest enabled admin the instance super-admin flag if no user has it")


async def apply_members(storage: Any) -> str:
    svc = _access(storage)
    n = await svc.ensure_default_memberships()
    sa = await svc.ensure_super_admin()
    return (f"created {n} membership(s) in workspace 'default'; "
            + ("flagged one existing admin as super-admin" if sa else "super-admin unchanged"))


async def apply(storage: Any, master: Optional[Any] = None) -> str:
    from agentos.security.access.store import system_handle

    if getattr(storage, "workspace_id", "default") != "default":
        raise RuntimeError("migration 005 runs on workspace 'default' only")
    parts = []
    if getattr(storage, "backend", "file") == "mongo":
        raw = system_handle(storage).raw_db
        colls, moved = await _rekey_mongo(raw)
        from agentos.storage.mongo import ensure_indexes

        await ensure_indexes(storage.runs._c.database)
        parts.append(f"moved {moved} document(s) in {colls} collection(s) to workspace 'default'")
    master = master if master is not None else _master_key()
    if master is None:
        parts.append("no master key: nothing to re-encrypt")
    else:
        n_vault, n_pii = await _reencrypt_default(storage, master)
        parts.append(f"re-encrypted {n_vault} vault entr{'y' if n_vault == 1 else 'ies'} and {n_pii} PII token(s) "
                     "under the 'default' workspace keys")
    return "; ".join(parts)
