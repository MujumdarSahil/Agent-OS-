"""6.6a: instance-level key operations shared by the CLI (``agentos kms ...``) and the API (rotate).

- ``verify_instance(root, km)``: every workspace vault opens (each secret decrypts, values discarded at once) and every
  audit chain (each workspace's and the instance chain) verifies, under ``km``'s keys.
- ``rotate_instance``: KEK rotation (rewrap, no DK change), audited in the instance chain.
- ``migrate_instance``: local <-> KMS (or KMS -> KMS): preflight, backup of every workspace first (refuses to go on if a
  backup fails), dry run, staged wraps verified by ``verify_instance`` before anything is switched, then the flip; the
  plaintext local master key is removed only on explicit confirmation.

Nothing here prints or returns key material.
"""

from __future__ import annotations

import datetime as _dt
import os
from pathlib import Path
from typing import Any, Optional

from agentos.security.kms.manager import SYSTEM_SCOPE, KeyManager, key_manager_from_env, migrate
from agentos.security.kms.providers import (
    AwsKmsProvider,
    AzureKeyVaultProvider,
    GcpKmsProvider,
    KeyProvider,
    KeyUnavailableError,
    LocalProvider,
    VaultTransitProvider,
)


class KeyOperationError(RuntimeError):
    """A key operation refused or failed; nothing was switched."""


async def open_root(project_path: Optional[str]) -> tuple[Any, Any]:
    from agentos.storage.locations import open_app_storage, resolve_project_dir
    from agentos.security.workspaces.root import StorageRoot

    st = await open_app_storage(resolve_project_dir(project_path))
    return st, StorageRoot.from_storage(st)


async def all_scopes(root: Any) -> list[str]:
    ids = set(await root.workspace_ids(include_archived=True))
    ids.add("default")
    return sorted(ids)


def system_audit(root: Any, km: KeyManager) -> Any:
    from agentos.governance.audit.log import system_audit_for

    return system_audit_for(root.system, km.handle(SYSTEM_SCOPE))


async def verify_instance(root: Any, km: KeyManager) -> dict[str, Any]:
    """Raise KeyOperationError unless every vault opens and every audit chain verifies under ``km``."""
    from agentos.governance.audit import AuditLog, audit_anchor_for, audit_store_for
    from agentos.security.vault import Vault
    from agentos.security.workspaces.keys import derive_master_key

    report: dict[str, Any] = {"workspaces": {}}
    for ws in await all_scopes(root):
        st = root.storage(ws)
        wk = km.handle(ws)
        vault = Vault(st.credentials, derive_master_key(wk, ws, "vault"), legacy_master=wk if ws == "default" else None)
        n = 0
        for info in await vault.list():
            try:
                await vault.reveal(info.name)  # decrypt and discard
            except Exception as e:
                raise KeyOperationError(f"workspace {ws!r}: vault entry {info.name!r} does not open "
                                        f"({type(e).__name__})") from None
            n += 1
        res = await AuditLog(audit_store_for(st), wk, anchor=audit_anchor_for(st)).verify()
        if res.get("status") not in ("ok", "empty"):
            raise KeyOperationError(f"workspace {ws!r}: audit chain does not verify ({res.get('status')}: "
                                    f"{res.get('reason')})")
        report["workspaces"][ws] = {"vault_entries": n, "audit": res.get("status"),
                                    "audit_entries": res.get("entries_checked")}
    res = await system_audit(root, km).verify()
    if res.get("status") not in ("ok", "empty"):
        raise KeyOperationError(f"instance audit chain does not verify ({res.get('status')}: {res.get('reason')})")
    report["system_audit"] = res.get("status")
    return report


def build_provider(name: str, key_id: Optional[str], local_master: Any = None) -> KeyProvider:
    name = (name or "").strip().lower()
    if name == "local":
        if local_master is None:
            raise KeyOperationError("local target needs a local master key")
        return LocalProvider(local_master)
    if not key_id:
        raise KeyOperationError(f"--key-id is required for provider {name!r}")
    cls = {"aws": AwsKmsProvider, "gcp": GcpKmsProvider, "azure": AzureKeyVaultProvider,
           "vault": VaultTransitProvider}.get(name)
    if cls is None:
        raise KeyOperationError(f"unknown provider {name!r}")
    return cls(key_id)


async def rotate_instance(root: Any, km: KeyManager, *, by: str, purge_retired: bool = False,
                          source: str = "cli") -> dict[str, Any]:
    audit = system_audit(root, km)

    async def _a(action: str, detail: dict) -> None:
        await audit.record(action, "keyring", str(detail.get("scope", "-")), details=detail, actor=by, source=source)

    res = await km.rotate(by=by, audit=_a)
    if purge_retired:
        res["purged_retired"] = await km.purge_retired(by=by, audit=_a)
    return res


async def migrate_instance(*, project_path: Optional[str], to: str, key_id: Optional[str], by: str,
                           dry_run: bool = False, backup_dir: Optional[str] = None,
                           passphrase: Optional[str] = None, remove_local_key: bool = False,
                           fallback: bool = False) -> dict[str, Any]:
    """Move the instance's data keys to ``to`` (see module docstring). ``source`` is the CURRENT configuration
    (``AGENTOS_KMS_PROVIDER`` ...); run with the server stopped or idle."""
    from agentos.storage.backup import create_backup
    from agentos.security.vault import MasterKey, default_master_key_path

    st, root = await open_root(project_path)
    try:
        source = key_manager_from_env(root.system)  # local mode: creates the key as a first start would
        await source.load()
        scopes = await all_scopes(root)
        target_local = None
        if to == "local":
            target_local = source.local or MasterKey.load(create=True)
        target = build_provider(to, key_id, target_local)
        if target.name == source.provider.name and target.key_id == source.provider.key_id:
            raise KeyOperationError("source and target are the same key; use `agentos kms rotate`")
        try:
            target.health()  # preflight: the target can wrap and unwrap
        except KeyUnavailableError as e:
            raise KeyOperationError(f"target key manager not usable: {e}") from None
        if dry_run:
            res = await migrate(docs=source.docs, source=source, target=target, scopes=scopes, by=by, dry_run=True)
            return {**res, "backups": [], "local_key_removed": False}
        # backup first: every workspace; leaving local mode the default archive includes the local master key,
        # encrypted with the admin's passphrase (the only copy once the plaintext file is removed)
        leaving_local = source.mode == "local"
        if leaving_local and not passphrase:
            raise KeyOperationError("a backup passphrase is required when leaving local mode (the pre-migration "
                                    "backup carries the local master key, encrypted)")
        stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bdir = Path(backup_dir or (Path(st.location) / ".agentos" / "backups")).resolve()
        bdir.mkdir(parents=True, exist_ok=True)
        backups = []
        for ws in scopes:
            out = bdir / f"pre-kms-{stamp}-{ws}.agentos-backup"
            try:
                await create_backup(storage=root.storage(ws), out_path=str(out),
                                    include_master_key=leaving_local and ws == "default",
                                    passphrase=passphrase if leaving_local and ws == "default" else None)
            except Exception as e:
                raise KeyOperationError(f"backup of workspace {ws!r} failed; nothing was changed: {e}") from None
            backups.append(str(out))

        async def _a(action: str, detail: dict) -> None:
            await system_audit(root, source).record(action, "keyring", "-", details=detail, actor=by, source="cli")

        async def _verify(preview: KeyManager) -> None:
            await verify_instance(root, preview)

        res = await migrate(docs=source.docs, source=source, target=target, scopes=scopes, by=by, verify=_verify,
                            target_local=target_local, fallback=fallback, audit=_a)
        removed = False
        if leaving_local and remove_local_key:
            if os.environ.get("AGENTOS_MASTER_KEY"):
                raise KeyOperationError("migration done, but the local key comes from AGENTOS_MASTER_KEY: unset it "
                                        "yourself (AgentOS cannot remove an environment variable)")
            p = default_master_key_path()
            if p.exists():
                p.unlink()
                removed = True
        return {**res, "backups": backups, "local_key_removed": removed}
    finally:
        await st.close()


async def status_instance(project_path: Optional[str]) -> dict[str, Any]:
    st, root = await open_root(project_path)
    try:
        km = key_manager_from_env(root.system, create_local=False)
        await km.load()
        out = km.status()
        try:
            km.provider.health()
            out["health"] = "ok"
        except KeyUnavailableError as e:
            out["health"] = e.code
        return out
    finally:
        await st.close()
