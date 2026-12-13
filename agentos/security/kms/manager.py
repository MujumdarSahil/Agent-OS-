"""6.6a: per-scope data keys (DKs) wrapped by an external key, cached in memory with a short TTL.

Scopes: every workspace id, plus ``_system`` (access service, MFA, the instance audit chain, backup manifest HMAC).
A DK replaces the master key as the input of every existing derivation (``agentos/security/workspaces/keys.py``, the audit
chain, CSRF, PII, erasure), so purpose keys are unchanged when a DK equals today's master key (adopted keys).

Keyring: one record per scope in the system store (``FileDocs`` / ``MongoDocs``):
``{"id": scope, "scope": scope, "versions": [{"v", "state": active|pending|retired, "provider", "key_id",
"wrapped": b64, "local_wrapped"?: b64, "created_at", "created_by"}]}``. Only ciphertext is stored.

Modes:
- ``local`` (default): a scope without a record uses the local master key bytes (today's behaviour, no migration).
  A scope with a record is unwrapped with the local master key.
- ``kms``: every scope must have an active version from the configured provider; a missing scope fails closed
  (``no_data_key``), except ``ensure_scope`` for a newly created workspace.

The plaintext DK lives only in ``_cache`` (memory) for ``ttl`` seconds; key holders resolve through a handle on use.
Nothing here logs or returns key material; errors carry provider, key id, scope and a code.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Iterable, Optional

from agentos.security.kms.providers import DK_BYTES, KeyProvider, KeyUnavailableError, LocalProvider

log = logging.getLogger(__name__)

SYSTEM_SCOPE = "_system"
DEFAULT_TTL_S = 300.0
MIN_TTL_S, MAX_TTL_S = 30.0, 3600.0


def key_bytes(key: Any) -> bytes:
    """Bytes of a key or key handle (``MasterKey``, ``ScopeKey``, ``DerivedKey`` or raw bytes), resolved now."""
    if isinstance(key, (bytes, bytearray)):
        return bytes(key)
    return bytes(key.key)


def _kid(raw: bytes) -> str:
    return "kek-" + hashlib.sha256(raw).hexdigest()[:16]  # same formula as MasterKey.key_id


class ScopeKey:
    """A ``MasterKey``-compatible handle for one scope's DK: ``.key`` resolves through the manager's cache on every
    use, so an expired cache entry is re-unwrapped (and fails closed if the KMS is unavailable)."""

    __slots__ = ("_mgr", "scope")

    def __init__(self, mgr: "KeyManager", scope: str) -> None:
        self._mgr = mgr
        self.scope = scope

    @property
    def key(self) -> bytes:
        return self._mgr.data_key(self.scope)

    @property
    def key_id(self) -> str:
        return _kid(self.key)

    def to_b64(self) -> str:
        raise KeyUnavailableError(self._mgr.provider.name, self._mgr.provider.key_id, "export_refused", self.scope)

    def __repr__(self) -> str:  # never key material
        return f"ScopeKey(scope={self.scope!r})"


class DerivedKey:
    """Lazy ``MasterKey``-compatible purpose key: ``derive_key_bytes(parent.key, workspace, purpose)`` on each use."""

    __slots__ = ("_parent", "workspace_id", "purpose")

    def __init__(self, parent: Any, workspace_id: str, purpose: str) -> None:
        self._parent, self.workspace_id, self.purpose = parent, workspace_id, purpose

    @property
    def key(self) -> bytes:
        from agentos.security.workspaces.keys import derive_key_bytes

        return derive_key_bytes(key_bytes(self._parent), self.workspace_id, self.purpose)

    @property
    def key_id(self) -> str:
        return _kid(self.key)

    def __repr__(self) -> str:
        return f"DerivedKey(workspace={self.workspace_id!r}, purpose={self.purpose!r})"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def ttl_from_env() -> float:
    raw = os.environ.get("AGENTOS_KMS_CACHE_TTL_S")
    try:
        ttl = float(raw) if raw else DEFAULT_TTL_S
    except ValueError:
        ttl = DEFAULT_TTL_S
    return min(max(ttl, MIN_TTL_S), MAX_TTL_S)


def fallback_from_env() -> bool:
    return (os.environ.get("AGENTOS_KMS_FALLBACK_LOCAL") or "").strip().lower() in ("1", "true", "yes")


def keyring_docs_for(system: Any) -> Any:
    """The keyring collection in the system store (File: ``.agentos/state/keyring.json``; Mongo: ``keyring``)."""
    if getattr(system, "backend", "file") == "mongo":
        from agentos.storage.mongo.notify import MongoDocs

        return MongoDocs(system.db.keyring)
    from pathlib import Path

    from agentos.integrations.notify.store import FileDocs

    return FileDocs(Path(system.location) / ".agentos" / "state" / "keyring.json")


def kek_fingerprint(provider: Any) -> str:
    """Audit-safe reference to the external key (the audit log refuses long opaque strings such as key ARNs)."""
    return f"{provider.name}:{hashlib.sha256(str(provider.key_id).encode()).hexdigest()[:16]}"


def _active(rec: Optional[dict]) -> Optional[dict]:
    for v in (rec or {}).get("versions", []):
        if v.get("state") == "active":
            return v
    return None


class KeyManager:
    def __init__(self, docs: Any, provider: KeyProvider, *, local: Any = None, ttl: float = DEFAULT_TTL_S,
                 fallback: bool = False, clock: Callable[[], float] = time.monotonic,
                 on_event: Optional[Callable[[str, dict], None]] = None) -> None:
        self.docs = docs
        self.provider = provider
        self.local = local  # MasterKey or None (KMS mode after the local key was removed)
        self.mode = "local" if provider.name == "local" else "kms"
        self.ttl = ttl
        self._clock = clock
        self.on_event = on_event
        self.fallback: Optional[LocalProvider] = None
        if fallback and self.mode == "kms":
            if local is None:
                raise KeyUnavailableError(provider.name, provider.key_id, "fallback_without_local_key")
            self.fallback = LocalProvider(local)
        self._records: dict[str, dict] = {}
        self._cache: dict[str, tuple[bytes, float]] = {}
        self.fallback_uses = 0

    # ----------------------------------------------------------------- reading
    async def load(self) -> None:
        """(Re)load the keyring snapshot used by the synchronous key path; drops cached plaintext."""
        self._records = {r["id"]: r for r in await self.docs.list() if isinstance(r, dict) and r.get("id")}
        self._cache.clear()

    def load_sync(self) -> bool:
        """Snapshot for a File keyring at app construction (before any event loop); False for Mongo (the lifespan
        calls ``load``)."""
        loader = getattr(self.docs, "_load", None)
        if loader is None:
            return False
        self._records = {k: v for k, v in loader().items() if isinstance(v, dict)}
        self._cache.clear()
        return True

    def handle(self, scope: str) -> ScopeKey:
        return ScopeKey(self, scope)

    def invalidate(self) -> None:
        self._cache.clear()

    def data_key(self, scope: str) -> bytes:
        now = self._clock()
        hit = self._cache.get(scope)
        if hit is not None and hit[1] > now:
            return hit[0]
        dk = self._unwrap_active(scope)
        self._cache[scope] = (dk, now + self.ttl)
        return dk

    def _unwrap_active(self, scope: str) -> bytes:
        v = _active(self._records.get(scope))
        if v is None:
            if self.mode == "local" and self.local is not None:
                return bytes(self.local.key)  # legacy implicit: today's behaviour
            raise KeyUnavailableError(self.provider.name, self.provider.key_id, "no_data_key", scope)
        try:
            return self._unwrap_version(v, scope)
        except KeyUnavailableError as e:
            if self.fallback is not None and v.get("local_wrapped"):
                dk = self.fallback.unwrap(base64.b64decode(v["local_wrapped"]), scope)
                self.fallback_uses += 1
                log.warning("KMS unavailable (%s); data key for scope %r opened with the configured LOCAL fallback",
                            e.code, scope)
                self._emit("kms.fallback_used", {"scope": scope, "code": e.code})
                return dk
            raise

    def _provider_for(self, v: dict) -> KeyProvider:
        if v.get("provider") == self.provider.name:
            return self.provider
        if v.get("provider") == "local" and self.local is not None:
            return LocalProvider(self.local)
        raise KeyUnavailableError(self.provider.name, self.provider.key_id,
                                  f"keyring_wrapped_by_{v.get('provider')}")

    def _unwrap_version(self, v: dict, scope: str, provider: Optional[KeyProvider] = None) -> bytes:
        p = provider or self._provider_for(v)
        try:
            blob = base64.b64decode(v["wrapped"])
        except Exception:
            raise KeyUnavailableError(p.name, str(v.get("key_id")), "invalid_ciphertext", scope) from None
        dk = p.unwrap(blob, scope, v.get("key_id"))
        if len(dk) != DK_BYTES:
            raise KeyUnavailableError(p.name, str(v.get("key_id")), "invalid_ciphertext", scope)
        return dk

    def check(self, scopes: Iterable[str]) -> None:
        """Startup check: the configured key works (a wrong key id or a missing permission stops start-up even when
        older versions name another key) and every scope opens now (fails closed with a clear error otherwise)."""
        if self.mode == "kms":
            self.provider.health()
        for s in [SYSTEM_SCOPE, *scopes]:
            self.data_key(s)

    def status(self) -> dict[str, Any]:
        scopes = []
        for sid, rec in sorted(self._records.items()):
            scopes.append({"scope": sid, "versions": [
                {k: v.get(k) for k in ("v", "state", "provider", "key_id", "created_at", "created_by")}
                for v in rec.get("versions", [])]})
        return {"mode": self.mode, **self.provider.describe(), "cache_ttl_s": self.ttl,
                "fallback_local": self.fallback is not None, "fallback_uses": self.fallback_uses,
                "local_key_present": self.local is not None, "scopes": scopes}

    def _emit(self, action: str, detail: dict) -> None:
        if self.on_event is not None:
            try:
                self.on_event(action, detail)
            except Exception:  # pragma: no cover - auditing must not break key access
                log.exception("kms event sink failed")

    # ----------------------------------------------------------------- writing
    def _version(self, rec: dict, dk: bytes, scope: str, provider: KeyProvider, state: str, by: str) -> dict:
        n = max([v.get("v", 0) for v in rec.get("versions", [])] or [0]) + 1
        v = {"v": n, "state": state, "provider": provider.name, "key_id": provider.key_id,
             "wrapped": _b64(provider.wrap(dk, scope)), "created_at": _now(), "created_by": by}
        if self.fallback is not None and provider.name != "local":
            v["local_wrapped"] = _b64(self.fallback.wrap(dk, scope))
        return v

    async def ensure_scope(self, scope: str, by: str = "create") -> bool:
        """A newly created workspace gets a fresh random DK in KMS mode (local mode keeps today's behaviour)."""
        if self.mode == "local" or _active(self._records.get(scope)) is not None:
            return False
        rec = self._records.get(scope) or {"id": scope, "scope": scope, "versions": []}
        rec["versions"] = [v for v in rec["versions"] if v.get("state") != "pending"]
        rec["versions"].append(self._version(rec, os.urandom(DK_BYTES), scope, self.provider, "active", by))
        await self.docs.put(rec)
        self._records[scope] = rec
        self._emit("kms.scope_created", {"scope": scope, "kek_fingerprint": kek_fingerprint(self.provider)})
        return True

    async def rotate(self, *, by: str, scopes: Optional[Iterable[str]] = None,
                     audit: Optional[Callable[[str, dict], Awaitable[Any]]] = None) -> dict[str, Any]:
        """Rewrap every scope's DK under the configured key without changing any DK (no downtime).

        pending (written next to the active version) -> verify (unwraps to the same DK) -> flip per scope (pending
        becomes active, old active becomes retired). Retired versions stay until ``purge_retired``. A crash before
        the flip leaves pending versions that are ignored and replaced by the next rotation."""
        await self.load()
        targets = sorted(set(scopes) if scopes is not None else set(self._records))
        targets = [s for s in targets if _active(self._records.get(s)) is not None]

        async def _a(action: str, detail: dict) -> None:
            if audit is not None:
                await audit(action, detail)

        await _a("kms.rotate.start", {"scopes": len(targets), "kek_fingerprint": kek_fingerprint(self.provider), "by": by})
        digests: dict[str, bytes] = {}
        try:
            for s in targets:  # phase 1: pending
                rec = self._records[s]
                dk = self._unwrap_version(_active(rec), s)
                digests[s] = hashlib.sha256(dk).digest()
                rec["versions"] = [v for v in rec["versions"] if v.get("state") != "pending"]
                rec["versions"].append(self._version(rec, dk, s, self.provider, "pending", by))
                await self.docs.put(rec)
            for s in targets:  # phase 2: verify
                pend = next(v for v in self._records[s]["versions"] if v.get("state") == "pending")
                if not hmac.compare_digest(hashlib.sha256(self._unwrap_version(pend, s)).digest(), digests[s]):
                    raise KeyUnavailableError(self.provider.name, self.provider.key_id, "verify_failed", s)
            for s in targets:  # phase 3: flip
                rec = self._records[s]
                for v in rec["versions"]:
                    if v.get("state") == "active":
                        v["state"] = "retired"
                        v["retired_at"] = _now()
                for v in rec["versions"]:
                    if v.get("state") == "pending":
                        v["state"] = "active"
                await self.docs.put(rec)
                await _a("kms.rotate.scope", {"scope": s, "kek_fingerprint": kek_fingerprint(self.provider)})
        except KeyUnavailableError as e:
            await _a("kms.rotate.failed", {"code": e.code, "scope": e.scope})
            raise
        self.invalidate()
        await _a("kms.rotate.complete", {"scopes": len(targets), "kek_fingerprint": kek_fingerprint(self.provider)})
        return {"rotated": targets, "key_id": self.provider.key_id}

    async def purge_retired(self, *, by: str,
                            audit: Optional[Callable[[str, dict], Awaitable[Any]]] = None) -> int:
        """Drop retired versions (the admin confirmed the rotation)."""
        await self.load()
        n = 0
        for rec in self._records.values():
            keep = [v for v in rec["versions"] if v.get("state") != "retired"]
            if len(keep) != len(rec["versions"]):
                n += len(rec["versions"]) - len(keep)
                rec["versions"] = keep
                await self.docs.put(rec)
        if audit is not None:
            await audit("kms.rotate.purge_retired", {"versions": n, "by": by})
        return n


def key_manager_from_env(system: Any, *, create_local: bool = True) -> KeyManager:
    """The configured KeyManager over ``system``'s keyring (server start-up and the CLI).

    Local mode loads (or creates) the master key file exactly as before. KMS mode never creates a local key; a
    plaintext local key that is still present refuses to start unless the admin configured the local fallback
    explicitly (``AGENTOS_KMS_FALLBACK_LOCAL=1``). A File keyring is loaded now and, in KMS mode, ``_system`` and
    every scope in the keyring are unwrapped once (fail closed with a clear error)."""
    from agentos.security.kms.providers import provider_from_env
    from agentos.security.vault import MasterKey, default_master_key_path

    name = (os.environ.get("AGENTOS_KMS_PROVIDER") or "local").strip().lower()
    local = None
    if name == "local":
        local = MasterKey.load(create=create_local)
    else:
        if os.environ.get("AGENTOS_MASTER_KEY") or default_master_key_path().exists():
            local = MasterKey.load(create=False)
            if not fallback_from_env():
                raise KeyUnavailableError(name, (os.environ.get("AGENTOS_KMS_KEY_ID") or "").strip(),
                                          "plaintext_local_key_present (finish `agentos kms migrate` with "
                                          "--remove-local-key, or set AGENTOS_KMS_FALLBACK_LOCAL=1 explicitly)")
    km = KeyManager(keyring_docs_for(system), provider_from_env(local), local=local, ttl=ttl_from_env(),
                    fallback=fallback_from_env())
    if km.load_sync() and km.mode == "kms":
        km.check(sorted(s for s in km._records if s != SYSTEM_SCOPE))
    return km


async def migrate(*, docs: Any, source: KeyManager, target: KeyProvider, scopes: Iterable[str], by: str,
                  dry_run: bool = False, verify: Optional[Callable[[KeyManager], Awaitable[None]]] = None,
                  target_local: Any = None, fallback: bool = False,
                  audit: Optional[Callable[[str, dict], Awaitable[Any]]] = None) -> dict[str, Any]:
    """Move every scope's DK from ``source``'s wrapping to ``target`` (local <-> KMS, or KMS <-> KMS).

    DKs never change (adopted keys stay bit-identical), so vaults and audit chains keep opening. Steps: plan (dry run
    stops here) -> pending wraps -> unwrap check -> ``verify(preview_manager)`` (the caller opens every vault and
    verifies every audit chain with the target's keys; nothing is written yet) -> flip. Going to ``local``, a scope
    whose DK equals the local master key goes back to "no record" (today's layout), so a round trip is exact."""
    all_scopes = sorted({SYSTEM_SCOPE, *scopes})
    await source.load()
    plan = [{"scope": s, "from": (_active(source._records.get(s)) or {}).get("provider", "local(implicit)"),
             "to": target.name} for s in all_scopes]
    if dry_run:
        return {"dry_run": True, "plan": plan}
    if audit is not None:
        await audit("kms.migrate.start", {"to": target.name, "kek_fingerprint": kek_fingerprint(target), "scopes": len(all_scopes),
                                          "by": by})
    dks = {s: source.data_key(s) for s in all_scopes}  # fails closed if any scope does not open
    new_local = target_local if target.name == "local" else source.local
    tgt = KeyManager(docs, target, local=new_local, ttl=source.ttl, fallback=fallback and target.name != "local")
    staged: dict[str, dict] = {}
    for s in all_scopes:
        rec = {**(source._records.get(s) or {"id": s, "scope": s}), "versions": [
            dict(v) for v in (source._records.get(s) or {}).get("versions", []) if v.get("state") != "pending"]}
        drop = (target.name == "local" and new_local is not None
                and hmac.compare_digest(dks[s], bytes(new_local.key)))
        if not drop:
            pend = tgt._version(rec, dks[s], s, target, "pending", by)
            if not hmac.compare_digest(tgt._unwrap_version(pend, s, target), dks[s]):
                raise KeyUnavailableError(target.name, target.key_id, "verify_failed", s)
            rec["versions"].append(pend)
        staged[s] = {"rec": rec, "drop": drop}
    # verify with a manager that sees the staged versions as active (nothing written yet)
    preview = KeyManager(docs, target, local=new_local, ttl=source.ttl)
    for s, st in staged.items():
        if not st["drop"]:
            preview._records[s] = {**st["rec"], "versions": [
                dict(v, state="active") if v.get("state") == "pending" else dict(v, state="retired")
                for v in st["rec"]["versions"]]}
    if verify is not None:
        await verify(preview)
    for s, st in staged.items():  # flip
        if st["drop"]:
            await docs.delete(s)
            continue
        rec = st["rec"]
        for v in rec["versions"]:
            if v.get("state") == "active":
                v["state"] = "retired"
                v["retired_at"] = _now()
        for v in rec["versions"]:
            if v.get("state") == "pending":
                v["state"] = "active"
        await docs.put(rec)
    if audit is not None:
        await audit("kms.migrate.complete", {"to": target.name, "kek_fingerprint": kek_fingerprint(target),
                                             "scopes": len(all_scopes)})
    return {"dry_run": False, "plan": plan, "to": target.name, "key_id": target.key_id}
