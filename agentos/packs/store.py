"""5.3 storage: installed packs, pack policy entries (D5, owner decision 1A), prompt templates (2A) and the
publisher trust store. File (Standalone) and Mongo (Platform) adapters over the shared doc stores (3.3/5.1/5.2).
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

MONGO_COLLECTIONS = ("packs_installed", "pack_policy", "prompt_templates", "pack_trusted_keys")

EntryState = Literal["pending", "approved", "rejected", "deactivated"]


class TrustedKey(BaseModel):
    id: str  # fingerprint
    publisher: str = Field(min_length=1, max_length=200)
    public_key: str  # base64 raw
    active: bool = True
    added_by: Optional[str] = None
    added_ts: float = Field(default_factory=time.time)
    removed_by: Optional[str] = None
    removed_ts: Optional[float] = None


class PackPolicyEntry(BaseModel):
    """One policy proposal of one pack. Only ``approved`` entries reach the live policy."""
    id: str
    pack_id: str
    key: str
    kind: str
    value: str
    list: Optional[str] = None
    internal: bool = False
    reason: str = ""
    state: EntryState = "pending"
    decided_by: Optional[str] = None
    decided_ts: Optional[float] = None
    created_ts: float = Field(default_factory=time.time)

    @staticmethod
    def make_id(pack_id: str, key: str) -> str:
        return f"{pack_id}:{hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]}"


class PromptTemplate(BaseModel):
    id: str
    name: str
    text: str
    pack_id: Optional[str] = None
    source: str = "pack"  # pack | skill | manual
    integrity: Literal["untrusted"] = "untrusted"  # third-party text: never trusted (labels)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    created_ts: float = Field(default_factory=time.time)


class InstalledPack(BaseModel):
    id: str
    name: str
    version: str
    publisher: str
    sha256: str
    signature: dict[str, Any] = Field(default_factory=dict)
    manifest: dict[str, Any] = Field(default_factory=dict)
    flows: list[str] = Field(default_factory=list)
    templates: list[str] = Field(default_factory=list)
    flowtests: list[str] = Field(default_factory=list)
    kb_id: Optional[str] = None
    mcp_servers: list[dict[str, Any]] = Field(default_factory=list)  # {name, sha256, state}
    # acknowledged permission items (sinks, destinations, scopes, model capabilities, mcp) -> state
    items: dict[str, dict[str, Any]] = Field(default_factory=dict)
    setup: dict[str, Any] = Field(default_factory=dict)  # secrets provided (names), model choices, last test result
    installed_by: Optional[str] = None
    installed_ts: float = Field(default_factory=time.time)
    upgraded_ts: Optional[float] = None
    history: list[dict[str, Any]] = Field(default_factory=list)
    # F1: its secrets are stored under pack.<id>.<NAME> (False: installed before that, migrated at workspace start)
    secrets_namespaced: bool = False


class PackStore:
    def __init__(self, installed: Any, policy: Any, templates: Any, keys: Any) -> None:
        self.installed = installed
        self.policy = policy
        self.templates = templates
        self.keys = keys

    # ---------------------------------------------------------------- installed packs
    async def get_pack(self, pid: str) -> Optional[InstalledPack]:
        d = await self.installed.get(pid)
        return InstalledPack.model_validate(d) if d else None

    async def list_packs(self) -> list[InstalledPack]:
        return sorted((InstalledPack.model_validate(d) for d in await self.installed.list()), key=lambda p: p.id)

    async def put_pack(self, p: InstalledPack) -> None:
        await self.installed.put(p.model_dump(mode="json"))

    async def delete_pack(self, pid: str) -> bool:
        return await self.installed.delete(pid)

    # ---------------------------------------------------------------- policy entries
    async def entries(self, pack_id: Optional[str] = None) -> list[PackPolicyEntry]:
        out = [PackPolicyEntry.model_validate(d) for d in await self.policy.list()]
        if pack_id is not None:
            out = [e for e in out if e.pack_id == pack_id]
        return sorted(out, key=lambda e: (e.pack_id, e.kind, e.value))

    async def get_entry(self, eid: str) -> Optional[PackPolicyEntry]:
        d = await self.policy.get(eid)
        return PackPolicyEntry.model_validate(d) if d else None

    async def put_entry(self, e: PackPolicyEntry) -> None:
        await self.policy.put(e.model_dump(mode="json"))

    async def delete_entry(self, eid: str) -> bool:
        return await self.policy.delete(eid)

    async def approved_entries(self) -> list[PackPolicyEntry]:
        return [e for e in await self.entries() if e.state == "approved"]

    # ---------------------------------------------------------------- templates
    async def get_template(self, tid: str) -> Optional[PromptTemplate]:
        d = await self.templates.get(tid)
        return PromptTemplate.model_validate(d) if d else None

    async def list_templates(self) -> list[PromptTemplate]:
        return sorted((PromptTemplate.model_validate(d) for d in await self.templates.list()), key=lambda t: t.id)

    async def put_template(self, t: PromptTemplate) -> None:
        await self.templates.put(t.model_dump(mode="json"))

    async def delete_template(self, tid: str) -> bool:
        return await self.templates.delete(tid)

    # ---------------------------------------------------------------- trust store
    async def trusted_keys(self, include_removed: bool = False) -> list[TrustedKey]:
        out = [TrustedKey.model_validate(d) for d in await self.keys.list()]
        return sorted((k for k in out if include_removed or k.active), key=lambda k: k.publisher)

    async def get_key(self, fp: str) -> Optional[TrustedKey]:
        d = await self.keys.get(fp)
        return TrustedKey.model_validate(d) if d else None

    async def put_key(self, k: TrustedKey) -> None:
        await self.keys.put(k.model_dump(mode="json"))


def pack_store_for(storage: Any) -> PackStore:
    cached = getattr(storage, "_pack_store", None)
    if cached is not None:
        return cached
    store = _new_store(storage)
    try:
        storage._pack_store = store
    except AttributeError:  # pragma: no cover
        pass
    return store


def _new_store(storage: Any) -> PackStore:
    if getattr(storage, "backend", "file") == "mongo":
        from agentos.integrations.oauth.store import _LazyMongoDocs

        db = storage.runs._c.database
        return PackStore(*(_LazyMongoDocs(db, c) for c in MONGO_COLLECTIONS))
    from agentos.integrations.notify.store import FileDocs

    base = Path(storage.location) / ".agentos" / "state"
    return PackStore(*(FileDocs(base / f"{c}.json") for c in MONGO_COLLECTIONS))
