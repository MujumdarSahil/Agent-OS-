"""5.2 storage: File (Standalone) and Mongo (Platform) adapters over the shared doc stores (3.3 / 5.1 pattern).

``insert_if_absent`` (File: under the store lock; Mongo: unique ``_id``) is what makes a claim, a Slack replay key
and an identity link first-writer-wins across workers. ``delete`` is atomic, which makes an email reference
single-use (consume = delete-if-present).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from agentos.integrations.approvals.models import (
    ApprovalMessage,
    ApprovalRef,
    ApprovalSettings,
    Claim,
    IdentityLink,
    SlackConfig,
)

MONGO_COLLECTIONS = ("approval_settings", "approval_claims", "approval_messages", "identity_links",
                     "slack_replay", "approval_refs", "approval_config")
REPLAY_TTL_S = 600.0


class ApprovalStore:
    def __init__(self, settings: Any, claims: Any, messages: Any, links: Any, replay: Any, refs: Any,
                 config: Any) -> None:
        self.config = config
        self.settings = settings
        self.claims = claims
        self.messages = messages
        self.links = links
        self.replay = replay
        self.refs = refs

    # ------------------------------------------------------------------ Slack app config
    async def slack_config(self) -> SlackConfig:
        d = await self.config.get("slack")
        return SlackConfig.model_validate(d) if d else SlackConfig()

    async def put_slack_config(self, c: SlackConfig) -> None:
        await self.config.put(c.model_dump())

    # ------------------------------------------------------------------ settings
    async def get_settings(self, flow_id: str) -> ApprovalSettings:
        d = await self.settings.get(flow_id)
        return ApprovalSettings.model_validate(d) if d else ApprovalSettings(id=flow_id)

    async def put_settings(self, s: ApprovalSettings) -> None:
        await self.settings.put(s.model_dump())

    # ------------------------------------------------------------------ claims
    async def claim(self, c: Claim) -> bool:
        return await self.claims.insert_if_absent(c.model_dump())

    async def get_claim(self, cid: str) -> Optional[Claim]:
        d = await self.claims.get(cid)
        return Claim.model_validate(d) if d else None

    async def release_claim(self, cid: str) -> bool:
        return await self.claims.delete(cid)

    # ------------------------------------------------------------------ messages
    async def put_message(self, m: ApprovalMessage) -> None:
        await self.messages.put(m.model_dump())

    async def get_message(self, ref: str) -> Optional[ApprovalMessage]:
        d = await self.messages.get(ref) if isinstance(ref, str) and ref.startswith("apr_") and len(ref) < 64 else None
        return ApprovalMessage.model_validate(d) if d else None

    async def messages_for(self, run_id: str, node_id: Optional[str] = None) -> list[ApprovalMessage]:
        out = [ApprovalMessage.model_validate(d) for d in await self.messages.list()
               if d.get("run_id") == run_id and (node_id is None or d.get("node_id") == node_id)]
        return sorted(out, key=lambda m: m.created_ts)

    async def update_message(self, ref: str, fn: Any) -> Optional[ApprovalMessage]:
        def wrap(d: dict[str, Any]) -> Optional[dict[str, Any]]:
            new = fn(ApprovalMessage.model_validate(d))
            return new.model_dump() if new is not None else None

        d = await self.messages.update(ref, wrap)
        return ApprovalMessage.model_validate(d) if d else None

    # ------------------------------------------------------------------ identity links
    async def get_link(self, lid: str) -> Optional[IdentityLink]:
        d = await self.links.get(lid)
        return IdentityLink.model_validate(d) if d else None

    async def add_link(self, link: IdentityLink) -> bool:
        return await self.links.insert_if_absent(link.model_dump())

    async def remove_link(self, lid: str) -> bool:
        return await self.links.delete(lid)

    async def links_of(self, user_id: str) -> list[IdentityLink]:
        return [IdentityLink.model_validate(d) for d in await self.links.list() if d.get("user_id") == user_id]

    async def all_links(self) -> list[IdentityLink]:
        return sorted((IdentityLink.model_validate(d) for d in await self.links.list()), key=lambda x: x.id)

    # ------------------------------------------------------------------ Slack replay cache
    async def first_use(self, key: str, now: float) -> bool:
        """True the first time ``key`` (sha256 of timestamp + signature) is seen; prunes expired keys."""
        fresh = await self.replay.insert_if_absent({"id": key, "ts": now})
        for d in await self.replay.list():
            if float(d.get("ts") or 0) < now - REPLAY_TTL_S:
                await self.replay.delete(d["id"])
        return fresh

    # ------------------------------------------------------------------ email references
    async def put_ref(self, r: ApprovalRef) -> None:
        await self.refs.put(r.model_dump())

    async def get_ref(self, ref_hash: str) -> Optional[ApprovalRef]:
        d = await self.refs.get(ref_hash)
        return ApprovalRef.model_validate(d) if d else None

    async def consume_ref(self, ref_hash: str) -> Optional[ApprovalRef]:
        """Single use: only the caller whose delete succeeded gets the record."""
        d = await self.refs.get(ref_hash)
        if not d or not await self.refs.delete(ref_hash):
            return None
        return ApprovalRef.model_validate(d)


def approval_store_for(storage: Any) -> ApprovalStore:
    """One store per storage object (so the file backend's locks are shared by every caller)."""
    cached = getattr(storage, "_approval_store", None)
    if cached is not None:
        return cached
    store = _new_store(storage)
    try:
        storage._approval_store = store
    except AttributeError:  # pragma: no cover
        pass
    return store


def _new_store(storage: Any) -> ApprovalStore:
    if getattr(storage, "backend", "file") == "mongo":
        from agentos.integrations.oauth.store import _LazyMongoDocs

        db = storage.runs._c.database
        return ApprovalStore(*(_LazyMongoDocs(db, c) for c in MONGO_COLLECTIONS))
    from agentos.integrations.notify.store import FileDocs

    base = Path(storage.location) / ".agentos" / "state"
    return ApprovalStore(*(FileDocs(base / f"{c}.json") for c in MONGO_COLLECTIONS))
