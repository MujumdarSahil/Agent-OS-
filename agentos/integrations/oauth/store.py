"""5.1 OAuth storage: File (Standalone) and Mongo (Platform) adapters over the shared doc stores (3.3 notify pattern).

Collections / files: oauth_apps, oauth_connections, oauth_pending, oauth_cursors. ``delete`` is atomic in both
adapters, which is what makes a ``state`` single-use (consume = delete-if-present); ``update`` is a
compare-and-set (Mongo ``_v``; File: under the store lock), which fences concurrent token refreshes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from agentos.integrations.oauth.models import InboxCursor, OAuthApp, OAuthConnection, PendingAuth

MONGO_COLLECTIONS = ("oauth_apps", "oauth_connections", "oauth_pending", "oauth_cursors")


class OAuthStore:
    def __init__(self, apps: Any, connections: Any, pending: Any, cursors: Any) -> None:
        self.apps = apps
        self.connections = connections
        self.pending = pending
        self.cursors = cursors

    # ------------------------------------------------------------------ apps
    async def list_apps(self) -> list[OAuthApp]:
        return sorted((OAuthApp.model_validate(d) for d in await self.apps.list()), key=lambda a: a.id)

    async def get_app(self, app_id: str) -> Optional[OAuthApp]:
        d = await self.apps.get(app_id)
        return OAuthApp.model_validate(d) if d else None

    async def put_app(self, app: OAuthApp) -> None:
        await self.apps.put(app.model_dump())

    async def create_app(self, app: OAuthApp) -> bool:
        return await self.apps.insert_if_absent(app.model_dump())

    async def delete_app(self, app_id: str) -> bool:
        return await self.apps.delete(app_id)

    # ------------------------------------------------------------------ connections
    async def list_connections(self) -> list[OAuthConnection]:
        out = [OAuthConnection.model_validate(d) for d in await self.connections.list()]
        return sorted(out, key=lambda c: (c.created_at, c.id))

    async def get_connection(self, conn_id: str) -> Optional[OAuthConnection]:
        d = await self.connections.get(conn_id)
        return OAuthConnection.model_validate(d) if d else None

    async def put_connection(self, conn: OAuthConnection) -> None:
        await self.connections.put(conn.model_dump())

    async def update_connection(self, conn_id: str, fn: Any) -> Optional[OAuthConnection]:
        def wrap(d: dict[str, Any]) -> Optional[dict[str, Any]]:
            new = fn(OAuthConnection.model_validate(d))
            return new.model_dump() if new is not None else None

        d = await self.connections.update(conn_id, wrap)
        return OAuthConnection.model_validate(d) if d else None

    async def delete_connection(self, conn_id: str) -> bool:
        return await self.connections.delete(conn_id)

    # ------------------------------------------------------------------ pending authorizations
    async def put_pending(self, p: PendingAuth) -> None:
        await self.pending.put(p.model_dump())

    async def consume_pending(self, state_hash: str) -> Optional[PendingAuth]:
        """Single use: read then atomically delete; only the caller whose delete succeeded gets the record."""
        d = await self.pending.get(state_hash)
        if not d:
            return None
        if not await self.pending.delete(state_hash):
            return None  # a concurrent callback consumed it first
        return PendingAuth.model_validate(d)

    async def prune_pending(self, now: float) -> list[str]:
        gone = []
        for d in await self.pending.list():
            if float(d.get("expires_ts") or 0) < now and await self.pending.delete(d["id"]):
                gone.append(d["id"])
        return gone

    # ------------------------------------------------------------------ inbox cursors
    async def get_cursor(self, cursor_id: str) -> Optional[InboxCursor]:
        d = await self.cursors.get(cursor_id)
        return InboxCursor.model_validate(d) if d else None

    async def put_cursor(self, c: InboxCursor) -> None:
        await self.cursors.put(c.model_dump())


def oauth_store_for(storage: Any) -> OAuthStore:
    """One store per storage object (so the file backend's locks are shared by every caller)."""
    cached = getattr(storage, "_oauth_store", None)
    if cached is not None:
        return cached
    store = _new_store(storage)
    try:
        storage._oauth_store = store
    except AttributeError:  # pragma: no cover
        pass
    return store


class _LazyMongoDocs:
    """Resolves the collection on first use (server start must not touch OAuth collections)."""

    def __init__(self, db: Any, name: str) -> None:
        self._db, self._name, self._docs = db, name, None

    def __getattr__(self, attr: str) -> Any:
        if self._docs is None:
            from agentos.storage.mongo.notify import MongoDocs

            self._docs = MongoDocs(getattr(self._db, self._name))
        return getattr(self._docs, attr)


def _new_store(storage: Any) -> OAuthStore:
    if getattr(storage, "backend", "file") == "mongo":
        db = storage.runs._c.database
        return OAuthStore(*(_LazyMongoDocs(db, c) for c in MONGO_COLLECTIONS))
    from agentos.integrations.notify.store import FileDocs

    base = Path(storage.location) / ".agentos" / "state"
    return OAuthStore(*(FileDocs(base / f"{c}.json") for c in MONGO_COLLECTIONS))
