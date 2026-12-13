"""Document stores for 3.4 access (users, username claims, sessions, API tokens, settings).

File backend: ``<project>/.agentos/state/access_<name>.json`` (atomic writes, one lock per file; reuses the 3.3
FileDocs). Mongo backend: collections ``users``, ``usernames``, ``sessions``, ``api_tokens``, ``access_settings``
(reuses the 3.3 MongoDocs). Username uniqueness is a claim document keyed by the lower-case username, created with
``insert_if_absent`` (atomic in both backends), so two concurrent creates cannot both win.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


class AccessStore:
    # 6.4 stores (keyword arguments so 3.4 callers that build an AccessStore by position keep working; when not given,
    # in-memory stores are used, which is fine for the unit tests that never touch SSO / MFA).
    EXTRA = ("mfa", "mfa_used", "mfa_pending", "sso_pending", "sso_identities", "scim_tokens", "saml_replay",
             "scim_groups")

    def __init__(self, users: Any, usernames: Any, sessions: Any, tokens: Any, settings: Any, *,
                 members: Any = None, **extra: Any) -> None:
        self.users = users
        self.usernames = usernames
        self.sessions = sessions
        self.tokens = tokens
        self.settings = settings
        # 6.5: workspace memberships {"id": "<ws>:<user_id>", "workspace_id", "user_id", "role", "added_ts",
        # "added_by"} (instance-wide: Mongo "workspace_members", File state/workspace_members.json)
        self.members = members or _MemoryDocs()
        unknown = set(extra) - set(self.EXTRA)
        if unknown:
            raise TypeError(f"unknown access stores: {sorted(unknown)}")
        for name in self.EXTRA:
            setattr(self, name, extra.get(name) or _MemoryDocs())


class _MemoryDocs:
    """Same interface as FileDocs / MongoDocs, in memory (only when a caller did not pass a store)."""

    def __init__(self) -> None:
        self._d: dict[str, dict[str, Any]] = {}

    async def get(self, id_: str) -> Any:
        d = self._d.get(id_)
        return dict(d) if d is not None else None

    async def list(self) -> list[dict[str, Any]]:
        return [dict(d) for d in self._d.values()]

    async def put(self, doc: dict[str, Any]) -> None:
        self._d[doc["id"]] = dict(doc)

    async def insert_if_absent(self, doc: dict[str, Any]) -> bool:
        if doc["id"] in self._d:
            return False
        self._d[doc["id"]] = dict(doc)
        return True

    async def delete(self, id_: str) -> bool:
        return self._d.pop(id_, None) is not None


def system_handle(storage: Any) -> Any:
    """6.5: the instance-wide handle of a Storage (identity is not workspace data). A Storage built directly by a
    test without one: its own location is the instance (File backend only)."""
    from agentos.storage.ports import SystemHandle

    if isinstance(storage, SystemHandle):
        return storage
    sys_h = getattr(storage, "system", None)
    if sys_h is not None:
        return sys_h

    if getattr(storage, "backend", "file") == "mongo":
        raise RuntimeError("a Mongo Storage without a system handle cannot reach the instance-wide stores")
    return SystemHandle(backend="file", location=storage.location)


def access_store_for(storage: Any) -> AccessStore:
    """Users, sessions, API tokens, SSO / SCIM / MFA: instance-wide (6.5 owner decision), never per workspace."""
    storage = system_handle(storage)
    if getattr(storage, "backend", "file") == "mongo":
        from agentos.storage.mongo.notify import MongoDocs

        db = storage.db
        # 6.4: mfa / mfa_used / mfa_pending / sso_pending / sso_identities / scim_tokens / saml_replay / scim_groups
        return AccessStore(MongoDocs(db.users), MongoDocs(db.usernames), MongoDocs(db.sessions),
                           MongoDocs(db.api_tokens), MongoDocs(db.access_settings),
                           members=MongoDocs(db.workspace_members),
                           **{n: MongoDocs(getattr(db, f"access_{n}")) for n in AccessStore.EXTRA})
    from agentos.integrations.notify.store import FileDocs

    base = Path(storage.location) / ".agentos" / "state"
    return AccessStore(FileDocs(base / "access_users.json"), FileDocs(base / "access_usernames.json"),
                       FileDocs(base / "access_sessions.json"), FileDocs(base / "access_tokens.json"),
                       FileDocs(base / "access_settings.json"),
                       members=FileDocs(base / "workspace_members.json"),
                       **{n: FileDocs(base / f"access_{n}.json") for n in AccessStore.EXTRA})
