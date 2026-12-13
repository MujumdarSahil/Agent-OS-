"""6.5: the storage root of one AgentOS instance and its workspace registry.

``StorageRoot.storage(ws)`` returns the Storage bound to workspace ``ws`` (cached). Nothing here returns a Storage
that spans workspaces: the only unscoped handles are the instance-wide ``system`` handle (identity, system settings,
the registry) and, for schema migrations and the super-admin API, the raw Mongo database on that handle.

Workspace registry (instance-wide): File ``<project>/.agentos/state/workspaces.json``; Mongo collection
``workspaces``. Document: ``{"id", "name", "status": "active"|"archived", "created_at", "created_by"}``. Workspace
``default`` always exists (it is today's data, migration 005).
"""

from __future__ import annotations

import datetime as _dt
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from agentos.security.workspaces.ids import DEFAULT_WORKSPACE, validate_workspace_id

STATUSES = ("active", "archived")


class UnknownWorkspace(LookupError):
    """A workspace id that is not in the registry (or is archived, where active ones are required)."""


class WorkspaceExists(ValueError):
    pass


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


class WorkspaceRegistry:
    def __init__(self, docs: Any) -> None:
        self._docs = docs

    @staticmethod
    def _default_doc() -> Dict[str, Any]:
        return {"id": DEFAULT_WORKSPACE, "name": "Default", "status": "active", "created_at": None,
                "created_by": None}

    async def list(self, include_archived: bool = False) -> List[Dict[str, Any]]:
        docs = {d["id"]: d for d in await self._docs.list() if isinstance(d, dict) and d.get("id")}
        out = [docs.pop(DEFAULT_WORKSPACE, None) or self._default_doc()]
        out += sorted(docs.values(), key=lambda d: d["id"])
        return [d for d in out if include_archived or d.get("status", "active") == "active"]

    async def get(self, workspace_id: str) -> Optional[Dict[str, Any]]:
        validate_workspace_id(workspace_id)
        doc = await self._docs.get(workspace_id)
        if doc is None and workspace_id == DEFAULT_WORKSPACE:
            return self._default_doc()
        return doc

    async def require_active(self, workspace_id: str) -> Dict[str, Any]:
        doc = await self.get(workspace_id)
        if doc is None or doc.get("status", "active") != "active":
            raise UnknownWorkspace(workspace_id)
        return doc

    async def create(self, workspace_id: str, name: str, created_by: Optional[str] = None) -> Dict[str, Any]:
        validate_workspace_id(workspace_id)
        if workspace_id == DEFAULT_WORKSPACE:
            raise WorkspaceExists(workspace_id)
        name = (name or "").strip()[:80] or workspace_id
        doc = {"id": workspace_id, "name": name, "status": "active", "created_at": _now(), "created_by": created_by}
        if not await self._docs.insert_if_absent(doc):
            raise WorkspaceExists(workspace_id)
        return doc

    async def set_status(self, workspace_id: str, status: str) -> Dict[str, Any]:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        if workspace_id == DEFAULT_WORKSPACE and status != "active":
            raise ValueError("workspace 'default' cannot be archived")
        doc = await self.get(workspace_id)
        if doc is None:
            raise UnknownWorkspace(workspace_id)
        doc = {**doc, "status": status}
        await self._docs.put(doc)
        return doc


def registry_for(system: Any) -> WorkspaceRegistry:
    if getattr(system, "backend", "file") == "mongo":
        from agentos.storage.mongo.notify import MongoDocs

        return WorkspaceRegistry(MongoDocs(system.db.workspaces))
    from agentos.integrations.notify.store import FileDocs

    return WorkspaceRegistry(FileDocs(Path(system.location) / ".agentos" / "state" / "workspaces.json"))


class StorageRoot:
    """One instance's storage: per-workspace Storage objects, the system handle and the workspace registry."""

    def __init__(self, backend: str, *, project_path: Optional[str] = None, vault_path: Optional[str] = None,
                 raw_db: Any = None, closer: Optional[Callable[[], Any]] = None, system: Any = None) -> None:
        self.backend = backend
        self.project_path = project_path
        self._vault_path = vault_path
        self._raw_db = raw_db
        self._closer = closer
        self._cache: Dict[str, Any] = {}
        self._hooks: List[Callable[[Any], None]] = []
        self.system = system
        self.registry = registry_for(system)

    # -- construction ----------------------------------------------------------------------------------------------
    @classmethod
    def from_storage(cls, storage: Any) -> "StorageRoot":
        """The root of an already opened (workspace-bound) Storage; that Storage becomes its workspace's entry."""
        from agentos.security.access.store import system_handle

        system = system_handle(storage)
        if getattr(storage, "backend", "file") == "mongo":
            root = cls("mongo", raw_db=system.raw_db, closer=getattr(storage, "_closer", None), system=system)
        else:
            vault = getattr(getattr(storage, "credentials", None), "path", None)
            if vault is not None and getattr(storage, "workspace_id", DEFAULT_WORKSPACE) != DEFAULT_WORKSPACE:
                vault = None  # a non-default Storage's vault path is derived; the root needs default's
            root = cls("file", project_path=system.location, vault_path=str(vault) if vault else None, system=system)
        root._cache[getattr(storage, "workspace_id", DEFAULT_WORKSPACE)] = storage
        return root

    # -- per-workspace storage -------------------------------------------------------------------------------------
    def storage(self, workspace_id: str) -> Any:
        validate_workspace_id(workspace_id)
        st = self._cache.get(workspace_id)
        if st is not None:
            return st
        if self.backend == "mongo":
            from agentos.storage.mongo import mongo_storage_for

            st = mongo_storage_for(self._raw_db, workspace_id)
        else:
            from agentos.storage.file import open_file_storage

            st = open_file_storage(self.project_path, vault_path=self._vault_path, workspace_id=workspace_id)
        for hook in self._hooks:
            hook(st)
        self._cache[workspace_id] = st
        return st

    def add_hook(self, hook: Callable[[Any], None]) -> None:
        """Run ``hook(storage)`` on every workspace Storage, those built already and those built later."""
        self._hooks.append(hook)
        for st in self._cache.values():
            hook(st)

    def built(self) -> List[tuple[str, Any]]:
        return list(self._cache.items())

    async def workspace_ids(self, include_archived: bool = False) -> List[str]:
        return [d["id"] for d in await self.registry.list(include_archived=include_archived)]

    async def close(self) -> None:
        if self._closer is not None:
            await self._closer()
            self._closer = None
