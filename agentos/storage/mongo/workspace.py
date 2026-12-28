"""6.5: workspace isolation for the Mongo backend, enforced below every repository.

``WorkspaceDatabase(db, ws)`` hands out ``WorkspaceCollection`` objects. Every call made through one is rewritten so
it can only see and change documents of workspace ``ws``:

- every filter gets ``workspace_id == ws`` (a caller-supplied ``workspace_id`` for another workspace is refused);
- every written document is stamped ``workspace_id = ws``;
- ``_id`` is stored as ``{"w": ws, "k": <key>}`` so the same key (flow id, agent name, audit seq) in two workspaces
  never collides; callers keep using the plain key and get the plain key back;
- indexes are created with ``workspace_id`` as their first field, so unique constraints hold per workspace;
- read results have ``workspace_id`` removed and ``_id`` unwrapped; a document of another workspace reaching this
  layer raises ``CrossWorkspaceError`` (it cannot, given the filter; this is the second check);
- any collection method not implemented here raises (fail closed), so a new call site cannot bypass the filter;
- instance-wide collections (identity, system settings, schema, locks, the workspace list) are not reachable through
  a workspace database at all: ``GlobalCollectionError``. They are reached through ``SystemDatabase``.
"""

from __future__ import annotations

from typing import Any, Iterable, Optional

from agentos.security.workspaces.context import CrossWorkspaceError
from agentos.security.workspaces.ids import validate_workspace_id

WS_FIELD = "workspace_id"

# Instance-wide collections (owner decision 2026-12-09: identity + system only).
GLOBAL_COLLECTIONS = frozenset({
    # identity (3.4) and 6.4 SSO / SCIM / MFA
    "users", "usernames", "sessions", "api_tokens", "access_settings",
    "access_mfa", "access_mfa_used", "access_mfa_pending", "access_sso_pending", "access_sso_identities",
    "access_scim_tokens", "access_saml_replay", "access_scim_groups",
    # system
    "user_preferences",  # UI themes: per user, the same in every workspace
    "system_settings", "sandbox_settings", "schema_migrations", "leader_locks", "slack_replay",
    # 6.5
    "workspaces", "workspace_members", "system_audit", "system_audit_head", "system_audit_anchor",
    # 6.6a: wrapped data keys of every workspace (agentos.security.kms.keyring_docs_for reads it from the system DB)
    "keyring",
})

_ID_OPS_VALUE = {"$eq", "$ne", "$gt", "$gte", "$lt", "$lte"}
_ID_OPS_LIST = {"$in", "$nin"}


class GlobalCollectionError(RuntimeError):
    """An instance-wide collection was requested through a workspace-bound database."""


class UnsupportedWorkspaceOperation(RuntimeError):
    """A collection method or query shape the workspace layer cannot scope (fail closed)."""


class WorkspaceCollection:
    """One Mongo collection seen through one workspace."""

    def __init__(self, raw: Any, workspace_id: str, database: "WorkspaceDatabase") -> None:
        self._raw = raw
        self._ws = validate_workspace_id(workspace_id)
        self._database = database

    # -- identity -------------------------------------------------------------------------------------------------
    @property
    def name(self) -> str:
        return self._raw.name

    @property
    def database(self) -> "WorkspaceDatabase":
        return self._database

    @property
    def workspace_id(self) -> str:
        return self._ws

    async def index_information(self) -> Any:
        """Index metadata only (no documents): the same for every workspace, so it is safe to read here."""
        return await self._raw.index_information()

    def __getattr__(self, item: str) -> Any:
        raise UnsupportedWorkspaceOperation(
            f"collection method {item!r} is not available on a workspace-scoped collection ({self._raw.name})")

    def __repr__(self) -> str:
        return f"WorkspaceCollection({self._raw.name!r}, workspace={self._ws!r})"

    # -- key and filter rewriting ---------------------------------------------------------------------------------
    def _key(self, k: Any) -> dict[str, Any]:
        return {"w": self._ws, "k": k}

    def _id_cond(self, cond: Any) -> Any:
        if isinstance(cond, dict) and cond and all(isinstance(x, str) and x.startswith("$") for x in cond):
            out: dict[str, Any] = {}
            for op, val in cond.items():
                if op in _ID_OPS_VALUE:
                    out[op] = self._key(val)
                elif op in _ID_OPS_LIST:
                    out[op] = [self._key(v) for v in val]
                elif op == "$exists":
                    out[op] = val
                else:
                    raise UnsupportedWorkspaceOperation(f"_id operator {op!r} cannot be scoped to a workspace")
            return out
        return self._key(cond)

    def _map(self, flt: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in flt.items():
            if k == "_id":
                out["_id"] = self._id_cond(v)
            elif k in ("$and", "$or", "$nor"):
                out[k] = [self._map(dict(x)) for x in v]
            elif k == WS_FIELD:
                if v != self._ws:
                    raise CrossWorkspaceError(f"query for workspace {v!r} on a collection bound to {self._ws!r}")
            elif k in ("$where", "$expr", "$function"):
                raise UnsupportedWorkspaceOperation(f"query operator {k!r} cannot be scoped to a workspace")
            else:
                out[k] = v
        return out

    def _filter(self, flt: Any) -> dict[str, Any]:
        if flt is None:
            flt = {}
        elif not isinstance(flt, dict):  # pymongo allows find_one(<_id value>)
            flt = {"_id": flt}
        out = self._map(flt)
        _id = out.get("_id")
        if isinstance(_id, dict) and _id.get("w") == self._ws and set(_id) == {"w", "k"}:
            # Exact match on a wrapped key: the key itself names this workspace (no other workspace's document can
            # match), and an equality-only filter on _id keeps MongoDB's retry of a racing upsert (E11000) working.
            # Results are still checked by _doc_out.
            return out
        out[WS_FIELD] = self._ws
        return out

    def _doc_in(self, doc: dict[str, Any]) -> dict[str, Any]:
        d = dict(doc)
        if WS_FIELD in d and d[WS_FIELD] != self._ws:
            raise CrossWorkspaceError(f"document for workspace {d[WS_FIELD]!r} written to {self._ws!r}")
        if "_id" in d:
            d["_id"] = self._key(d["_id"])
        d[WS_FIELD] = self._ws
        return d

    def _doc_out(self, doc: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
        if doc is None:
            return None
        d = dict(doc)
        ws = d.pop(WS_FIELD, None)
        if ws != self._ws:
            raise CrossWorkspaceError(f"document of workspace {ws!r} reached a collection bound to {self._ws!r}")
        _id = d.get("_id")
        if isinstance(_id, dict) and set(_id) == {"w", "k"}:
            if _id["w"] != self._ws:
                raise CrossWorkspaceError(f"key of workspace {_id['w']!r} reached a collection bound to {self._ws!r}")
            d["_id"] = _id["k"]
        return d

    def _update(self, update: Any) -> dict[str, Any]:
        if not isinstance(update, dict):  # aggregation-pipeline updates could $set workspace_id from another field
            raise UnsupportedWorkspaceOperation("pipeline updates are not supported on workspace-scoped collections")
        out: dict[str, Any] = {}
        for op, fields in update.items():
            if not op.startswith("$"):
                raise UnsupportedWorkspaceOperation("update documents must use operators ($set, ...)")
            if op in ("$rename",):
                raise UnsupportedWorkspaceOperation(f"update operator {op!r} is not supported")
            if isinstance(fields, dict):
                if WS_FIELD in fields:
                    if op in ("$set", "$setOnInsert") and fields[WS_FIELD] == self._ws:
                        fields = {k: v for k, v in fields.items() if k != WS_FIELD}
                    else:
                        raise CrossWorkspaceError(f"update may not change {WS_FIELD}")
                if "_id" in fields:
                    if op == "$setOnInsert":
                        fields = {**fields, "_id": self._key(fields["_id"])}
                    elif op == "$set":
                        fields = {k: v for k, v in fields.items() if k != "_id"}  # _id is immutable; the filter has it
                    else:
                        raise UnsupportedWorkspaceOperation(f"update operator {op!r} on _id")
            out[op] = fields
        # every upsert stamps the workspace itself (an exact-_id filter no longer carries workspace_id, see _filter);
        # $setOnInsert is ignored by updates that match an existing document
        out["$setOnInsert"] = {**(out.get("$setOnInsert") or {}), WS_FIELD: self._ws}
        return out

    @staticmethod
    def _index_keys(keys: Any, direction: Any = 1) -> list[tuple[str, Any]]:
        if isinstance(keys, str):
            return [(keys, direction)]
        return [(k, v) for k, v in keys]

    # -- reads -----------------------------------------------------------------------------------------------------
    async def find_one(self, filter: Any = None, *args: Any, **kwargs: Any) -> Optional[dict[str, Any]]:
        return self._doc_out(await self._raw.find_one(self._filter(filter), *args, **kwargs))

    def find(self, filter: Any = None, *args: Any, **kwargs: Any) -> "WorkspaceCursor":
        return WorkspaceCursor(self._raw.find(self._filter(filter), *args, **kwargs), self)

    async def count_documents(self, filter: Any = None, **kwargs: Any) -> int:
        return await self._raw.count_documents(self._filter(filter), **kwargs)

    # -- writes ----------------------------------------------------------------------------------------------------
    async def insert_one(self, document: dict[str, Any], **kwargs: Any) -> Any:
        return await self._raw.insert_one(self._doc_in(document), **kwargs)

    async def insert_many(self, documents: Iterable[dict[str, Any]], **kwargs: Any) -> Any:
        return await self._raw.insert_many([self._doc_in(d) for d in documents], **kwargs)

    async def replace_one(self, filter: Any, replacement: dict[str, Any], **kwargs: Any) -> Any:
        return await self._raw.replace_one(self._filter(filter), self._doc_in(replacement), **kwargs)

    async def update_one(self, filter: Any, update: Any, **kwargs: Any) -> Any:
        return await self._raw.update_one(self._filter(filter), self._update(update), **kwargs)

    async def update_many(self, filter: Any, update: Any, **kwargs: Any) -> Any:
        return await self._raw.update_many(self._filter(filter), self._update(update), **kwargs)

    async def find_one_and_update(self, filter: Any, update: Any, *args: Any, **kwargs: Any) -> Any:
        return self._doc_out(await self._raw.find_one_and_update(self._filter(filter), self._update(update),
                                                                 *args, **kwargs))

    async def find_one_and_replace(self, filter: Any, replacement: dict[str, Any], *args: Any, **kwargs: Any) -> Any:
        return self._doc_out(await self._raw.find_one_and_replace(self._filter(filter), self._doc_in(replacement),
                                                                  *args, **kwargs))

    async def find_one_and_delete(self, filter: Any, *args: Any, **kwargs: Any) -> Any:
        return self._doc_out(await self._raw.find_one_and_delete(self._filter(filter), *args, **kwargs))

    async def delete_one(self, filter: Any, **kwargs: Any) -> Any:
        return await self._raw.delete_one(self._filter(filter), **kwargs)

    async def delete_many(self, filter: Any, **kwargs: Any) -> Any:
        return await self._raw.delete_many(self._filter(filter), **kwargs)

    # -- indexes ---------------------------------------------------------------------------------------------------
    async def create_index(self, keys: Any, **kwargs: Any) -> str:
        """Every index leads with ``workspace_id`` (unique constraints are per workspace)."""
        ks = self._index_keys(keys)
        if ks and ks[0][0] == "_id":
            return "_id_"
        if not ks or ks[0][0] != WS_FIELD:
            ks = [(WS_FIELD, 1)] + ks
        return await self._raw.create_index(ks, **kwargs)


class WorkspaceCursor:
    """A find() cursor whose documents are unwrapped (and checked) by the workspace collection."""

    def __init__(self, raw: Any, coll: WorkspaceCollection) -> None:
        self._raw = raw
        self._coll = coll

    def sort(self, *args: Any, **kwargs: Any) -> "WorkspaceCursor":
        self._raw = self._raw.sort(*args, **kwargs)
        return self

    def limit(self, n: int) -> "WorkspaceCursor":
        self._raw = self._raw.limit(n)
        return self

    def skip(self, n: int) -> "WorkspaceCursor":
        self._raw = self._raw.skip(n)
        return self

    def batch_size(self, n: int) -> "WorkspaceCursor":
        self._raw = self._raw.batch_size(n)
        return self

    async def to_list(self, length: Optional[int] = None) -> list[dict[str, Any]]:
        return [self._coll._doc_out(d) for d in await self._raw.to_list(length)]  # type: ignore[misc]

    def __aiter__(self) -> Any:
        return self._iter()

    async def _iter(self) -> Any:
        async for d in self._raw:
            yield self._coll._doc_out(d)


class WorkspaceDatabase:
    """A Mongo database seen through one workspace: only workspace-scoped collections."""

    def __init__(self, raw_db: Any, workspace_id: str) -> None:
        self._raw = raw_db
        self._ws = validate_workspace_id(workspace_id)
        self._colls: dict[str, WorkspaceCollection] = {}

    @property
    def name(self) -> str:
        return self._raw.name

    @property
    def workspace_id(self) -> str:
        return self._ws

    def get_collection(self, name: str) -> WorkspaceCollection:
        if name in GLOBAL_COLLECTIONS:
            raise GlobalCollectionError(f"collection {name!r} is instance-wide; it is not reachable from a workspace")
        c = self._colls.get(name)
        if c is None:
            c = self._colls[name] = WorkspaceCollection(self._raw[name], self._ws, self)
        return c

    def __getitem__(self, name: str) -> WorkspaceCollection:
        return self.get_collection(name)

    def __getattr__(self, name: str) -> WorkspaceCollection:
        if name.startswith("_"):
            raise AttributeError(name)
        if name in ("list_collection_names", "create_collection", "drop_collection", "command", "client",
                    "aggregate", "watch"):
            raise UnsupportedWorkspaceOperation(f"database method {name!r} is not available on a workspace database")
        return self.get_collection(name)


class SystemDatabase:
    """The instance-wide collections only (identity, system settings, schema, locks, workspace list)."""

    def __init__(self, raw_db: Any) -> None:
        self._raw = raw_db

    @property
    def name(self) -> str:
        return self._raw.name

    def get_collection(self, name: str) -> Any:
        if name not in GLOBAL_COLLECTIONS:
            raise UnsupportedWorkspaceOperation(f"collection {name!r} holds workspace data; use a workspace database")
        return self._raw[name]

    def __getitem__(self, name: str) -> Any:
        return self.get_collection(name)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return self.get_collection(name)


async def rekey_legacy_to_default(raw_db: Any, backup_prefix: str, secret_collections: tuple) -> tuple[int, int]:
    """Migration 005 (Mongo): every pre-6.5 document becomes workspace "default" (stamped, ``_id`` wrapped), old
    indexes that do not lead with ``workspace_id`` are dropped; the secret collections are copied to
    ``<backup_prefix><name>`` first. Idempotent (an interrupted run is finished by the next one)."""
    from pymongo.errors import DuplicateKeyError

    moved = 0
    colls = 0
    existing = set(await raw_db.list_collection_names())
    for name in secret_collections:
        bname = backup_prefix + name
        if name in existing and bname not in existing:
            docs = await raw_db[name].find({WS_FIELD: {"$exists": False}}).to_list(None)
            if docs:
                await raw_db[bname].insert_many(docs)
    names = [n for n in sorted(existing)
             if n not in GLOBAL_COLLECTIONS and not n.startswith("system.") and not n.startswith(backup_prefix)]
    for name in names:
        coll = raw_db[name]
        colls += 1
        info = await coll.index_information()
        for iname, spec in info.items():
            if iname == "_id_":
                continue
            keys = spec.get("key") or []
            if not keys or keys[0][0] != WS_FIELD:
                await coll.drop_index(iname)
        async for doc in coll.find({WS_FIELD: {"$exists": False}}):
            new = dict(doc)
            new["_id"] = {"w": "default", "k": doc["_id"]}
            new[WS_FIELD] = "default"
            try:
                await coll.insert_one(new)
            except DuplicateKeyError:
                pass  # moved by an interrupted earlier run
            await coll.delete_one({"_id": doc["_id"]})
            moved += 1
    return colls, moved
