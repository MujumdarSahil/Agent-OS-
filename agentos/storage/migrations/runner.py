"""Numbered, idempotent schema migrations for File and Mongo storage backends (5.5).

Schema version is persisted in:
- File backend: ``<project>/.agentos/state/schema_version.json``
- Mongo backend: collection ``schema_migrations``, document ``_id = "schema_version"``

Migration 1 wraps the 4.3 environments migration (``agentos.engine.flows.environments.migrate_all``)
without changing its behaviour. Migration 2 ensures core state layout / Mongo indexes.
"""

from __future__ import annotations

import datetime as _dt
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

from agentos.storage.atomic import atomic_write_text


class MigrationError(RuntimeError):
    """Base error for schema migrations."""


class PendingMigrationsError(MigrationError):
    """Raised on Mongo server startup when migrations are pending."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    description: str
    preview: Callable[[Any], Awaitable[str]]
    apply: Callable[[Any], Awaitable[str]]


@dataclass
class MigrationPlan:
    current_version: int
    latest_version: int
    fresh_install: bool
    pending: list[tuple[int, str, str, str]] = field(default_factory=list)  # (version, name, description, preview)

    @property
    def has_pending(self) -> bool:
        return bool(self.pending)


@dataclass
class MigrationResult:
    from_version: int
    to_version: int
    applied: list[dict[str, Any]] = field(default_factory=list)
    backup_path: Optional[str] = None


def _utcnow_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ Schema store adapters


class FileSchemaStore:
    def __init__(self, project_path: str) -> None:
        self.path = Path(project_path) / ".agentos" / "state" / "schema_version.json"

    async def read(self) -> Optional[dict[str, Any]]:
        if not self.path.exists():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (ValueError, UnicodeDecodeError) as e:
            raise MigrationError(f"Corrupt schema_version.json at {self.path}: {e}") from e

    async def write(self, doc: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(self.path, json.dumps(doc, indent=2, sort_keys=True) + "\n")


class MongoSchemaStore:
    def __init__(self, coll: Any) -> None:
        self._c = coll

    async def read(self) -> Optional[dict[str, Any]]:
        doc = await self._c.find_one({"_id": "schema_version"})
        if not doc:
            return None
        d = dict(doc)
        d.pop("_id", None)
        return d

    async def write(self, doc: dict[str, Any]) -> None:
        await self._c.replace_one({"_id": "schema_version"}, {"_id": "schema_version", **doc}, upsert=True)


def schema_store_for(storage: Any) -> Any:
    """The schema version is instance-wide (6.5): the project folder / the ``schema_migrations`` collection."""
    from agentos.security.access.store import system_handle

    if getattr(storage, "backend", "file") == "mongo":
        return MongoSchemaStore(system_handle(storage).db.schema_migrations)
    if not getattr(storage, "location", None):
        raise MigrationError("File storage has no project location")
    return FileSchemaStore(system_handle(storage).location)


def _raw_db(storage: Any) -> Any:
    """Unscoped Mongo database for schema operations (collection lists, instance-wide indexes) only."""
    from agentos.security.access.store import system_handle

    raw = system_handle(storage).raw_db
    if raw is None:
        raise MigrationError("Mongo storage has no system database handle")
    return raw


# ------------------------------------------------------------------ Migrations


async def _preview_001_environments(storage: Any) -> str:
    if getattr(storage, "deployments", None) is None or getattr(storage, "flows", None) is None:
        return "0 flow(s) to migrate (no deployments/flows repo)"
    flows = await storage.flows.list_flows()
    need = 0
    for f in flows:
        if await storage.deployments.get_settings(f.id) is None:
            need += 1
    return f"Would migrate {need} pre-4.3 flow(s) to environment settings (production = latest published)"


async def _apply_001_environments(storage: Any) -> str:
    from agentos.engine.flows.environments import migrate_all

    n = await migrate_all(storage)
    return f"Migrated {n} pre-4.3 flow(s) to environment settings"


async def _preview_002_state_and_indexes(storage: Any) -> str:
    if getattr(storage, "backend", "file") == "mongo":
        return "Would ensure MongoDB collection indexes exist"
    return "Would ensure .agentos/state directory layout exists"


async def _apply_002_state_and_indexes(storage: Any) -> str:
    if getattr(storage, "backend", "file") == "mongo":
        from agentos.storage.mongo import ensure_indexes

        await ensure_indexes(storage.runs._c.database)
        return "Verified MongoDB collection indexes"
    state_dir = Path(storage.location) / ".agentos" / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    return "Verified .agentos/state directory layout"


async def _preview_003_oauth(storage: Any) -> str:
    if getattr(storage, "backend", "file") == "mongo":
        return ("Would create the OAuth collections and indexes (oauth_apps, oauth_connections, oauth_pending, "
                "oauth_cursors)")
    return "No change for file storage (OAuth state files are created on first use)"


async def _apply_003_oauth(storage: Any) -> str:
    """5.1: OAuth connections. Expired pending authorizations are pruned by the service on every start and refused at
    the callback; the expires_ts index only makes the prune cheap."""
    if getattr(storage, "backend", "file") != "mongo":
        return "No change for file storage"
    db = storage.runs._c.database  # workspace-scoped: the indexes below lead with workspace_id
    raw = _raw_db(storage)
    existing = set(await raw.list_collection_names())
    for name in ("oauth_apps", "oauth_connections", "oauth_pending", "oauth_cursors"):
        if name not in existing:
            await raw.create_collection(name)
    await db.oauth_connections.create_index("app_id")
    await db.oauth_cursors.create_index("connection_id")
    await db.oauth_pending.create_index("expires_ts")
    return "Created OAuth collections and indexes"


async def _preview_004_approvals(storage: Any) -> str:
    if getattr(storage, "backend", "file") == "mongo":
        return ("Would create the remote approval collections and indexes (approval_settings, approval_claims, "
                "approval_messages, identity_links, slack_replay, approval_refs, approval_config)")
    return "No change for file storage (approval state files are created on first use)"


async def _apply_004_approvals(storage: Any) -> str:
    """5.2: remote approvals. Claims and replay keys rely on the unique _id (insert_if_absent)."""
    if getattr(storage, "backend", "file") != "mongo":
        return "No change for file storage"
    from agentos.integrations.approvals.store import MONGO_COLLECTIONS as APPROVAL_COLLECTIONS

    db = storage.runs._c.database  # workspace-scoped: the indexes below lead with workspace_id
    raw = _raw_db(storage)
    existing = set(await raw.list_collection_names())
    for name in APPROVAL_COLLECTIONS:
        if name not in existing:
            await raw.create_collection(name)
    await db.approval_messages.create_index("run_id")
    await db.identity_links.create_index("user_id")
    await raw.slack_replay.create_index("ts")  # instance-wide (Slack request replay keys)
    await db.approval_refs.create_index("message_id")
    return "Created remote approval collections and indexes"


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="001_environments_4_3",
        description="Initialize 4.3 environment settings (production = latest published) for existing flows",
        preview=_preview_001_environments,
        apply=_apply_001_environments,
    ),
    Migration(
        version=2,
        name="002_state_and_indexes",
        description="Ensure storage state layout and indexes are initialized",
        preview=_preview_002_state_and_indexes,
        apply=_apply_002_state_and_indexes,
    ),
    Migration(
        version=3,
        name="003_oauth_5_1",
        description="Create OAuth connection storage (5.1)",
        preview=_preview_003_oauth,
        apply=_apply_003_oauth,
    ),
    Migration(
        version=4,
        name="004_remote_approvals_5_2",
        description="Create remote approval storage: Slack links, claims, approval messages (5.2)",
        preview=_preview_004_approvals,
        apply=_apply_004_approvals,
    ),
    Migration(
        version=5,
        name="005_workspaces_6_5",
        description="Existing data becomes workspace 'default'; default's secrets re-encrypted under its derived keys",
        preview=lambda s: _ws65().preview(s),
        apply=lambda s: _ws65().apply(s),
    ),
    Migration(
        version=6,
        name="006_workspace_members_6_5",
        description="Existing users become members of workspace 'default' with their current role; the oldest "
                    "enabled admin becomes the instance super-admin when there is none",
        preview=lambda s: _ws65().preview_members(s),
        apply=lambda s: _ws65().apply_members(s),
    ),
)


def _ws65() -> Any:
    from agentos.storage.migrations import workspaces_6_5

    return workspaces_6_5

LATEST_VERSION = MIGRATIONS[-1].version


# ------------------------------------------------------------------ Detection & Runner


async def has_existing_data(storage: Any) -> bool:
    """Return True if storage already holds user/project entities (not a fresh empty store)."""
    if getattr(storage, "flows", None) is not None and await storage.flows.list_flows():
        return True
    if await storage.agents.list():
        return True
    if await storage.runs.list(limit=1):
        return True
    if getattr(storage, "backend", "file") == "mongo":
        # 6.5: unscoped on purpose. Before migration 005 no document carries workspace_id, so a workspace-scoped
        # count would see an existing deployment as empty and skip its migration.
        db = _raw_db(storage)
        for cname in ("users", "audit", "knowledge_bases", "webhooks", "schedules", "flows", "agents", "runs"):
            if await db[cname].count_documents({}, limit=1) > 0:
                return True
        return False
    loc = Path(storage.location)
    audit_file = loc / ".agentos" / "audit" / "audit.jsonl"
    if audit_file.exists():
        return True
    state_dir = loc / ".agentos" / "state"
    if state_dir.exists():
        for p in state_dir.iterdir():
            if p.name != "schema_version.json" and not p.name.endswith(".lock"):
                return True
    return False


async def check_migrations(storage: Any) -> MigrationPlan:
    """Inspect current schema version and return pending migrations."""
    store = schema_store_for(storage)
    doc = await store.read()
    if doc is None:
        existing = await has_existing_data(storage)
        if not existing:
            return MigrationPlan(current_version=0, latest_version=LATEST_VERSION, fresh_install=True, pending=[])
        current = 0
    else:
        current = int(doc.get("version") or 0)

    pending: list[tuple[int, str, str, str]] = []
    for m in MIGRATIONS:
        if m.version > current:
            prev = await m.preview(storage)
            pending.append((m.version, m.name, m.description, prev))
    return MigrationPlan(
        current_version=current,
        latest_version=LATEST_VERSION,
        fresh_install=False,
        pending=pending,
    )


async def ensure_schema_initialized(storage: Any) -> int:
    """For a fresh empty install (no schema_version and no existing data), stamp LATEST_VERSION."""
    store = schema_store_for(storage)
    doc = await store.read()
    if doc is not None:
        return int(doc.get("version") or 0)
    if await has_existing_data(storage):
        return 0
    now = _utcnow_iso()
    applied = [
        {"version": m.version, "name": m.name, "applied_at": now, "summary": "fresh install"}
        for m in MIGRATIONS
    ]
    await store.write({"version": LATEST_VERSION, "applied": applied, "updated_at": now})
    return LATEST_VERSION


async def run_migrations(
    storage: Any,
    *,
    dry_run: bool = False,
    auto_backup_file: bool = False,
) -> tuple[MigrationPlan, Optional[MigrationResult]]:
    """Run pending migrations (or return dry-run plan without writing).

    When ``auto_backup_file=True`` on a non-empty file store with pending migrations,
    creates a backup archive under ``<project>/.agentos/backups/`` before applying.
    """
    plan = await check_migrations(storage)
    if plan.fresh_install:
        if not dry_run:
            await ensure_schema_initialized(storage)
        return plan, MigrationResult(from_version=LATEST_VERSION, to_version=LATEST_VERSION)

    if dry_run or not plan.has_pending:
        return plan, MigrationResult(from_version=plan.current_version, to_version=plan.current_version)

    backup_path: Optional[str] = None
    if auto_backup_file and getattr(storage, "backend", "file") == "file":
        from agentos.storage.backup import create_backup

        backups_dir = Path(storage.location) / ".agentos" / "backups"
        backups_dir.mkdir(parents=True, exist_ok=True)
        stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_file = backups_dir / f"pre-migrate-v{plan.current_version}-to-v{LATEST_VERSION}-{stamp}.tar.gz"
        await create_backup(
            project_path=storage.location,
            out_path=str(out_file),
            storage=storage,
            include_master_key=False,
        )
        backup_path = str(out_file)

    store = schema_store_for(storage)
    doc = await store.read() or {"version": 0, "applied": []}
    applied_list: list[dict[str, Any]] = list(doc.get("applied") or [])
    current = int(doc.get("version") or 0)
    newly_applied: list[dict[str, Any]] = []

    for m in MIGRATIONS:
        if m.version <= current:
            continue
        summary = await m.apply(storage)
        rec = {
            "version": m.version,
            "name": m.name,
            "applied_at": _utcnow_iso(),
            "summary": summary,
        }
        applied_list.append(rec)
        newly_applied.append(rec)
        current = m.version
        await store.write({"version": current, "applied": applied_list, "updated_at": _utcnow_iso()})

    return plan, MigrationResult(
        from_version=plan.current_version,
        to_version=current,
        applied=newly_applied,
        backup_path=backup_path,
    )
