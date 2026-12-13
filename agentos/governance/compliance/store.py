"""Storage adapter for Milestone 6.3 compliance settings and backup metadata.

Uses the shared FileDocs (Standalone) / MongoDocs (Platform) pattern so
agentos/governance/compliance never imports pymongo directly.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from agentos.governance.compliance.models import BackupRecord, RetentionSettings

MONGO_COLLECTIONS = ("retention_settings", "backup_history")


class ComplianceStore:
    def __init__(self, retention: Any, backups: Any) -> None:
        self.retention = retention
        self.backups = backups

    # ------------------------------------------------------------------ retention settings
    async def get_retention(self) -> RetentionSettings:
        doc = await self.retention.get("global")
        return RetentionSettings.model_validate(doc) if doc else RetentionSettings()

    async def put_retention(self, settings: RetentionSettings) -> None:
        await self.retention.put(settings.model_dump(mode="json"))

    # ------------------------------------------------------------------ backup history
    async def record_backup(self, rec: BackupRecord) -> None:
        await self.backups.put(rec.model_dump(mode="json"))

    async def list_backups(self) -> list[BackupRecord]:
        out = [BackupRecord.model_validate(d) for d in await self.backups.list()]
        return sorted(out, key=lambda b: (b.created_at, b.id), reverse=True)


def compliance_store_for(storage: Any) -> ComplianceStore:
    """One store per storage object (File backend shares asyncio locks)."""
    cached = getattr(storage, "_compliance_store", None)
    if cached is not None:
        return cached
    store = _new_store(storage)
    try:
        storage._compliance_store = store
    except AttributeError:  # pragma: no cover
        pass
    return store


def _new_store(storage: Any) -> ComplianceStore:
    if getattr(storage, "backend", "file") == "mongo":
        from agentos.integrations.oauth.store import _LazyMongoDocs

        db = storage.runs._c.database
        return ComplianceStore(*(_LazyMongoDocs(db, c) for c in MONGO_COLLECTIONS))
    from agentos.integrations.notify.store import FileDocs

    base = Path(storage.location) / ".agentos" / "state"
    return ComplianceStore(
        FileDocs(base / "retention_settings.json"),
        FileDocs(base / "backup_history.json"),
    )
