"""Mongo adapter for SystemSettings (offline mode, data residency, trusted local model servers)."""

from __future__ import annotations

from typing import Any
from agentos.storage.system_settings import SystemSettings


class MongoSystemSettingsRepository:
    def __init__(self, collection: Any) -> None:
        self._c = collection

    async def get(self) -> SystemSettings:
        doc = await self._c.find_one({"_id": "system_settings"})
        if not doc:
            return SystemSettings()
        d = dict(doc)
        d.pop("_id", None)
        return SystemSettings.model_validate(d)

    async def put(self, settings: SystemSettings) -> None:
        payload = settings.model_dump()
        await self._c.replace_one({"_id": "system_settings"}, payload, upsert=True)
