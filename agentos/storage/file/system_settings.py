"""File adapter for SystemSettings (offline mode, data residency, trusted local model servers)."""

from __future__ import annotations

import json
from pathlib import Path
from agentos.storage.system_settings import SystemSettings
from agentos.storage.atomic import atomic_write_text


class FileSystemSettingsRepository:
    def __init__(self, project_path: str | Path) -> None:
        self._path = Path(project_path) / ".agentos" / "state" / "system_settings.json"

    async def get(self) -> SystemSettings:
        if not self._path.exists():
            return SystemSettings()
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            return SystemSettings.model_validate(data)
        except Exception:
            return SystemSettings()

    async def put(self, settings: SystemSettings) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(settings.model_dump(), indent=2, sort_keys=True)
        atomic_write_text(self._path, payload)
