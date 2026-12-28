"""UI themes: per-user appearance preferences (theme and effects level).

Appearance only: a preference grants nothing and changes no label, check, permission or API response. Users are
instance-wide (6.5), so the record is too: one choice per user in every workspace. No FastAPI or Mongo import here
(ports and adapters).

File backend: ``<instance project>/.agentos/state/user_preferences.json`` (FileDocs). Mongo backend: the instance-wide
``user_preferences`` collection. One document per user: ``{"id": user_id, "theme": str, "effects": str, "updated_ts"}``.

To add a theme: one entry in ``THEMES`` and one ``[data-theme="<id>"]`` block in the UI (docs/how-to/themes.md).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from agentos.integrations.notify.store import FileDocs

DEFAULT_THEME = "classic"
DEFAULT_EFFECTS = "full"

# The one list of themes: the allowlist for PUT, and what Settings > Appearance shows (in this order).
THEMES: tuple[dict[str, str], ...] = (
    {"id": "classic", "name": "Classic", "description": "The standard dark look."},
    {"id": "redops", "name": "Red Ops", "description": "Red on black, monospace headings, optional screen effects."},
)
THEME_IDS = frozenset(t["id"] for t in THEMES)
EFFECTS: tuple[str, ...] = ("full", "subtle", "off")


@dataclass
class Preferences:
    theme: str = DEFAULT_THEME
    effects: str = DEFAULT_EFFECTS


class PreferencesStore:
    def __init__(self, docs: Any) -> None:
        self.docs = docs

    async def get(self, user_id: str) -> Preferences:
        """A stored value that is no longer offered (a removed theme) falls back to the default."""
        d = await self.docs.get(user_id) or {}
        theme, effects = d.get("theme"), d.get("effects")
        return Preferences(theme=theme if theme in THEME_IDS else DEFAULT_THEME,
                           effects=effects if effects in EFFECTS else DEFAULT_EFFECTS)

    async def update(self, user_id: str, *, theme: Optional[str] = None, effects: Optional[str] = None) -> Preferences:
        if theme is not None and theme not in THEME_IDS:
            raise ValueError("unknown theme")
        if effects is not None and effects not in EFFECTS:
            raise ValueError("unknown effects level")
        p = await self.get(user_id)
        p = Preferences(theme=theme or p.theme, effects=effects or p.effects)
        await self.docs.put({"id": user_id, "theme": p.theme, "effects": p.effects, "updated_ts": time.time()})
        return p


def preferences_store_for(storage: Any) -> PreferencesStore:
    """Instance-wide, like users: always the system handle, never a workspace's storage."""
    from agentos.security.access.store import system_handle

    sys_h = system_handle(storage)
    if sys_h.backend == "mongo":
        from agentos.storage.mongo.notify import MongoDocs

        return PreferencesStore(MongoDocs(sys_h.db.user_preferences))
    return PreferencesStore(FileDocs(Path(sys_h.location) / ".agentos" / "state" / "user_preferences.json"))
