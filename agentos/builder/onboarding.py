"""5.7b first-run onboarding checklist: per-user progress store.

Holds only UI progress (which checklist steps a user ticked, whether they hid the checklist). It is not a security
setting and grants nothing: every step links to a page whose own permission checks apply. No FastAPI or Mongo import
here (ports and adapters): the Mongo backend is passed in by the server.

File backend: ``<project>/.agentos/state/onboarding.json`` (FileDocs). Mongo backend: the ``onboarding`` collection.
One document per user id: ``{"id": user_id, "done": [step ids], "dismissed": bool, "updated_ts": float}``.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from agentos.integrations.notify.store import FileDocs

# Order is the order shown in the UI. The server may also tick a step from what already exists (see the route).
STEPS: tuple[dict[str, str], ...] = (
    {"id": "connect_model", "title": "Connect a model",
     "detail": "Add a provider key (stored encrypted in the vault) or a local model.", "path": "/providers"},
    {"id": "demo_flow", "title": "Try the demo flow",
     "detail": "Build or open a flow and run it once. MOCK mode needs no key.", "path": "/flows"},
    {"id": "install_pack", "title": "Install a pack",
     "detail": "Preview an official pack and install it as drafts.", "path": "/packs"},
    {"id": "setup_approvals", "title": "Set up approvals",
     "detail": "Add a notification channel so approval requests reach people.", "path": "/notifications"},
)
STEP_IDS = frozenset(s["id"] for s in STEPS)


@dataclass
class OnboardingState:
    user_id: str
    done: list[str]
    dismissed: bool = False
    updated_ts: Optional[float] = None

    def to_doc(self) -> dict[str, Any]:
        return {"id": self.user_id, "done": sorted(set(self.done) & STEP_IDS), "dismissed": bool(self.dismissed),
                "updated_ts": self.updated_ts}


class OnboardingStore:
    def __init__(self, docs: Any) -> None:
        self.docs = docs

    async def get(self, user_id: str) -> OnboardingState:
        d = await self.docs.get(user_id)
        if not d:
            return OnboardingState(user_id=user_id, done=[])
        return OnboardingState(user_id=user_id, done=[s for s in d.get("done", []) if s in STEP_IDS],
                               dismissed=bool(d.get("dismissed")), updated_ts=d.get("updated_ts"))

    async def update(self, user_id: str, *, done: Optional[list[str]] = None,
                     dismissed: Optional[bool] = None) -> OnboardingState:
        state = await self.get(user_id)
        if done is not None:
            unknown = [s for s in done if s not in STEP_IDS]
            if unknown:
                raise ValueError(f"unknown onboarding step(s): {', '.join(sorted(unknown))}")
            state.done = sorted(set(done))
        if dismissed is not None:
            state.dismissed = bool(dismissed)
        state.updated_ts = time.time()
        await self.docs.put(state.to_doc())
        return state


def onboarding_store_for(storage: Any, mongo_docs: Any = None) -> OnboardingStore:
    """File storage -> FileDocs under the project state folder; Mongo -> the docs object the server passes in."""
    if mongo_docs is not None:
        return OnboardingStore(mongo_docs)
    base = Path(storage.location) / ".agentos" / "state"
    return OnboardingStore(FileDocs(base / "onboarding.json"))
