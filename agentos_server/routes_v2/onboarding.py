"""5.7b first-run onboarding checklist (/api/v2/me/onboarding).

GET returns the four steps with their state for the calling user; PUT saves which steps the user ticked and whether
the checklist is hidden. Capability ``self``: every signed-in principal reads and writes only its own record (the
user id comes from the session or token, never from the request). The legacy local token has no user, so it gets the
checklist without saved progress and PUT is refused.

A step is ``done`` if the user ticked it, or ``auto`` if what it asks for already exists on this server:
- connect_model: a vault entry whose name ends in ``_API_KEY`` (names only; values are never read);
- demo_flow: at least one run exists;
- install_pack: at least one pack is installed;
- setup_approvals: at least one notification channel exists.
Auto checks are best effort: a store that is unavailable counts as "not yet", never as an error. Nothing here changes
a security setting.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from agentos.builder.onboarding import STEPS, OnboardingStore, onboarding_store_for

router = APIRouter(tags=["v2-onboarding"])


class OnboardingUpdate(BaseModel):
    done: Optional[list[str]] = Field(default=None, max_length=len(STEPS))
    dismissed: Optional[bool] = None


def _store(request: Request) -> OnboardingStore:
    store = getattr(request.app.state, "onboarding", None)
    if store is None:
        storage = getattr(request.app.state, "storage", None)
        if storage is None:
            raise HTTPException(status_code=503, detail="Storage is not available")
        mongo_docs = None
        if getattr(storage, "backend", "file") == "mongo":
            from agentos.storage.mongo.notify import MongoDocs

            mongo_docs = MongoDocs(storage.runs._c.database.onboarding)
        store = onboarding_store_for(storage, mongo_docs)
        request.app.state.onboarding = store
    return store


def _user_id(request: Request) -> Optional[str]:
    p = getattr(request.state, "principal", None)
    return getattr(p, "user_id", None) if p is not None else None


async def _auto(request: Request) -> dict[str, bool]:
    state = request.app.state
    out = {s["id"]: False for s in STEPS}
    try:
        names = [i.name for i in await state.vault.list()]
        out["connect_model"] = any(n.upper().endswith("_API_KEY") for n in names)
    except Exception:
        pass
    try:
        out["demo_flow"] = bool(await state.storage.runs.list(limit=1))
    except Exception:
        pass
    try:
        packs = getattr(state, "packs", None)
        out["install_pack"] = bool(packs is not None and await packs.ctx.store.list_packs())
    except Exception:
        pass
    try:
        notify = getattr(state, "notify", None)
        out["setup_approvals"] = bool(notify is not None and await notify.channels())
    except Exception:
        pass
    return out


async def _view(request: Request) -> dict[str, Any]:
    user_id = _user_id(request)
    done: set[str] = set()
    dismissed = False
    if user_id:
        st = await _store(request).get(user_id)
        done, dismissed = set(st.done), st.dismissed
    auto = await _auto(request)
    steps = [{**s, "done": s["id"] in done or auto[s["id"]], "ticked": s["id"] in done, "auto": auto[s["id"]]}
             for s in STEPS]
    return {"steps": steps, "completed": sum(1 for s in steps if s["done"]), "total": len(steps),
            "dismissed": dismissed, "persisted": bool(user_id)}


@router.get("/me/onboarding")
async def get_onboarding(request: Request) -> dict[str, Any]:
    return await _view(request)


@router.put("/me/onboarding")
async def put_onboarding(body: OnboardingUpdate, request: Request) -> dict[str, Any]:
    user_id = _user_id(request)
    if not user_id:
        raise HTTPException(status_code=400, detail="This needs a user account (the legacy local token has none)")
    try:
        await _store(request).update(user_id, done=body.done, dismissed=body.dismissed)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from None
    return await _view(request)
