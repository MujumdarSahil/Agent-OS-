"""UI themes: the caller's own appearance preferences (/api/v2/me/preferences).

GET returns ``theme`` and ``effects`` plus the ``themes`` this server offers; PUT saves one or both. Capability ``self``:
the user id comes from the session or token, never from the request, so nobody can read or change another user's choice.
The legacy local token has no user: GET returns the defaults, PUT is refused.

The body is capped before it is parsed (413) and validated strictly (422: unknown theme, unknown effects level, unknown
field). Preferences change appearance only: no permission, label or check reads them.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from agentos.builder.preferences import EFFECTS, THEME_IDS, THEMES, Preferences, PreferencesStore, preferences_store_for

router = APIRouter(tags=["v2-preferences"])

MAX_BODY_BYTES = 1024


class PreferencesUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    theme: Optional[str] = None
    effects: Optional[str] = None

    @field_validator("theme")
    @classmethod
    def _theme(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in THEME_IDS:
            raise ValueError("unknown theme")
        return v

    @field_validator("effects")
    @classmethod
    def _effects(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in EFFECTS:
            raise ValueError("unknown effects level")
        return v


def _store(request: Request) -> PreferencesStore:
    state = request.app.state
    root = getattr(state, "workspaces", None)
    if root is None:
        raise HTTPException(status_code=503, detail="Storage is not available")
    # One store per system handle: start-up may replace the handle (File -> Mongo), and FileDocs holds the write lock.
    cached = getattr(state, "preferences", None)
    if cached is None or cached[0] is not root.system:
        cached = state.preferences = (root.system, preferences_store_for(root.system))
    return cached[1]


def _user_id(request: Request) -> Optional[str]:
    p = getattr(request.state, "principal", None)
    return getattr(p, "user_id", None) if p is not None else None


async def _body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="request body too large")
    buf = b""
    async for piece in request.stream():
        buf += piece
        if len(buf) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="request body too large")
    return buf


def _view(p: Preferences, persisted: bool) -> dict[str, Any]:
    return {"theme": p.theme, "effects": p.effects, "persisted": persisted, "themes": [dict(t) for t in THEMES]}


@router.get("/me/preferences")
async def get_preferences(request: Request) -> dict[str, Any]:
    user_id = _user_id(request)
    return _view(await _store(request).get(user_id) if user_id else Preferences(), bool(user_id))


@router.put("/me/preferences", openapi_extra={"requestBody": {"required": True, "content": {
    "application/json": {"schema": PreferencesUpdate.model_json_schema()}}}})
async def put_preferences(request: Request) -> dict[str, Any]:
    user_id = _user_id(request)
    if not user_id:
        raise HTTPException(status_code=400, detail="This needs a user account (the legacy local token has none)")
    try:
        body = PreferencesUpdate.model_validate_json(await _body(request))
    except ValidationError as e:
        # never echo the input back
        raise HTTPException(status_code=422, detail=e.errors(include_url=False, include_context=False,
                                                             include_input=False)) from None
    return _view(await _store(request).update(user_id, theme=body.theme, effects=body.effects), True)
