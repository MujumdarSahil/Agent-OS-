"""5.2 D6 / D8 / D9: Slack interactions. ONE handler (``handle_payload``) for both transports:

- HTTP (POST /api/v2/integrations/slack/interactions): ``http_interaction`` checks body size, the v0 signature with
  the vault signing secret, the 5-minute window and the shared replay cache, THEN calls the handler;
- Socket Mode (socket_mode.py): the connection was opened with the vault app-level token, so the envelope is
  authenticated by the transport; the payload goes to the same handler.

The handler trusts the payload for exactly two things: the Slack identity (``team.id`` + ``user.id`` from the
signed / authenticated envelope) and the button (``action_id`` + ``value`` = {ref, v}). It never reads a user, role
or decision from a button value. Everything else is the shared ``decide`` path.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Optional
from urllib.parse import parse_qs

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from agentos.integrations.approvals.models import APP_TOKEN_NAME, SIGNING_SECRET_NAME, link_id
from agentos.integrations.approvals.render import APPROVE_ACTION, REJECT_ACTION
from agentos.integrations.approvals.slack_sig import MAX_BODY_BYTES, SlackAuthError, verify
from agentos.integrations.approvals.store import approval_store_for
from agentos_server.approvals.decide import Actor, DecisionRefused, decide
from agentos_server.audit_support import audit_best_effort

logger = logging.getLogger(__name__)

EPHEMERAL_URL = "https://slack.com/api/chat.postEphemeral"
MESSAGES = {
    "unlinked": "Your Slack account is not linked to an AgentOS user. Link it in AgentOS: Settings > Integrations. "
                "Nothing was decided.",
    "disabled": "Your AgentOS user is disabled. Nothing was decided.",
    "team": "This Slack workspace is not allowed to decide AgentOS approvals. Nothing was decided.",
    "unknown": "This approval request is unknown or was removed. Nothing was decided.",
    "bad_action": "Unsupported action. Nothing was decided.",
}


def _ephemeral(text: str) -> dict[str, Any]:
    return {"response_type": "ephemeral", "replace_original": False, "text": text}


async def _notify_user(request: Request, msg: Any, slack_user: str, text: str) -> None:
    """Best effort chat.postEphemeral through the request's Slack connection (only the clicking user sees it)."""
    if msg is None or not msg.slack or not slack_user:
        return
    oauth = getattr(request.app.state, "oauth", None)
    if oauth is None:
        return
    from agentos.integrations.oauth.delivery import slack_api_via_connection

    try:
        await oauth.connection_for_use(msg.slack["connection_id"], need="send")
        await slack_api_via_connection(oauth, msg.slack["connection_id"], EPHEMERAL_URL,
                                       {"channel": msg.slack["slack_channel_id"], "user": slack_user, "text": text})
    except Exception as e:  # the ephemeral note is informational only
        logger.info("ephemeral Slack reply failed: %s", type(e).__name__)


async def _refused(request: Request, reason: str, msg: Any, slack_user: str, text: Optional[str] = None,
                   actor: str = "slack:unlinked") -> dict[str, Any]:
    await audit_best_effort(request.app, "approval.decide", "run", msg.run_id if msg else "unknown",
                            outcome="refused", details={"reason": reason, "channel": "slack",
                                                        **({"flow_id": msg.flow_id, "node_id": msg.node_id}
                                                           if msg else {})},
                            actor=actor, source="slack")
    out = text or MESSAGES.get(reason, "Nothing was decided.")
    await _notify_user(request, msg, slack_user, out)
    return _ephemeral(out)


def _parse_value(raw: Any) -> tuple[Optional[str], Optional[int]]:
    if not isinstance(raw, str) or len(raw) > 200:
        return None, None
    try:
        v = json.loads(raw)
    except ValueError:
        return None, None
    if not isinstance(v, dict) or set(v) != {"ref", "v"}:  # nothing else is accepted from a button
        return None, None
    ref, ver = v.get("ref"), v.get("v")
    if not isinstance(ref, str) or not isinstance(ver, int) or isinstance(ver, bool):
        return None, None
    return ref, ver


async def handle_payload(request: Request, payload: Any) -> dict[str, Any]:
    """The ONE Slack interaction handler (both transports). Returns the ephemeral reply."""
    store = approval_store_for(request.app.state.storage)
    if not isinstance(payload, dict) or payload.get("type") != "block_actions":
        return _ephemeral(MESSAGES["bad_action"])
    actions = payload.get("actions") or []
    action = actions[0] if isinstance(actions, list) and actions and isinstance(actions[0], dict) else {}
    if action.get("action_id") not in (APPROVE_ACTION, REJECT_ACTION):
        return _ephemeral(MESSAGES["bad_action"])
    approve = action["action_id"] == APPROVE_ACTION
    ref, ver = _parse_value(action.get("value"))
    msg = await store.get_message(ref) if ref else None
    user = payload.get("user") if isinstance(payload.get("user"), dict) else {}
    team = payload.get("team") if isinstance(payload.get("team"), dict) else {}
    slack_user = str(user.get("id") or "")
    team_id = str(team.get("id") or user.get("team_id") or "")
    if msg is None or ver is None:
        return await _refused(request, "unknown", msg, slack_user)
    cfg = await store.slack_config()
    if cfg.allowed_team_ids and team_id not in cfg.allowed_team_ids:
        return await _refused(request, "team", msg, slack_user)
    link = await store.get_link(link_id(team_id, slack_user)) if team_id and slack_user else None
    if link is None:  # resolved at decision time: unlinking takes effect immediately
        return await _refused(request, "unlinked", msg, slack_user)
    access = getattr(request.app.state, "access", None)
    u = await access.get_user(link.user_id) if access is not None else None
    if u is None or u.get("disabled"):
        return await _refused(request, "disabled", msg, slack_user, actor=f"slack:{link.user_id}")
    # 6.5: the role in THIS workspace (the one the Slack request is bound to); not a member: refused like disabled
    from agentos.security.workspaces.context import current_workspace

    ws_role = await access.role_in(u, current_workspace())
    if ws_role is None:
        return await _refused(request, "disabled", msg, slack_user, actor=f"slack:{link.user_id}")
    actor = Actor(user_id=u["id"], username=u["username"], role=ws_role, via="slack")
    try:
        result = await decide(request, actor=actor, flow_id=msg.flow_id, run_id=msg.run_id, node_id=msg.node_id,
                              decision=approve, confirm_lookalike=approve and msg.lookalike, channel="slack",
                              version=ver)
    except DecisionRefused as e:
        text = f"{e.message}. Nothing was decided." if not e.message.endswith(".") else f"{e.message} Nothing was decided."
        await _notify_user(request, msg, slack_user, text)
        return _ephemeral(text)
    except HTTPException as e:
        text = (e.detail if isinstance(e.detail, str) else "The decision could not be applied; try again in AgentOS.")
        await _notify_user(request, msg, slack_user, text)
        return _ephemeral(text)
    word = "Approved" if approve else "Rejected"
    text = f"{word}. Run status: {result['status']}."
    if result.get("required_approvers", 1) > 1:  # 6.1 Part B: a two-person approval vote, not the decision yet
        text = (f"Your approval is recorded ({result['votes']} of {result['required_approvers']}); "
                "a different person must also approve.")
    await _notify_user(request, msg, slack_user, text)
    return _ephemeral(text)


# ---------------------------------------------------------------------------------------------- HTTP transport

async def _read_capped(request: Request) -> Optional[bytes]:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        return None
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > MAX_BODY_BYTES:
            return None
    return bytes(buf)


async def http_interaction(request: Request) -> JSONResponse:
    from agentos.storage.system_settings import is_offline_mode

    state = request.app.state
    store = approval_store_for(state.storage)
    cfg = await store.slack_config()
    public_url = getattr(state, "public_url", None)
    if not public_url or not cfg.signing_secret_ref:
        return JSONResponse({"detail": "Slack interactivity is not configured"}, status_code=404)
    if is_offline_mode():
        return JSONResponse({"detail": "offline mode: Slack interactions are refused"}, status_code=503)
    body = await _read_capped(request)
    if body is None:
        return JSONResponse({"detail": "request body too large"}, status_code=413)
    try:
        secret = await state.vault.reveal(cfg.signing_secret_ref)
    except Exception:
        return JSONResponse({"detail": "Slack interactivity is not configured"}, status_code=404)
    clock = getattr(state, "approvals_clock", None)
    import time as _time

    now = clock() if clock is not None else _time.time()
    headers = {k.lower(): v for k, v in request.headers.items()}
    try:
        key = verify(secret, headers, body, now)
    except SlackAuthError as e:
        await audit_best_effort(request.app, "slack.interaction.refused", "integration", "slack", outcome="refused",
                                details={"reason": e.reason}, actor="slack:unverified", source="slack")
        return JSONResponse({"detail": "invalid Slack request"}, status_code=401)
    finally:
        secret = ""  # noqa: F841 - drop the reference early
    if not await store.first_use(key, now):
        await audit_best_effort(request.app, "slack.interaction.refused", "integration", "slack", outcome="refused",
                                details={"reason": "replay"}, actor="slack:unverified", source="slack")
        return JSONResponse({"detail": "invalid Slack request"}, status_code=401)
    form = parse_qs(body.decode("utf-8", "replace"), max_num_fields=5)
    raw = (form.get("payload") or [""])[0]
    try:
        payload = json.loads(raw)
    except ValueError:
        return JSONResponse(_ephemeral(MESSAGES["bad_action"]))
    return JSONResponse(await handle_payload(request, payload))


__all__ = ["APP_TOKEN_NAME", "SIGNING_SECRET_NAME", "handle_payload", "http_interaction"]
