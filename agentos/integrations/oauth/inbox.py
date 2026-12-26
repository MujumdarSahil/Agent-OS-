"""5.1 inbox triggers (D7): Gmail (history id) now; Outlook (Graph delta) in Part B.

The poller runs inside the scheduler leader loop (one leader across replicas, existing leader lock). For each flow
whose PRODUCTION version starts with an ``inbox_trigger`` node it:
- checks the connection is usable for reading and that the flow's publisher may use it (owner / shared / admin);
- fetches new messages since the stored cursor (first poll: stores the current position, no backfill);
- starts ONE run per message exactly like the webhook / cron ingress (RunRecord with idempotency key
  ``inbox:<flow>:<message id>``, run_started event, queue). The message is the run input; the trigger node labels
  it UNTRUSTED with join(pinned, connection) confidentiality in the engine.
Attachments: over the size cap -> dropped with a note; otherwise parsed through the 5.5 killable parser.
"""

from __future__ import annotations

import base64
import logging
import time
import uuid
from typing import Any, Callable, Optional

from agentos.engine.flows.labels import _CONFIDENTIALITY_ORDER
from agentos.integrations.oauth.models import InboxCursor
from agentos.integrations.oauth.service import OAuthError, OAuthService
from agentos.integrations.oauth.store import oauth_store_for

logger = logging.getLogger(__name__)

GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me"
DEFAULT_ATTACHMENT_MB = 5.0
MAX_MESSAGES_PER_POLL = 20
MAX_BODY_CHARS = 50_000


async def inbox_confidentiality(storage: Any, config: dict[str, Any]) -> str:
    """join(pinned level, the connection's current level); an unknown connection -> secret (fail closed)."""
    pinned = str(config.get("confidentiality") or "confidential")
    if pinned not in _CONFIDENTIALITY_ORDER:
        pinned = "secret"
    conn_level = "secret"
    try:
        conn = await oauth_store_for(storage).get_connection(str(config.get("connection") or ""))
        if conn is not None:
            conn_level = conn.confidentiality
    except Exception:
        conn_level = "secret"
    return max(pinned, conn_level, key=lambda c: _CONFIDENTIALITY_ORDER[c])


def _b64url(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _header(headers: list[dict[str, Any]], name: str) -> str:
    for h in headers or []:
        if str(h.get("name", "")).lower() == name.lower():
            return str(h.get("value") or "")[:1000]
    return ""


async def _parse_attachment(filename: str, data: bytes) -> str:
    from agentos.integrations.knowledge.parse_runner import parse_in_subprocess

    try:
        doc = await parse_in_subprocess(filename, data)
        return str(getattr(doc, "text", "") or "")[:MAX_BODY_CHARS]
    except Exception as e:  # unsupported type, parser killed (timeout / memory), malformed file
        return f"[attachment not parsed: {type(e).__name__}]"


async def gmail_message(oauth: OAuthService, conn_id: str, msg_id: str, max_attachment_bytes: int) -> dict[str, Any]:
    resp = await oauth.api(conn_id, "read", "GET", f"{GMAIL_API}/messages/{msg_id}", query={"format": "full"})
    if resp.status != 200 or not isinstance(resp.json(), dict):
        raise OAuthError(f"Gmail message fetch failed (HTTP {resp.status})", "fetch_failed", 502)
    m = resp.json()
    payload = m.get("payload") or {}
    headers = payload.get("headers") or []
    body_parts: list[str] = []
    attachments: list[dict[str, Any]] = []
    stack = [payload]
    while stack:
        part = stack.pop()
        stack.extend(part.get("parts") or [])
        body = part.get("body") or {}
        fname = part.get("filename") or ""
        if fname:
            size = int(body.get("size") or 0)
            entry: dict[str, Any] = {"name": fname[:200], "size": size}
            if size > max_attachment_bytes:
                entry["note"] = f"dropped: larger than the {max_attachment_bytes // (1024 * 1024)} MB cap"
            elif body.get("attachmentId"):
                a = await oauth.api(conn_id, "read", "GET",
                                    f"{GMAIL_API}/messages/{msg_id}/attachments/{body['attachmentId']}",
                                    max_bytes=max_attachment_bytes * 2 + 1024)
                raw = _b64url(str((a.json() or {}).get("data") or "")) if a.status == 200 else b""
                if len(raw) > max_attachment_bytes:
                    entry["note"] = "dropped: larger than the cap"
                else:
                    entry["text"] = await _parse_attachment(fname, raw)
            attachments.append(entry)
        elif part.get("mimeType") == "text/plain" and body.get("data"):
            body_parts.append(_b64url(body["data"]).decode("utf-8", errors="replace"))
    return {
        "message_id": str(m.get("id") or msg_id), "thread_id": str(m.get("threadId") or ""),
        "from": _header(headers, "From"), "to": _header(headers, "To"), "subject": _header(headers, "Subject"),
        "date": _header(headers, "Date"), "body": "\n".join(reversed(body_parts))[:MAX_BODY_CHARS],
        "attachments": attachments,
    }


async def gmail_new_messages(oauth: OAuthService, conn_id: str, cursor: str, max_attachment_bytes: int
                             ) -> tuple[list[dict[str, Any]], str]:
    if not cursor:
        prof = await oauth.api(conn_id, "read", "GET", f"{GMAIL_API}/profile")
        hid = str((prof.json() or {}).get("historyId") or "") if prof.status == 200 else ""
        if not hid:
            raise OAuthError(f"Gmail profile fetch failed (HTTP {prof.status})", "fetch_failed", 502)
        return [], hid  # first poll: no backfill
    resp = await oauth.api(conn_id, "read", "GET", f"{GMAIL_API}/history",
                           query={"startHistoryId": cursor, "historyTypes": "messageAdded", "labelId": "INBOX"})
    if resp.status == 404:  # history id too old: restart from now (documented: messages in the gap are skipped)
        return await gmail_new_messages(oauth, conn_id, "", max_attachment_bytes)
    data = resp.json() if resp.status == 200 else None
    if not isinstance(data, dict):
        raise OAuthError(f"Gmail history fetch failed (HTTP {resp.status})", "fetch_failed", 502)
    # At most MAX_MESSAGES_PER_POLL per poll. The cursor advances only to the last history record whose messages were
    # all taken, so a burst larger than the cap is processed over several polls instead of being skipped.
    ids: list[str] = []
    new_cursor = str(data.get("historyId") or cursor)
    for h in data.get("history") or []:
        added = [str((a.get("message") or {}).get("id") or "") for a in h.get("messagesAdded") or []]
        added = [mid for mid in added if mid and mid not in ids]
        if ids and len(ids) + len(added) > MAX_MESSAGES_PER_POLL:
            break
        ids += added
        new_cursor = str(h.get("id") or new_cursor)
    else:
        new_cursor = str(data.get("historyId") or new_cursor)
    msgs = [await gmail_message(oauth, conn_id, mid, max_attachment_bytes) for mid in ids]
    return msgs, new_cursor


def _outlook(*a: Any, **kw: Any) -> Any:
    from agentos.integrations.oauth.outlook import outlook_new_messages

    return outlook_new_messages(*a, **kw)


# 5.1: Gmail (history id) and, Part B, Outlook (Graph delta link)
FETCHERS: dict[str, Callable[..., Any]] = {"google": gmail_new_messages, "microsoft": _outlook}


class InboxPoller:
    """Called from the scheduler leader loop; polls at most every ``interval_s`` per (flow, connection)."""

    def __init__(self, storage: Any, oauth: OAuthService, queue: Any, *, interval_s: float = 60.0,
                 clock: Callable[[], float] = time.time) -> None:
        self.storage = storage
        self.oauth = oauth
        self.queue = queue
        self.interval_s = interval_s
        self.clock = clock
        self._last: dict[str, float] = {}

    async def poll_due(self) -> list[str]:
        now = self.clock()
        started: list[str] = []
        for flow_id, version, node, published_by in await self._inbox_flows():
            key = f"{flow_id}:{node.get('config', {}).get('connection')}"
            if now - self._last.get(key, 0.0) < self.interval_s:
                continue
            self._last[key] = now
            try:
                started += await self.poll_flow(flow_id, version, node, published_by)
            except OAuthError as e:
                logger.warning("inbox trigger for flow %s skipped: %s", flow_id, e.code)
            except Exception as e:
                logger.warning("inbox trigger for flow %s failed: %s", flow_id, type(e).__name__)
        return started

    async def _inbox_flows(self) -> list[tuple[str, int, dict[str, Any], Optional[str]]]:
        from agentos.engine.flows.environments import environment_version

        out = []
        for draft in await self.storage.flows.list_flows():
            version = await environment_version(self.storage, draft.id, "production")
            if version is None:
                continue
            rec = await self.storage.flows.get_version(draft.id, version)
            if rec is None:
                continue
            node = (rec.nodes or {}).get(rec.entrypoint) or {}
            node = node if isinstance(node, dict) else node.model_dump()
            if node.get("type") == "inbox_trigger":
                out.append((rec.id, version, node, rec.published_by))
        return out

    async def poll_flow(self, flow_id: str, version: int, node: dict[str, Any],
                        published_by: Optional[str]) -> list[str]:
        cfg = node.get("config") or {}
        conn_id = str(cfg.get("connection") or "")
        conn = await self.oauth.connection_for_use(conn_id, need="read")
        from agentos.integrations.oauth.flowrefs import identity_of

        username, role = await identity_of(self.storage, published_by)
        if not conn.can_use(username, role):
            raise OAuthError("the flow's publisher may not use this connection", "forbidden", 403)
        fetch = FETCHERS.get(conn.provider)
        if fetch is None:
            raise OAuthError(f"{conn.provider} connections have no inbox trigger", "unsupported", 400)
        cap = int(float(cfg.get("max_attachment_mb", DEFAULT_ATTACHMENT_MB)) * 1024 * 1024)
        store = self.oauth.store
        cid = f"{flow_id}:{conn_id}"
        cursor = await store.get_cursor(cid)
        msgs, new_cursor = await fetch(self.oauth, conn_id, cursor.cursor if cursor else "", cap)
        started = []
        for m in msgs:
            rid = await self._start_run(flow_id, version, conn_id, m)
            if rid:
                started.append(rid)
        await store.put_cursor(InboxCursor(id=cid, connection_id=conn_id, flow_id=flow_id, cursor=new_cursor,
                                           updated_ts=self.clock()))
        return started

    async def _start_run(self, flow_id: str, version: int, conn_id: str, msg: dict[str, Any]) -> Optional[str]:
        from agentos.engine.flows.labels import Label
        from agentos.storage.models import RunRecord
        from agentos.storage.ports import DuplicateIdempotencyKeyError

        run_id = f"run_{uuid.uuid4().hex}"
        lbl = Label.untrusted(sources=frozenset({f"inbox:{conn_id}:{msg['message_id']}"}))
        rec = RunRecord(run_id=run_id, mission_name=f"Inbox {flow_id}", flow_id=flow_id, flow_version=version,
                        status="queued", inputs=msg, trigger="inbox", environment="production",
                        idempotency_key=f"inbox:{flow_id}:{msg['message_id']}")
        try:
            await self.storage.runs.put(rec)
        except DuplicateIdempotencyKeyError:
            return None  # already started (another replica, or a re-delivered history entry)
        await self.storage.events.append(run_id=run_id, type="run_started", lease_id=None, data={
            "inputs": msg, "flow_id": flow_id, "version": version, "trigger": "inbox", "environment": "production",
            "connection_id": conn_id,
            "security_label": {"integrity": lbl.integrity, "confidentiality": lbl.confidentiality},
        })
        await self.queue.enqueue(run_id=run_id, flow_id=flow_id, version=version, inputs=msg)
        return run_id
