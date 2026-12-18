"""5.1 Part B: Outlook (Microsoft Graph) inbox fetch for the inbox trigger, same contract as the Gmail fetcher.

Cursor = the Graph ``@odata.deltaLink`` of the inbox. First poll: page through the delta to its end and keep only the
deltaLink (no backfill). Next polls: follow the stored deltaLink (and ``@odata.nextLink`` pages) for new messages.
The stored link is only ever followed when it is a graph.microsoft.com https URL (a tampered cursor cannot send the
bearer token elsewhere; OAuthHttp also never follows redirects).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from agentos.integrations.oauth.service import OAuthError, OAuthService

GRAPH_HOST = "graph.microsoft.com"
DELTA_START = ("https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta"
               "?$select=subject,from,body,hasAttachments,receivedDateTime")
MAX_PAGES = 20
MAX_BODY_CHARS = 50_000


def _graph_link(url: Any) -> str:
    u = str(url or "")
    p = urlsplit(u)
    if p.scheme != "https" or (p.hostname or "").lower() != GRAPH_HOST or p.username or p.password:
        raise OAuthError("refusing a Graph paging link that is not https://graph.microsoft.com", "bad_cursor", 400)
    return u


def _message(m: dict[str, Any]) -> dict[str, Any]:
    sender = ((m.get("from") or {}).get("emailAddress") or {}).get("address") or ""
    body = (m.get("body") or {}).get("content") or ""
    return {"message_id": str(m.get("id") or ""), "thread_id": str(m.get("conversationId") or ""),
            "from": str(sender)[:1000], "to": "", "subject": str(m.get("subject") or "")[:1000],
            "date": str(m.get("receivedDateTime") or ""), "body": str(body)[:MAX_BODY_CHARS],
            # attachments are not fetched for Outlook in 5.1 (listed as a gap); the flag is kept
            "attachments": [{"name": "(attachments not fetched)", "size": 0}] if m.get("hasAttachments") else []}


async def outlook_new_messages(oauth: OAuthService, conn_id: str, cursor: str, max_attachment_bytes: int
                               ) -> tuple[list[dict[str, Any]], str]:
    first = not cursor
    url = DELTA_START if first else _graph_link(cursor)
    out: list[dict[str, Any]] = []
    for _ in range(MAX_PAGES):
        resp = await oauth.api(conn_id, "read", "GET", url)
        data = resp.json() if resp.status == 200 else None
        if not isinstance(data, dict):
            raise OAuthError(f"Outlook delta fetch failed (HTTP {resp.status})", "fetch_failed", 502)
        if not first:
            out += [_message(m) for m in data.get("value") or [] if isinstance(m, dict) and "@removed" not in m]
        if data.get("@odata.nextLink"):
            url = _graph_link(data["@odata.nextLink"])
            continue
        delta = data.get("@odata.deltaLink")
        if not delta:
            raise OAuthError("Outlook delta response without a deltaLink", "fetch_failed", 502)
        return out, _graph_link(delta)  # never truncated: the delta link already covers everything returned
    raise OAuthError("Outlook delta paging exceeded the page limit", "fetch_failed", 502)
