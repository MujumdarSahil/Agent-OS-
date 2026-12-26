"""5.1 final delivery through an OAuth connection (D6).

Called ONLY from NotifyService.send_email / send_slack, i.e. after every existing check ran: the proxy's IFC and
recipient rules, look-alike checks and pinned arguments; ``validate_email_args`` (channel allowed domains, header
injection, size caps); the 4.3 environment transports (staging mapping, draft / test-run simulation). This module
only replaces SMTP / the incoming webhook as the last hop.
"""

from __future__ import annotations

import base64
from typing import Any

from agentos.integrations.notify.channels import slack_payload
from agentos.integrations.oauth.http import OAuthHTTPError, oauth_error_code
from agentos.integrations.oauth.service import OAuthError, OAuthService

GMAIL_SEND_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
GRAPH_SEND_URL = "https://graph.microsoft.com/v1.0/me/sendMail"
SLACK_POST_URL = "https://slack.com/api/chat.postMessage"


class ConnectionDeliveryError(Exception):
    """AgentOS-written delivery failure (no provider body, no token)."""


async def send_email_via_connection(oauth: OAuthService, conn_id: str, msg: Any, recipients: list[str],
                                    subject: str, body: str) -> dict[str, Any]:
    conn = await oauth.connection_for_use(conn_id, need="send")
    try:
        if conn.provider == "google":
            raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
            resp = await oauth.api(conn_id, "send", "POST", GMAIL_SEND_URL, json_body={"raw": raw})
            ok = resp.status == 200
        elif conn.provider == "microsoft":
            payload = {"message": {"subject": subject, "body": {"contentType": "Text", "content": body},
                                   "toRecipients": [{"emailAddress": {"address": r}} for r in recipients],
                                   "internetMessageHeaders": [{"name": "X-AgentOS-Message-ID",
                                                               "value": str(msg["Message-ID"])}]},
                       "saveToSentItems": True}
            resp = await oauth.api(conn_id, "send", "POST", GRAPH_SEND_URL, json_body=payload)
            ok = resp.status in (200, 202)
        else:
            raise ConnectionDeliveryError(f"a {conn.provider} connection cannot send email")
    except (OAuthHTTPError, OAuthError) as e:
        raise ConnectionDeliveryError(f"email via connection {conn.name!r} failed: {e}") from None
    if not ok:
        code = oauth_error_code(resp)
        raise ConnectionDeliveryError(f"email via connection {conn.name!r} failed (HTTP {resp.status}"
                                      f"{', ' + code if code else ''})")
    return {"status": "sent", "via": conn.provider, "connection": conn.id}


async def send_slack_via_connection(oauth: OAuthService, conn_id: str, slack_channel_id: str,
                                    text: str) -> dict[str, Any]:
    conn = await oauth.connection_for_use(conn_id, need="send")
    if conn.provider != "slack":
        raise ConnectionDeliveryError(f"a {conn.provider} connection cannot post to Slack")
    try:
        resp = await oauth.api(conn_id, "send", "POST", SLACK_POST_URL,
                               json_body={"channel": slack_channel_id, **slack_payload(text)})
    except (OAuthHTTPError, OAuthError) as e:
        raise ConnectionDeliveryError(f"Slack via connection {conn.name!r} failed: {e}") from None
    data = resp.json()
    if resp.status != 200 or not isinstance(data, dict) or not data.get("ok"):
        code = oauth_error_code(resp)
        raise ConnectionDeliveryError(f"Slack via connection {conn.name!r} failed (HTTP {resp.status}"
                                      f"{', ' + code if code else ''})")
    return {"status": "sent", "via": "slack", "connection": conn.id}


SLACK_UPDATE_URL = "https://slack.com/api/chat.update"


async def slack_api_via_connection(oauth: OAuthService, conn_id: str, url: str, body: dict[str, Any]) -> dict[str, Any]:
    """5.2: chat.postMessage / chat.update with a prepared Block Kit body (rendered by agentos.integrations.approvals.render,
    which already escaped every value). Returns Slack's ``{channel, ts}``; never the provider body otherwise."""
    conn = await oauth.connection_for_use(conn_id, need="send")
    if conn.provider != "slack":
        raise ConnectionDeliveryError(f"a {conn.provider} connection cannot post to Slack")
    try:
        resp = await oauth.api(conn_id, "send", "POST", url, json_body=body)
    except (OAuthHTTPError, OAuthError) as e:
        raise ConnectionDeliveryError(f"Slack via connection {conn.name!r} failed: {e}") from None
    data = resp.json()
    if resp.status != 200 or not isinstance(data, dict) or not data.get("ok"):
        code = oauth_error_code(resp)
        raise ConnectionDeliveryError(f"Slack via connection {conn.name!r} failed (HTTP {resp.status}"
                                      f"{', ' + code if code else ''})")
    return {"channel": str(data.get("channel") or ""), "ts": str(data.get("ts") or "")}
