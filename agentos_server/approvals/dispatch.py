"""5.2 D3 / D7 / D10 / D11: send approval requests to the flow's channels, and close them after a decision.

Called from the run event observer (``node_waiting`` -> ``request``) and from ``decide`` (``on_decided``). Never
raises into the engine: a delivery failure is recorded on the message record and audited, and the approval stays
decidable in the UI. Test runs (4.2) never notify.

Channel rules (checked at send time, again, not only when the settings were saved):
- Slack: a 3.3 Slack channel with delivery "connection" (5.1 app), enabled, marked internal, and its name passes
  the look-alike check; offline mode refuses (public endpoint, via OAuthHttp).
- Email: a 3.3 email channel; every recipient is an AgentOS user with an email that may approve this flow;
  each recipient gets their own single-use reference (sha256 stored); the link carries it in the URL fragment so it
  never reaches a server log or a Referer header.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import time
from typing import Any, Optional

from agentos.security.access.permissions import allows
from agentos.integrations.approvals.models import ApprovalMessage, ApprovalRef, ApprovalSettings
from agentos.engine.flows.sink_review import REVIEW_REASONS
from agentos.integrations.approvals.render import build_view, email_parts, slack_decided, slack_message
from agentos.integrations.approvals.store import approval_store_for
from agentos.engine.flows.destinations import is_confusable
from agentos_server.audit_support import audit_best_effort

logger = logging.getLogger(__name__)

SLACK_POST_URL = "https://slack.com/api/chat.postMessage"


class ApprovalChannelError(ValueError):
    """A configured approval channel cannot be used (AgentOS-written, safe to show)."""


def _ts(ev: Any) -> float:
    return ev.ts.timestamp() if hasattr(ev.ts, "timestamp") else float(ev.ts)


def new_ref() -> str:
    return "apr_" + secrets.token_hex(16)


def hash_ref(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ApprovalDispatch:
    def __init__(self, app: Any, clock: Any = time.time) -> None:
        self.app = app
        self.clock = clock

    # ------------------------------------------------------------------ helpers
    @property
    def state(self) -> Any:
        return self.app.state

    @property
    def store(self) -> Any:
        return approval_store_for(self.state.storage)

    def base_url(self) -> str:
        public = getattr(self.state, "public_url", None)
        if public:
            return public.rstrip("/")
        notify = getattr(self.state, "notify", None)
        return getattr(notify, "ui_base_url", "http://127.0.0.1:8000").rstrip("/")

    async def check_slack_channel(self, name: str) -> Any:
        """The Slack channel record, or ApprovalChannelError (save time AND send time)."""
        from agentos.integrations.notify.channels import SlackChannel

        ch = await self.state.notify.channel(name)
        if not isinstance(ch, SlackChannel):
            raise ApprovalChannelError(f"Slack channel {name!r} does not exist")
        if is_confusable(ch.name, "channel"):
            raise ApprovalChannelError(f"Slack channel name {ch.name!r} has look-alike characters")
        if not ch.enabled:
            raise ApprovalChannelError(f"Slack channel {name!r} is disabled")
        if ch.delivery != "connection" or not ch.connection_id or not ch.slack_channel_id:
            raise ApprovalChannelError("approval requests need a Slack channel that posts through a Slack app "
                                       "connection (interactive buttons); incoming webhooks cannot be used")
        if not ch.internal:
            raise ApprovalChannelError(f"Slack channel {name!r} is not marked internal; approval requests show "
                                       "flow data and go only to internal channels")
        return ch

    async def email_recipients(self, flow_id: str, settings: ApprovalSettings, user_ids: list[str]) -> list[tuple[str, str]]:
        """[(user_id, email)] or ApprovalChannelError: AgentOS users only, enabled, can approve this flow."""
        access = getattr(self.state, "access", None)
        out = []
        for uid in user_ids:
            u = await access.get_user(uid) if access is not None else None
            if u is None or u.get("disabled"):
                raise ApprovalChannelError("every email recipient must be an enabled AgentOS user")
            from agentos.security.workspaces.context import current_workspace

            role = await access.role_in(u, current_workspace())  # 6.5: role in the run's workspace (None: no member)
            if not allows(role, "approve") or not settings.approvers.allows(u["id"], role):
                raise ApprovalChannelError(f"user {u['username']!r} cannot approve this flow")
            if not u.get("email"):
                raise ApprovalChannelError(f"user {u['username']!r} has no email address (an admin sets it)")
            out.append((u["id"], str(u["email"])))
        return out

    async def check_email_channel(self, name: str) -> Any:
        from agentos.integrations.notify.channels import EmailChannel

        ch = await self.state.notify.channel(name)
        if not isinstance(ch, EmailChannel):
            raise ApprovalChannelError(f"email channel {name!r} does not exist")
        if not ch.enabled:
            raise ApprovalChannelError(f"email channel {name!r} is disabled")
        return ch

    async def validate_settings(self, flow_id: str, s: ApprovalSettings) -> None:
        if s.slack is not None:
            await self.check_slack_channel(s.slack.channel)
        if s.email is not None:
            await self.check_email_channel(s.email.channel)
            await self.email_recipients(flow_id, s, s.email.recipients)

    # ------------------------------------------------------------------ events
    async def on_event(self, ev: Any) -> None:
        """Run event observer. Never raises."""
        try:
            d = ev.data or {}
            if ev.type == "node_waiting" and d.get("reason") != "timer":
                await self.request(ev.run_id, str(d.get("node_id")), ev)
        except Exception as e:
            logger.warning("approval request delivery failed: %s", type(e).__name__)

    async def remind(self, run_id: str, node_id: str) -> Optional[ApprovalMessage]:
        """5.2 D11: the 3.3 approval_waiting alert fired: send the request again on the same channels (same rules;
        a new reference per recipient; every reference is closed by the decision)."""
        events = await self.state.storage.events.list(run_id, after_seq=0)
        wait = next((e for e in reversed(events) if e.type == "node_waiting" and (e.data or {}).get("node_id") == node_id),
                    None)
        if wait is None or any(e.seq > wait.seq and e.type == "approval_decision" for e in events):
            return None
        return await self.request(run_id, node_id, wait, reminder=True)

    async def request(self, run_id: str, node_id: str, wait_ev: Any, reminder: bool = False) -> Optional[ApprovalMessage]:
        storage = self.state.storage
        run = await storage.runs.get(run_id)
        if run is None or getattr(run, "trigger", None) == "test" or not run.flow_id:
            return None  # 4.2: test runs never notify
        flow_id = run.flow_id
        settings = await self.store.get_settings(flow_id)
        now = self.clock()
        expires = _ts(wait_ev) + settings.expiry_minutes * 60
        if reminder and (now > expires or (settings.slack is None and settings.email is None)):
            return None
        ref = new_ref()
        events = await storage.events.list(run_id, after_seq=0)
        flow_rec = await storage.flows.get_version(flow_id, run.flow_version) if run.flow_version else None
        if flow_rec is None:
            flow_rec = await storage.flows.get_draft(flow_id)
        flow_name = (flow_rec.name or flow_id) if flow_rec else flow_id
        sink_type = ""
        if flow_rec is not None:
            gate = (flow_rec.nodes or {}).get(node_id) or {}
            sink_id = ((gate.get("config") or {}).get("approves") or {}).get("sink_node")
            sink_type = str(((flow_rec.nodes or {}).get(sink_id) or {}).get("type") or sink_id or "")
        view = build_view(events, flow_id=flow_id, flow_name=flow_name, flow_version=run.flow_version,
                          environment=str(getattr(run, "environment", None) or "production"), run_id=run_id,
                          node_id=node_id, ref=ref, expires_ts=expires, sink_type=sink_type,
                          open_url=f"{self.base_url()}/approvals/{ref}")
        if reminder:
            view.prompt = ("Reminder: still waiting. " + view.prompt).strip()
        msg = ApprovalMessage(id=ref, flow_id=flow_id, run_id=run_id, node_id=node_id, version=view.version,
                              expires_ts=expires, created_ts=now, lookalike=bool(view.warnings), sent_to=["ui"],
                              reminder=reminder)
        await self.store.put_message(msg)
        errors: dict[str, str] = {}
        if settings.slack is not None:
            try:
                msg = await self._send_slack(msg, settings, view)
            except Exception as e:
                errors["slack"] = _safe(e)
        if settings.email is not None:
            try:
                msg = await self._send_email(msg, settings, view)
            except Exception as e:
                errors["email"] = _safe(e)
        action = "approval.reminded" if reminder else "approval.requested"
        await audit_best_effort(self.app, action, "run", run_id, details={
            "flow_id": flow_id, "node_id": node_id, "version": view.version, "sent_to": msg.sent_to,
            **({"errors": errors} if errors else {})}, outcome="ok" if not errors else "failed")
        return msg

    async def _send_slack(self, msg: ApprovalMessage, settings: ApprovalSettings, view: Any) -> ApprovalMessage:
        from agentos.integrations.oauth.delivery import slack_api_via_connection

        ch = await self.check_slack_channel(settings.slack.channel)  # type: ignore[union-attr]
        oauth = getattr(self.state, "oauth", None)
        if oauth is None:
            raise ApprovalChannelError("OAuth connections are not configured on this server")
        body = {"channel": ch.slack_channel_id, **slack_message(view, allow_confidential=settings.confidential_to_slack)}
        res = await slack_api_via_connection(oauth, ch.connection_id, SLACK_POST_URL, body)
        slack = {"channel": ch.name, "slack_channel_id": res["channel"] or ch.slack_channel_id, "ts": res["ts"],
                 "connection_id": ch.connection_id}

        def upd(m: ApprovalMessage) -> ApprovalMessage:
            return m.model_copy(update={"slack": slack, "sent_to": [*m.sent_to, f"slack:{ch.name}"]})

        return await self.store.update_message(msg.id, upd) or msg

    async def _send_email(self, msg: ApprovalMessage, settings: ApprovalSettings, view: Any) -> ApprovalMessage:
        cfg = settings.email
        ch = await self.check_email_channel(cfg.channel)  # type: ignore[union-attr]
        recipients = await self.email_recipients(msg.flow_id, settings, cfg.recipients)  # type: ignore[union-attr]
        sent = 0
        for uid, addr in recipients:
            raw = secrets.token_urlsafe(16)  # 128-bit single-use reference; only its sha256 is stored
            await self.store.put_ref(ApprovalRef(id=hash_ref(raw), message_id=msg.id, flow_id=msg.flow_id,
                                                 run_id=msg.run_id, node_id=msg.node_id, version=msg.version,
                                                 expires_ts=msg.expires_ts))
            link = f"{self.base_url()}/approvals/r#{raw}"
            subject, text, html = email_parts(view, link, allow_confidential=settings.confidential_to_email)
            await self.state.notify.send_email(ch, [addr], subject, text, f"approval:{msg.id}:{uid}", html=html)
            sent += 1
        email = {"channel": ch.name, "recipients": [u for u, _ in recipients], "sent": sent}

        def upd(m: ApprovalMessage) -> ApprovalMessage:
            return m.model_copy(update={"email": email, "sent_to": [*m.sent_to, f"email:{sent} user(s)"]})

        return await self.store.update_message(msg.id, upd) or msg

    # ------------------------------------------------------------------ after a decision
    async def on_decided(self, run_id: str, node_id: str, version: int, *, approve: bool, by: str, channel: str,
                         ts: float) -> None:
        from agentos.integrations.oauth.delivery import SLACK_UPDATE_URL, slack_api_via_connection

        decided = {"by": by, "decision": "approved" if approve else "rejected", "channel": channel, "ts": ts}
        review = any(e.seq == version and (e.data or {}).get("reason") in REVIEW_REASONS
                     for e in await self.state.storage.events.list(run_id, after_seq=0))
        for m in await self.store.messages_for(run_id, node_id):
            if m.version != version:
                continue
            await self.store.update_message(m.id, lambda x: x.model_copy(update={"decided": decided}))
            for r in await self.store.refs.list():  # close every email reference of this request
                if r.get("message_id") == m.id:
                    await self.store.refs.delete(r["id"])
            if m.slack and m.slack.get("ts"):
                flow_rec = await self.state.storage.flows.get_draft(m.flow_id)
                name = (flow_rec.name if flow_rec and flow_rec.name else m.flow_id)
                body = {"channel": m.slack["slack_channel_id"], "ts": m.slack["ts"],
                        **slack_decided(name, node_id, decision=approve, by=by, channel=channel, ts=ts,
                                        review=review)}
                try:
                    await slack_api_via_connection(self.state.oauth, m.slack["connection_id"], SLACK_UPDATE_URL, body)
                except Exception as e:
                    logger.warning("approval message update failed: %s", _safe(e))


def _safe(e: Exception) -> str:
    """AgentOS-written error text only (ApprovalChannelError, DeliveryError, ConnectionDeliveryError); else the type."""
    from agentos.integrations.notify.senders import DeliveryError
    from agentos.integrations.oauth.delivery import ConnectionDeliveryError

    if isinstance(e, (ApprovalChannelError, DeliveryError, ConnectionDeliveryError)):
        return str(e)[:300]
    return type(e).__name__
