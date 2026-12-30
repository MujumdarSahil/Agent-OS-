"""5.2 D7 / D10: what an approver sees outside AgentOS (Slack Block Kit, email text + HTML).

Rules (docs/evidence/5.2.md, T17-T21):
- every argument is shown with its labels (integrity, confidentiality, provenance node ids + event seqs);
- SECRET values are never rendered ("[secret, view in AgentOS]"); CONFIDENTIAL values only when the flow allows it
  for that channel (default: redacted); an argument without a known label is treated as untrusted + confidential;
- untrusted text: Slack-escaped (& < >, @-mentions defused, backticks neutralised) inside a code block, truncated;
- untrusted text is never parsed as blocks / markup; button values carry only {ref, v};
- status lines ("Approved by ...") are generated here from server state only;
- a sink review (a step interrupted after a send) names the tools and whether each call was sent, never its arguments:
  the labels those values had at send time are not recorded, so they are shown in AgentOS only.
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from agentos.engine.flows.sink_review import REVIEW_REASONS, SENT
from agentos.integrations.notify.channels import escape_slack

SECRET_PLACEHOLDER = "[secret, view in AgentOS]"
CONFIDENTIAL_PLACEHOLDER = "[confidential, view in AgentOS]"
TRUNCATE_AT = 500
APPROVE_ACTION = "agentos_approve"
REJECT_ACTION = "agentos_reject"
UNKNOWN_LABEL = {"integrity": "untrusted", "confidentiality": "confidential", "sources": []}


@dataclass
class ArgView:
    name: str
    value: Any
    integrity: str
    confidentiality: str
    sources: list[str]
    source_seqs: dict[str, int]
    note: str = ""  # "pinned" | "pending" | ""


@dataclass
class ApprovalView:
    flow_id: str
    flow_name: str
    flow_version: Optional[int]
    environment: str
    run_id: str
    node_id: str
    action: str
    prompt: str
    ref: str
    version: int
    expires_ts: float
    args: list[ArgView] = field(default_factory=list)
    warnings: list[dict[str, Any]] = field(default_factory=list)
    open_url: Optional[str] = None
    review: bool = False  # a sink review: accept what happened / stop the run (nothing is released)
    review_sinks: list[tuple[str, bool]] = field(default_factory=list)  # (tool, certainly sent?)
    blocked_steps: list[str] = field(default_factory=list)


ACCEPT_TEXT = "Accept and continue"
STOP_TEXT = "Stop the run"
REVIEW_EFFECT = (f"{ACCEPT_TEXT}: nothing is sent again; the run goes on without this step's answer. "
                 f"{STOP_TEXT}: the run ends; what was already sent cannot be undone.")


def _review_lines(v: "ApprovalView") -> list[str]:
    lines = [f"{tool}: {'sent' if sent else 'may have been sent'}" for tool, sent in v.review_sinks]
    if v.blocked_steps:
        lines.append("These later steps need the missing answer and will stop the run: " + ", ".join(v.blocked_steps))
    return lines


def _label(d: Any) -> dict[str, Any]:
    if not isinstance(d, dict) or "integrity" not in d:
        return dict(UNKNOWN_LABEL)
    return {"integrity": str(d.get("integrity")), "confidentiality": str(d.get("confidentiality") or "confidential"),
            "sources": sorted(str(s) for s in (d.get("sources") or []))}


def build_view(events: list[Any], *, flow_id: str, flow_name: str, flow_version: Optional[int], environment: str,
               run_id: str, node_id: str, ref: str, expires_ts: float, open_url: Optional[str] = None,
               sink_type: str = "") -> ApprovalView:
    """From the run's events: the CURRENT wait on ``node_id`` (its node_waiting seq is the approval version)."""
    wait = next((e for e in reversed(events) if e.type == "node_waiting" and (e.data or {}).get("node_id") == node_id),
                None)
    if wait is None:
        raise ValueError("the run is not waiting on this node")
    d = wait.data or {}
    if d.get("reason") in REVIEW_REASONS:
        sinks = [(str(s.get("tool_name")), s.get("status") == SENT) for s in d.get("sinks") or []]
        return ApprovalView(flow_id=flow_id, flow_name=flow_name, flow_version=flow_version, environment=environment,
                            run_id=run_id, node_id=node_id, action=", ".join(dict.fromkeys(t for t, _ in sinks)),
                            prompt=str(d.get("prompt") or ""), ref=ref, version=wait.seq, expires_ts=expires_ts,
                            open_url=open_url, review=True, review_sinks=sinks,
                            blocked_steps=[str(b) for b in d.get("blocked_steps") or []])
    started = next((e for e in reversed(events) if e.seq < wait.seq and e.type == "node_started"
                    and (e.data or {}).get("node_id") == node_id), None)
    in_labels = ((started.data or {}).get("input_labels") or {}) if started else {}
    produced: dict[str, int] = {}
    for e in events:
        if e.type == "node_succeeded" and e.seq < wait.seq:
            produced[str((e.data or {}).get("node_id"))] = e.seq

    def seqs(sources: list[str]) -> dict[str, int]:
        return {s: produced[s] for s in sources if s in produced}

    args: list[ArgView] = []
    arguments = d.get("arguments") or {}
    sink_args = d.get("sink_args") or {}
    seen: set[str] = set()
    for name, info in sink_args.items():
        seen.add(name)
        if info.get("via_approval"):
            lbl = _label(in_labels.get(name, in_labels.get("*")))
            args.append(ArgView(name, arguments.get(name), lbl["integrity"], lbl["confidentiality"], lbl["sources"],
                                seqs(lbl["sources"])))
        elif info.get("pending"):
            args.append(ArgView(name, None, "untrusted", "internal", [str(info.get("source") or "")], {},
                                note="pending"))
        else:
            lbl = _label(info.get("label"))
            args.append(ArgView(name, info.get("value"), lbl["integrity"], lbl["confidentiality"], lbl["sources"],
                                seqs(lbl["sources"]), note="pinned" if info.get("pinned") else ""))
    for name, value in arguments.items():
        if name in seen:
            continue
        lbl = _label(in_labels.get(name, in_labels.get("*")))
        args.append(ArgView(name, value, lbl["integrity"], lbl["confidentiality"], lbl["sources"],
                            seqs(lbl["sources"])))
    action = sink_type or str((d.get("approves") or {}).get("sink_node") or "")
    return ApprovalView(flow_id=flow_id, flow_name=flow_name, flow_version=flow_version, environment=environment,
                        run_id=run_id, node_id=node_id, action=action, prompt=str(d.get("prompt") or ""), ref=ref,
                        version=wait.seq, expires_ts=expires_ts, args=args,
                        warnings=list(d.get("destination_warnings") or []), open_url=open_url)


# ---------------------------------------------------------------------------------------------- value policy

def shown_value(a: ArgView, *, allow_confidential: bool) -> tuple[Optional[str], bool]:
    """(text or None if redacted placeholder applies, truncated?). Never returns a secret."""
    if a.confidentiality == "secret":
        return SECRET_PLACEHOLDER, False
    if a.confidentiality == "confidential" and not allow_confidential:
        return CONFIDENTIAL_PLACEHOLDER, False
    if a.note == "pending":
        return "(computed after approval)", False
    text = a.value if isinstance(a.value, str) else json.dumps(a.value, ensure_ascii=False, sort_keys=True,
                                                               default=str)
    if len(text) > TRUNCATE_AT:
        return text[:TRUNCATE_AT], True
    return text, False


def _labels_line(a: ArgView) -> str:
    prov = ", ".join(f"{s}#{a.source_seqs[s]}" if s in a.source_seqs else s for s in a.sources) or "none"
    extra = f", {a.note}" if a.note and a.note != "pending" else ""
    return f"{a.integrity}, {a.confidentiality}{extra}; provenance: {prov}"


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


# ---------------------------------------------------------------------------------------------- Slack

def _code(text: str) -> str:
    """Inert code block: Slack-escaped and no backtick can close the fence."""
    return "```" + escape_slack(text).replace("`", "ˋ") + "```"


def _plain(text: Any) -> dict[str, Any]:
    return {"type": "plain_text", "text": str(text)[:150] or " ", "emoji": False}


def slack_message(v: ApprovalView, *, allow_confidential: bool) -> dict[str, Any]:
    """chat.postMessage body (without ``channel``)."""
    esc = escape_slack
    ver = f"v{v.flow_version}" if v.flow_version is not None else "draft"
    title = "Review needed" if v.review else "Approval needed"
    head = (f"*{title}*: flow *{esc(v.flow_name)}* ({ver}, {esc(v.environment)}), node `{esc(v.node_id)}`, "
            f"action `{esc(v.action)}`\nExpires: {_iso(v.expires_ts)}")
    blocks: list[dict[str, Any]] = [{"type": "section", "text": {"type": "mrkdwn", "text": head}}]
    if v.review:
        listed = "\n".join(f"- {esc(line)}" for line in _review_lines(v))
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text":
                       f"{esc(v.prompt[:500])}\n{listed[:1500]}\n{esc(REVIEW_EFFECT)}\n"
                       "The message contents are shown in AgentOS only."}})
    elif v.prompt:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": "Prompt (flow author): "
                                                        + esc(v.prompt[:300])}]})
    truncated_any = False
    for a in v.args:
        text, cut = shown_value(a, allow_confidential=allow_confidential)
        truncated_any |= cut
        body = f"*{esc(a.name)}* ({esc(_labels_line(a))})\n"
        if text in (SECRET_PLACEHOLDER, CONFIDENTIAL_PLACEHOLDER) or a.note == "pending":
            body += f"_{esc(text or '')}_"
        elif a.integrity == "trusted":
            body += esc(text or "")
        else:
            body += "untrusted content, shown as text:\n" + _code(text or "")
        if cut:
            body += "\n_truncated; see full details in AgentOS_"
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": body}})
    if v.warnings:
        lines = "\n".join(f"- `{esc(str(w.get('ascii_form') or ''))}`: {esc('; '.join(w.get('reasons') or []))}"
                          for w in v.warnings)
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text":
                       ":warning: *Look-alike destination* (non-ASCII or confusable characters):\n" + lines}})
    if v.open_url:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text":
                       f"<{v.open_url}|Open in AgentOS>" + (" (see full details)" if truncated_any else "")}]})
    elif truncated_any:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": "See full details in AgentOS."}]})
    value = json.dumps({"ref": v.ref, "v": v.version}, separators=(",", ":"))
    approve_text = ACCEPT_TEXT if v.review else "Approve (look-alike confirmed)" if v.warnings else "Approve"
    blocks.append({"type": "actions", "block_id": "agentos_decision", "elements": [
        {"type": "button", "action_id": APPROVE_ACTION, "text": _plain(approve_text), "style": "primary",
         "value": value},
        {"type": "button", "action_id": REJECT_ACTION, "text": _plain(STOP_TEXT if v.review else "Reject"), "style": "danger", "value": value},
    ]})
    fallback = f"{title}: {esc(v.flow_name)} / {esc(v.node_id)}"
    return {"text": fallback, "blocks": blocks, "unfurl_links": False, "unfurl_media": False}


def slack_decided(v_flow_name: str, node_id: str, *, decision: bool, by: str, channel: str, ts: float,
                  review: bool = False) -> dict[str, Any]:
    """chat.update body after a decision: no buttons. Every field is server state (username, decision, time)."""
    esc = escape_slack
    word = ("Accepted (nothing sent again)" if decision else "Run stopped") if review else (
        "Approved" if decision else "Rejected")
    text = (f"*{word}* by {esc(by)} via {esc(channel)} at {_iso(ts)}\n"
            f"flow *{esc(v_flow_name)}*, node `{esc(node_id)}`")
    return {"text": f"{word} by {esc(by)}", "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]}


def slack_expired(v_flow_name: str, node_id: str) -> dict[str, Any]:
    esc = escape_slack
    text = f"*Expired*: flow *{esc(v_flow_name)}*, node `{esc(node_id)}`. Decide in AgentOS if still needed."
    return {"text": "Approval expired", "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]}


# ---------------------------------------------------------------------------------------------- email

def email_parts(v: ApprovalView, link: str, *, allow_confidential: bool) -> tuple[str, str, str]:
    """(subject, text, html). The link opens the approval page (login required); it never approves by itself."""
    ver = f"v{v.flow_version}" if v.flow_version is not None else "draft"
    title = "Review needed" if v.review else "Approval needed"
    subject = f"[AgentOS] {title}: {v.flow_name[:80]} ({ver}, {v.environment})"
    subject = "".join(ch for ch in subject if ch >= " " and ch != "\x7f")
    lines = [f"{title} for flow {v.flow_name} ({ver}, {v.environment}), node {v.node_id}, "
             f"action {v.action}.", f"Expires: {_iso(v.expires_ts)}"]
    review_lines = ([v.prompt[:500], *(f"- {line}" for line in _review_lines(v)), REVIEW_EFFECT,
                     "The message contents are shown in AgentOS only."] if v.review else [])
    lines += review_lines
    if v.prompt and not v.review:
        lines.append("Prompt (flow author): " + v.prompt[:300])
    lines.append("")
    rows = []
    for a in v.args:
        text, cut = shown_value(a, allow_confidential=allow_confidential)
        lines.append(f"- {a.name} [{_labels_line(a)}]:")
        lines.append("    " + (text or "").replace("\n", "\n    ") + (" (truncated)" if cut else ""))
        style = "background:#fff4e5;" if a.integrity != "trusted" else ""
        rows.append(f"<tr><td><b>{html.escape(a.name)}</b><br><small>{html.escape(_labels_line(a))}</small></td>"
                    f"<td style=\"{style}\"><pre style=\"white-space:pre-wrap\">{html.escape(text or '')}"
                    f"{' (truncated)' if cut else ''}</pre></td></tr>")
    warn_txt, warn_html = "", ""
    if v.warnings:
        ws = [f"{w.get('ascii_form')}: {'; '.join(w.get('reasons') or [])}" for w in v.warnings]
        warn_txt = "WARNING look-alike destination(s):\n" + "\n".join(f"- {w}" for w in ws) + "\n\n"
        warn_html = ("<p style=\"color:#b00020\"><b>Warning: look-alike destination(s)</b></p><ul>"
                     + "".join(f"<li>{html.escape(w)}</li>" for w in ws) + "</ul>")
    tail = ("Open the approval page to decide (you must log in as an allowed approver; this email cannot approve "
            "anything by itself, and replies are not read):\n" + link + "\n")
    text_body = warn_txt + "\n".join(lines) + "\n\n" + tail
    html_body = (
        "<!doctype html><html><body>"
        f"<p>{title} for flow <b>{html.escape(v.flow_name)}</b> ({html.escape(ver)}, "
        f"{html.escape(v.environment)}), node <code>{html.escape(v.node_id)}</code>, action "
        f"<code>{html.escape(v.action)}</code>.<br>Expires: {html.escape(_iso(v.expires_ts))}"
        + (f"<br>Prompt (flow author): {html.escape(v.prompt[:300])}" if v.prompt and not v.review else "") + "</p>"
        + "".join(f"<p>{html.escape(line)}</p>" for line in review_lines)
        + (warn_html if v.review else f"{warn_html}<table border=\"1\" cellpadding=\"4\">{''.join(rows)}</table>") +
        f"<p>Open the approval page to decide (login required; this email cannot approve anything by itself and "
        f"replies are not read): <a href=\"{html.escape(link, quote=True)}\">{html.escape(link)}</a></p>"
        "</body></html>")
    return subject, text_body, html_body
