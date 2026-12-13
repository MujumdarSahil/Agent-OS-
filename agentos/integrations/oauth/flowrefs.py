"""5.1 (D6, D11): which OAuth connections a flow references, and whether a user may publish / run it with them.

References: ``inbox_trigger.config.connection`` (read) and ``http_request.config.auth.connection`` (api, Part B).
send_email / send_slack reach a connection only through an admin-configured notification channel (owner decision
D6), so the channel, not the flow, names that connection.
"""

from __future__ import annotations

from typing import Any, Optional

from agentos.integrations.oauth.store import OAuthStore


def connection_refs(nodes: dict[str, Any]) -> list[tuple[str, str, str]]:
    """[(node_id, connection_id, need)] for every node that names a connection."""
    out: list[tuple[str, str, str]] = []
    for nid, n in (nodes or {}).items():
        d = n if isinstance(n, dict) else n.model_dump()
        cfg = d.get("config") or {}
        if d.get("type") == "inbox_trigger" and cfg.get("connection"):
            out.append((nid, str(cfg["connection"]), "read"))
        auth = cfg.get("auth") if isinstance(cfg.get("auth"), dict) else None
        if d.get("type") == "http_request" and auth and auth.get("connection"):
            out.append((nid, str(auth["connection"]), "api"))
    return out


async def publish_problems(store: OAuthStore, nodes: dict[str, Any], username: Optional[str],
                           role: Optional[str]) -> list[dict[str, str]]:
    """Empty = allowed. Each problem: {node_id, connection_id, reason} (AgentOS-written, no secrets)."""
    problems: list[dict[str, str]] = []
    for nid, cid, need in connection_refs(nodes):
        conn = await store.get_connection(cid)
        if conn is None:
            problems.append({"node_id": nid, "connection_id": cid, "reason": "the connection does not exist"})
            continue
        if not conn.can_use(username, role):
            problems.append({"node_id": nid, "connection_id": cid,
                             "reason": "you may not use this connection (owner or admin-shared only)"})
            continue
        ok = {"read": ("read", "send+read"), "api": ("api",)}[need]
        if conn.purpose not in ok:
            problems.append({"node_id": nid, "connection_id": cid,
                             "reason": f"a {conn.purpose!r} connection cannot be used here ({need} needed)"})
        elif conn.status != "active":
            problems.append({"node_id": nid, "connection_id": cid, "reason": f"the connection is {conn.status}"})
    return problems


async def identity_of(storage: Any, actor_id: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    """published_by (a 3.4 user id, or "legacy-local-token") -> (username, role)."""
    if not actor_id:
        return None, None
    if actor_id == "legacy-local-token":
        return actor_id, "admin"
    try:
        from agentos.security.access import access_store_for

        from agentos.security.workspaces.context import current_workspace_or_none

        store = access_store_for(storage)
        u = await store.users.get(actor_id)
        if u and not u.get("disabled"):
            # 6.5: the publisher's role in the workspace this flow runs in (no membership there: no role)
            ws = current_workspace_or_none() or "default"
            m = await store.members.get(f"{ws}:{actor_id}")
            if m is None:
                return u.get("username"), None
            return u.get("username"), (u.get("role") if ws == "default" else m.get("role"))
    except Exception:
        return None, None
    return None, None
