"""5.3 (D6, D8): what a pack flow can do (sinks, destinations, secrets, connections, code) and the double static
analysis: under the CURRENT policy alone, and with the pack's proposals added.

Permission items have stable keys so an upgrade can tell a widening (new key) from an unchanged item:
  sink|<flow>|<node>|<type>            a node (or agent tool) that sends, writes or deletes
  dest|<flow>|<node>|<value>           a pinned destination (recipient, channel, URL host, repo)
  scope|<provider>|<scope>             a required OAuth scope
  proposal|<proposal key>              a policy proposal
  mcp|<name>                           an MCP server (value: command/url + sha256 pin)
  cap|<flow>|<node>                    model capabilities a node needs
  code|<flow>|<node>                   python_exec code (sandboxed)
"""

from __future__ import annotations

import hashlib
from typing import Any, Callable, Iterable, Optional

from agentos.engine.flows.destinations import recipient_values
from agentos.engine.flows.models import FlowDefinition
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.specs import effective_side_effect, is_checked_sink
from agentos.engine.flows.static_analyzer import StaticFlowAnalyzer
from agentos.packs.manifest import ManifestV2

DEST_ARGS = ("to", "cc", "bcc", "channel", "url", "repo", "recipients", "host")
SINK_TOOLS = ("send_email", "send_slack", "github_issue", "file_write", "http_request")


def flow_definition(doc: dict[str, Any]) -> FlowDefinition:
    return FlowDefinition(id=doc["id"], name=doc.get("name", ""), entrypoint=doc["entrypoint"],
                          nodes=doc.get("nodes") or {}, edges=doc.get("edges") or [], loops=doc.get("loops") or {})


def _host(url: str) -> str:
    from agentos.engine.flows.net_guard import url_host

    try:
        return url_host(url) or url
    except Exception:
        return url


def map_vault_refs(obj: Any, fn: Callable[[str], str]) -> Any:
    """Copy of a flow (part) with the name of every ``{"vault": NAME}`` reference replaced by ``fn(NAME)``.
    Like the engine, any object with a ``vault`` key counts, whatever other keys it has."""
    if isinstance(obj, dict):
        return {k: fn(v) if k == "vault" and isinstance(v, str) else map_vault_refs(v, fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [map_vault_refs(v, fn) for v in obj]
    return obj


def vault_refs(obj: Any) -> set[str]:
    """Every vault name a flow (part) refers to."""
    out: set[str] = set()

    def note(name: str) -> str:
        out.add(name)
        return name

    map_vault_refs(obj, note)
    return out


def flow_permissions(doc: dict[str, Any]) -> dict[str, Any]:
    fid = doc["id"]
    sinks: list[dict[str, Any]] = []
    dests: list[dict[str, Any]] = []
    secrets: set[str] = set()
    connections: set[str] = set()
    code: list[dict[str, Any]] = []
    for nid, node in (doc.get("nodes") or {}).items():
        ntype = node.get("type")
        cfg = node.get("config") or {}
        pinned = node.get("pinned_args") or {}
        if ntype and is_checked_sink(ntype, cfg):
            sinks.append({"flow": fid, "node": nid, "type": ntype,
                          "side_effect": effective_side_effect(ntype, cfg).value})
        if ntype == "agent":
            for t in cfg.get("tools") or []:
                if t in SINK_TOOLS:
                    sinks.append({"flow": fid, "node": nid, "type": f"agent_tool:{t}", "side_effect": "external_send"})
        for arg in DEST_ARGS:
            for src in (pinned.get(arg), cfg.get(arg)):
                for v in recipient_values(src):
                    if "{{" in v:
                        continue
                    value = _host(v) if arg == "url" else v
                    dests.append({"flow": fid, "node": nid, "arg": arg, "value": value})
        for h in (cfg.get("headers") or {}).values():
            if isinstance(h, dict) and h.get("vault"):
                secrets.add(str(h["vault"]))
        auth = cfg.get("auth")
        if isinstance(auth, dict) and auth.get("connection"):
            connections.add(str(auth["connection"]))
        if ntype == "inbox_trigger" and cfg.get("connection"):
            connections.add(str(cfg["connection"]))
        if ntype in ("python_exec", "shell_exec") and isinstance(pinned.get("code") or pinned.get("command"), str):
            body = pinned.get("code") or pinned.get("command")
            code.append({"flow": fid, "node": nid, "type": ntype, "code": body,
                         "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest()})
    return {"flow": fid, "sinks": sinks, "destinations": dests, "secrets": sorted(secrets),
            "connections": sorted(connections), "code": code}


def analyze(doc: dict[str, Any], policy: SecurityPolicy, catalog: Any = None) -> dict[str, Any]:
    try:
        fd = flow_definition(doc)
    except Exception as e:
        return {"valid": False, "structural_error": str(e)[:500], "violations": []}
    try:
        res = StaticFlowAnalyzer(fd, policy=policy, tool_catalog=catalog).verify()
    except Exception as e:  # never hide an analyzer failure as "valid"
        return {"valid": False, "structural_error": f"analyzer error: {type(e).__name__}", "violations": []}
    return {"valid": res.is_valid, "violations": [
        {"node_id": v.node_id, "target_arg": v.target_arg, "reason": v.reason, "path": list(v.path)}
        for v in res.violations]}


def double_analysis(doc: dict[str, Any], current: SecurityPolicy, with_proposals: SecurityPolicy,
                    catalog: Any = None) -> dict[str, Any]:
    cur = analyze(doc, current, catalog)
    wp = analyze(doc, with_proposals, catalog)
    if cur["valid"]:
        verdict = "ok_under_current_policy"
    elif wp["valid"]:
        verdict = "blocked_under_current_policy"  # passes only with the pack's own proposals (P12)
    else:
        verdict = "blocked"
    return {"verdict": verdict, "current": cur, "with_proposals": wp}


def permission_items(manifest: ManifestV2, flows: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    items: dict[str, dict[str, Any]] = {}
    for doc in flows:
        p = flow_permissions(doc)
        for s in p["sinks"]:
            items[f"sink|{s['flow']}|{s['node']}|{s['type']}"] = {"kind": "sink", **s}
        for d in p["destinations"]:
            items[f"dest|{d['flow']}|{d['node']}|{d['value']}"] = {"kind": "destination", **d}
        for c in p["code"]:
            items[f"code|{c['flow']}|{c['node']}"] = {"kind": "code", "flow": c["flow"], "node": c["node"],
                                                    "sha256": c["sha256"]}
    for rc in manifest.required_connections:
        for sc in rc.scopes:
            items[f"scope|{rc.provider}|{sc}"] = {"kind": "scope", "provider": rc.provider, "scope": sc}
    for pr in manifest.policy_proposals:
        items[f"proposal|{pr.key()}"] = {"kind": "proposal", **pr.model_dump()}
    for m in manifest.mcp_servers:
        items[f"mcp|{m.name}"] = {"kind": "mcp", "name": m.name, "target": m.command or m.url, "sha256": m.sha256,
                                  "fingerprint": hashlib.sha256(m.key().encode()).hexdigest()}
    for mr in manifest.model_requirements:
        items[f"cap|{mr.flow}|{mr.node}"] = {"kind": "capability", "flow": mr.flow, "node": mr.node,
                                             "capabilities": mr.capabilities}
    return items


def _same(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if a.get("kind") == "mcp":
        return a.get("fingerprint") == b.get("fingerprint")
    if a.get("kind") == "capability":
        return a.get("capabilities") == b.get("capabilities")
    if a.get("kind") == "code":
        return a.get("sha256") == b.get("sha256")
    return True


def diff_items(old: dict[str, dict[str, Any]], new: dict[str, dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """added / changed = widening (need re-approval); removed; unchanged (keep their approval)."""
    out: dict[str, list[dict[str, Any]]] = {"added": [], "changed": [], "removed": [], "unchanged": []}
    for k, v in new.items():
        if k not in old:
            out["added"].append({"key": k, **v})
        elif not _same(old[k], v):
            out["changed"].append({"key": k, **v, "previous": {kk: old[k].get(kk) for kk in old[k]
                                                                if kk not in ("state", "approved_by")}})
        else:
            out["unchanged"].append({"key": k, **v})
    for k, v in old.items():
        if k not in new:
            out["removed"].append({"key": k, **v})
    return out


def widening(diff: dict[str, list[dict[str, Any]]]) -> list[str]:
    return [d["key"] for d in diff["added"] + diff["changed"]]


def capability_ok(model: dict[str, Any], caps: Iterable[str], needs_local: bool) -> Optional[str]:
    """None if a registry model satisfies the capabilities and T-13, else the reason."""
    tags = set(model.get("tags") or [])
    local = "local" in tags or str(model.get("litellm_model", "")).startswith("ollama/")
    caps = set(caps)
    if ("local-only" in caps or needs_local) and not local:
        return "secret data or a local-only requirement: local models only (T-13)"
    if "tool-calling" in caps:
        from agentos.integrations.llm.provider_registry import model_supports_tools

        if not model_supports_tools(model["name"]):
            return "the model does not support tool calling"
    return None
