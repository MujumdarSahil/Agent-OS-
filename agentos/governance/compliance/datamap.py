"""Data map generator from published flows (Milestone 6.3).

Generates per-flow and org-wide mappings showing:
  which data (labels, PII types) -> which destination -> via which model -> with which approval.

Read-only over existing published flows, deployments, tool catalog, knowledge bases, and
approval settings. Does not modify Label, rules, or approval models.
"""

from __future__ import annotations

import csv
import datetime as _dt
import io
import json
from typing import Any, Dict, List, Optional

from agentos.integrations.approvals.store import approval_store_for
from agentos.governance.compliance.models import DataMapEntry, FlowDataMap, OrgDataMap
from agentos.engine.flows.environments import resolve_subflow_summaries
from agentos.engine.flows.labels import Label
from agentos.engine.flows.models import FlowDefinition
from agentos.engine.flows.net_guard import url_host
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.specs import BUILTIN_NODE_SPECS, SideEffectClass, effective_side_effect
from agentos.engine.flows.static_analyzer import StaticFlowAnalyzer
from agentos.engine.flows.tool_catalog import ToolLookupError, catalog_for_storage
from agentos.integrations.knowledge.store import knowledge_store_for

_SINK_EFFECTS = {SideEffectClass.EXTERNAL_SEND, SideEffectClass.WRITE, SideEffectClass.DESTRUCTIVE}
_SOURCE_TYPES = {"webhook_trigger", "manual_trigger", "inbox_trigger", "knowledge_search", "fetch_url", "tool"}
_MODEL_NODE_TYPES = {"llm", "agent"}
_DECLASSIFIER_TYPES = {"validator", "quarantined_extraction"}


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _csv_safe(value: Any) -> str:
    """Prevent CSV formula injection in spreadsheet tools."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _extract_pii_types(label: Optional[Label], analysis: Optional[Dict[str, Any]]) -> tuple[List[str], Optional[str]]:
    """Read any pii:* tags if present (future 6.2 compatibility); document 2.0 label scope."""
    tags = getattr(label, "tags", None)
    found: set[str] = set()
    if tags:
        for t in tags:
            if isinstance(t, str) and t.startswith("pii:"):
                found.add(t[len("pii:"):])
    if isinstance(analysis, dict):
        for t in analysis.get("pii_types") or []:
            if isinstance(t, str) and t:
                found.add(t)
    if found:
        return sorted(found), None
    if not hasattr(Label, "tags"):
        return [], "Static PII types are not tagged in 2.0 labels (integrity/confidentiality/sources only)."
    return [], None


def _sink_destination(node_type: str, cfg: Dict[str, Any], pinned: Dict[str, Any], tool_name: Optional[str] = None) -> str:
    """Extract human-readable destination for a sink node or agent sink tool."""
    if tool_name:
        if tool_name == "send_email":
            val = pinned.get("send_email.to") or pinned.get("to") or cfg.get("to")
            return str(val) if val else "(dynamic / unpinned email recipient)"
        if tool_name == "send_slack":
            val = pinned.get("send_slack.channel") or pinned.get("channel") or cfg.get("channel")
            return str(val) if val else "(dynamic / unpinned slack channel)"
        return f"tool:{tool_name}"

    if node_type == "send_email":
        val = pinned.get("to") or cfg.get("to")
        return str(val) if val else "(dynamic / unpinned email recipient)"
    if node_type == "send_slack":
        val = pinned.get("channel") or cfg.get("channel")
        return str(val) if val else "(dynamic / unpinned slack channel)"
    if node_type == "github_issue":
        val = pinned.get("repo") or cfg.get("repo")
        return str(val) if val else "(dynamic / unpinned GitHub repo)"
    if node_type == "http_request":
        raw_url = pinned.get("url") or cfg.get("url")
        if isinstance(raw_url, str) and raw_url.strip():
            host = url_host(raw_url)
            return host or raw_url
        return "(dynamic / unpinned HTTP URL)"
    return node_type


def _describe_data_sources(flow_def: FlowDefinition, kb_levels: Dict[str, str]) -> List[Dict[str, Any]]:
    sources: List[Dict[str, Any]] = []
    for nid in sorted(flow_def.nodes):
        node = flow_def.nodes[nid]
        cfg = node.config or {}
        if node.type in _SOURCE_TYPES or (
            node.type == "http_request" and effective_side_effect(node.type, cfg) == SideEffectClass.READ
        ):
            info: Dict[str, Any] = {"node_id": nid, "type": node.type}
            if node.type == "inbox_trigger":
                info["connection"] = cfg.get("connection")
                info["confidentiality"] = cfg.get("confidentiality") or "confidential"
            elif node.type == "knowledge_search":
                kb_id = cfg.get("kb_id") or (node.pinned_args or {}).get("kb_id")
                info["kb_id"] = kb_id
                if kb_id and kb_id in kb_levels:
                    info["confidentiality"] = kb_levels[kb_id]
            elif node.type == "http_request":
                info["url"] = (node.pinned_args or {}).get("url") or cfg.get("url")
            sources.append(info)
        elif node.type == "agent":
            for tool in cfg.get("tools") or []:
                if tool in ("fetch_url", "knowledge_search") or str(tool).startswith("mcp."):
                    s_info: Dict[str, Any] = {"node_id": nid, "type": f"agent_tool:{tool}"}
                    if tool == "knowledge_search":
                        kb_id = (node.pinned_args or {}).get("knowledge_search.kb_id") or (node.pinned_args or {}).get("kb_id")
                        s_info["kb_id"] = kb_id
                        if kb_id and kb_id in kb_levels:
                            s_info["confidentiality"] = kb_levels[kb_id]
                    sources.append(s_info)
    return sources


async def _map_single_flow(
    storage: Any,
    flow_rec: Any,
    *,
    environment: str,
    in_production: bool,
    policy: SecurityPolicy,
    catalog: Any,
    kb_levels: Dict[str, str],
) -> FlowDataMap:
    warnings: List[str] = []
    published_at = flow_rec.published_at.isoformat() if flow_rec.published_at else None
    try:
        flow_def = FlowDefinition(
            id=flow_rec.id,
            name=flow_rec.name,
            entrypoint=flow_rec.entrypoint,
            nodes=flow_rec.nodes,
            edges=flow_rec.edges,
            loops=flow_rec.loops,
        )
    except Exception as exc:
        return FlowDataMap(
            flow_id=flow_rec.id,
            flow_name=flow_rec.name,
            version=flow_rec.version or 0,
            environment=environment,
            in_production=in_production,
            published_at=published_at,
            published_by=flow_rec.published_by,
            warnings=[f"Invalid flow definition: {exc}"],
        )

    try:
        summaries = await resolve_subflow_summaries(storage, flow_def)
    except Exception as exc:
        summaries = {}
        warnings.append(f"Could not resolve subflow summaries: {exc}")

    analyzer = StaticFlowAnalyzer(
        flow=flow_def,
        policy=policy,
        subflow_summaries=summaries,
        tool_catalog=catalog,
    )
    node_output_labels, node_effective_inbound, _ = analyzer._propagate_labels_fixpoint()
    control = analyzer.control_labels(node_output_labels)

    approval_settings = await approval_store_for(storage).get_settings(flow_rec.id)
    approver_meta = {
        "roles": list(approval_settings.approvers.roles),
        "users": list(approval_settings.approvers.users),
        "expiry_minutes": approval_settings.expiry_minutes,
        "slack_channel": approval_settings.slack.channel if approval_settings.slack else None,
        "email_channel": approval_settings.email.channel if approval_settings.email else None,
    }

    data_sources = _describe_data_sources(flow_def, kb_levels)
    source_labels = [
        f"{s['node_id']} ({s['type']})" for s in data_sources
    ]

    entries: List[DataMapEntry] = []

    for nid in sorted(flow_def.nodes):
        node = flow_def.nodes[nid]
        cfg = node.config or {}
        pinned = node.pinned_args or {}
        ancestors = flow_def.ancestors(nid)
        path_nodes = sorted(ancestors | {nid})

        # Upstream models
        models: List[Dict[str, str]] = []
        for pid in path_nodes:
            pn = flow_def.nodes[pid]
            if pn.type in _MODEL_NODE_TYPES:
                models.append({
                    "node_id": pid,
                    "node_type": pn.type,
                    "model": str((pn.config or {}).get("model") or "(default router)"),
                })

        # Upstream declassifiers
        declassifiers: List[Dict[str, str]] = []
        for pid in sorted(ancestors):
            pn = flow_def.nodes[pid]
            if pn.type in _DECLASSIFIER_TYPES:
                declassifiers.append({"node_id": pid, "node_type": pn.type})

        # Upstream / targeting approvals
        approvals: List[Dict[str, Any]] = []
        for pid in sorted(ancestors):
            pn = flow_def.nodes[pid]
            if pn.type == "approval":
                approves_cfg = (pn.config or {}).get("approves") or {}
                if approves_cfg.get("sink_node") == nid or nid in flow_def.nodes:
                    approvals.append({
                        "node_id": pid,
                        "sink_node": approves_cfg.get("sink_node"),
                        "args": list(approves_cfg.get("args") or []),
                        "approvers": approver_meta,
                    })
        # Also include any approval node explicitly targeting this sink even if arranged via sibling/config
        known_approval_ids = {a["node_id"] for a in approvals}
        for aid, anode in sorted(flow_def.nodes.items()):
            if anode.type == "approval" and aid not in known_approval_ids:
                approves_cfg = (anode.config or {}).get("approves") or {}
                if approves_cfg.get("sink_node") == nid:
                    approvals.append({
                        "node_id": aid,
                        "sink_node": approves_cfg.get("sink_node"),
                        "args": list(approves_cfg.get("args") or []),
                        "approvers": approver_meta,
                    })

        inbound = node_effective_inbound.get(nid, Label.trusted())
        if nid in control:
            inbound = inbound.join(control[nid])

        # Direct sink node
        eff = effective_side_effect(node.type, cfg)
        if eff in _SINK_EFFECTS:
            # Join arg labels reaching this sink
            arg_labels = [
                node_output_labels.get(e.source, {}).get(src_field)
                for e in flow_def.edges
                if e.target == nid
                for src_field in e.arg_mapping.values()
            ]
            lbl = Label.join_all([inbound, *[x for x in arg_labels if x is not None]], default=inbound)
            pii_types, pii_note = _extract_pii_types(lbl, flow_rec.analysis)
            entries.append(
                DataMapEntry(
                    flow_id=flow_rec.id,
                    flow_name=flow_rec.name,
                    version=flow_rec.version or 0,
                    environment=environment,
                    in_production=in_production,
                    sink_node_id=nid,
                    sink_type=node.type,
                    side_effect=eff.value,
                    destination=_sink_destination(node.type, cfg, pinned),
                    data_sources=source_labels,
                    label_integrity=lbl.integrity,
                    label_confidentiality=lbl.confidentiality,
                    label_sources=sorted(lbl.sources),
                    pii_types=pii_types,
                    pii_note=pii_note,
                    models=models,
                    approval_required=bool(approvals),
                    approvals=approvals,
                    declassifiers=declassifiers,
                )
            )

        # Agent node with sink tools
        if node.type == "agent":
            ctx_lbl = analyzer._agent_context(node, inbound)
            for tool_name in cfg.get("tools") or []:
                tool_eff: Optional[SideEffectClass] = None
                try:
                    entry = catalog.resolve(tool_name)
                    tool_eff = entry.spec.side_effect
                except ToolLookupError:
                    spec = BUILTIN_NODE_SPECS.get(tool_name)
                    if spec:
                        tool_eff = spec.side_effect
                if tool_eff in _SINK_EFFECTS:
                    pii_types, pii_note = _extract_pii_types(ctx_lbl, flow_rec.analysis)
                    entries.append(
                        DataMapEntry(
                            flow_id=flow_rec.id,
                            flow_name=flow_rec.name,
                            version=flow_rec.version or 0,
                            environment=environment,
                            in_production=in_production,
                            sink_node_id=nid,
                            sink_type=f"agent:{tool_name}",
                            side_effect=tool_eff.value,
                            destination=_sink_destination(node.type, cfg, pinned, tool_name=tool_name),
                            data_sources=source_labels,
                            label_integrity=ctx_lbl.integrity,
                            label_confidentiality=ctx_lbl.confidentiality,
                            label_sources=sorted(ctx_lbl.sources),
                            pii_types=pii_types,
                            pii_note=pii_note,
                            models=models,
                            approval_required=bool(approvals),
                            approvals=approvals,
                            declassifiers=declassifiers,
                        )
                    )

    return FlowDataMap(
        flow_id=flow_rec.id,
        flow_name=flow_rec.name,
        version=flow_rec.version or 0,
        environment=environment,
        in_production=in_production,
        published_at=published_at,
        published_by=flow_rec.published_by,
        data_sources=data_sources,
        entries=entries,
        warnings=warnings,
    )


async def build_data_map(
    storage: Any,
    policy: Optional[SecurityPolicy] = None,
    *,
    flow_id: Optional[str] = None,
    version: Optional[int] = None,
    generated_at: Optional[str] = None,
) -> OrgDataMap:
    """Build per-flow or org-wide data map from published flows."""
    policy = policy or SecurityPolicy()
    catalog = await catalog_for_storage(storage)
    kb_levels: Dict[str, str] = {}
    try:
        for kb in await knowledge_store_for(storage).list_kbs():
            kb_levels[kb.id] = kb.confidentiality
    except Exception:
        pass

    drafts = await storage.flows.list_flows() if getattr(storage, "flows", None) else []
    if flow_id is not None:
        drafts = [d for d in drafts if d.id == flow_id]
        if not drafts:
            # Check if versions exist even without draft
            versions = await storage.flows.list_versions(flow_id)
            if versions:
                drafts = [versions[-1]]

    flow_maps: List[FlowDataMap] = []
    all_entries: List[DataMapEntry] = []

    for d in sorted(drafts, key=lambda f: f.id):
        versions = await storage.flows.list_versions(d.id)
        if not versions:
            continue

        cur_deps = {}
        if getattr(storage, "deployments", None) is not None:
            cur_deps = await storage.deployments.current(d.id)

        prod_dep = cur_deps.get("production")
        staging_dep = cur_deps.get("staging")

        target_rec = None
        env_label = "published"
        in_prod = False

        if version is not None:
            target_rec = await storage.flows.get_version(d.id, version)
            if target_rec is None:
                continue
            if prod_dep and prod_dep.version == version:
                env_label = "production"
                in_prod = True
            elif staging_dep and staging_dep.version == version:
                env_label = "staging"
        elif prod_dep is not None:
            target_rec = await storage.flows.get_version(d.id, prod_dep.version)
            env_label = "production"
            in_prod = True
        else:
            target_rec = versions[-1]
            if staging_dep and staging_dep.version == target_rec.version:
                env_label = "staging"

        if target_rec is None:
            continue

        fmap = await _map_single_flow(
            storage,
            target_rec,
            environment=env_label,
            in_production=in_prod,
            policy=policy,
            catalog=catalog,
            kb_levels=kb_levels,
        )
        flow_maps.append(fmap)
        all_entries.extend(fmap.entries)

    return OrgDataMap(
        generated_at=generated_at or _now_iso(),
        flow_count=len(flow_maps),
        entry_count=len(all_entries),
        flows=flow_maps,
        entries=all_entries,
    )


def data_map_to_json(data_map: OrgDataMap) -> str:
    return json.dumps(data_map.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"


def data_map_to_csv(data_map: OrgDataMap) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "flow_id",
        "flow_name",
        "version",
        "environment",
        "in_production",
        "data_sources",
        "label_integrity",
        "label_confidentiality",
        "label_sources",
        "pii_types",
        "sink_node_id",
        "sink_type",
        "side_effect",
        "destination",
        "models",
        "approval_required",
        "approvals",
        "declassifiers",
    ])
    for e in data_map.entries:
        models_str = "; ".join(f"{m['node_id']}:{m['model']}" for m in e.models)
        approvals_str = "; ".join(
            f"{a['node_id']}(roles={','.join(a.get('approvers', {}).get('roles') or [])})"
            for a in e.approvals
        )
        declass_str = "; ".join(f"{d['node_id']}:{d['node_type']}" for d in e.declassifiers)
        writer.writerow([
            _csv_safe(e.flow_id),
            _csv_safe(e.flow_name),
            str(e.version),
            _csv_safe(e.environment),
            "true" if e.in_production else "false",
            _csv_safe("; ".join(e.data_sources)),
            _csv_safe(e.label_integrity),
            _csv_safe(e.label_confidentiality),
            _csv_safe("; ".join(e.label_sources)),
            _csv_safe("; ".join(e.pii_types)),
            _csv_safe(e.sink_node_id),
            _csv_safe(e.sink_type),
            _csv_safe(e.side_effect),
            _csv_safe(e.destination),
            _csv_safe(models_str),
            "true" if e.approval_required else "false",
            _csv_safe(approvals_str),
            _csv_safe(declass_str),
        ])
    return buf.getvalue()
