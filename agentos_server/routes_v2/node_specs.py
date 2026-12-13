"""
Read-only node spec catalogue (/api/v2/node-specs).

The visual flow builder generates its palette, config forms and argument-mapping
editor from this list, so the UI never hard-codes node types.
"""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Request

from agentos.engine.flows.specs import BUILTIN_NODE_SPECS, SANDBOX_TOOL_TYPES, NodeSpec

router = APIRouter(prefix="/node-specs", tags=["v2-node-specs"])


def _spec_to_dict(spec: NodeSpec) -> Dict[str, Any]:
    return {
        "type": spec.type,
        "side_effect": spec.side_effect.value,
        "idempotent": spec.idempotent,
        "timeout_seconds": spec.timeout_seconds,
        "config_schema": spec.config_schema,
        "input_schema": spec.input_schema,
        "output_schema": spec.output_schema,
        "sink_rules": {arg: rule.model_dump(exclude={"only_when_present"}) for arg, rule in spec.sink_rules.items()},  # engine-only flag (5.7a)
        "constrained_fields": list(spec.constrained_fields),
    }


@router.get("")
async def list_node_specs(request: Request) -> List[Dict[str, Any]]:
    """Return every built-in NodeSpec, sorted by type. Read-only."""
    from agentos.integrations.llm.provider_registry import enabled_model_ids
    from agentos.integrations.llm.router_factory import get_fallback_policy_cache

    models = sorted(enabled_model_ids(get_fallback_policy_cache()))
    policy = getattr(request.app.state, "security_policy", None)
    out = []
    for t in sorted(BUILTIN_NODE_SPECS):
        d = _spec_to_dict(BUILTIN_NODE_SPECS[t])
        props = d["config_schema"].get("properties", {})
        if t in ("llm", "agent", "quarantined_extraction") and "model" in props and models:
            # 2.3: the builder offers only models served by enabled providers (checked again on save/publish)
            d["config_schema"] = {**d["config_schema"], "properties": {**props, "model": {**props["model"], "enum": models}}}
        if t in ("quarantined_extraction", "validator"):
            # 2.5b: both declassify; the shared field builder offers admin allowlists by NAME only (no entries)
            d["declassifies"] = True
            d["allowlist_names"] = sorted((getattr(policy, "allowlists", None) or {}).keys())
        if t == "knowledge_search":
            # 4.5: the builder offers the knowledge bases this caller can see (checked again at publish and run time)
            from agentos.security.access.permissions import allows
            from agentos.integrations.knowledge.service import KnowledgeService

            p = getattr(request.state, "principal", None)
            admin = p is not None and allows(p.role, "admin")
            kbs = [kb.id for kb in await KnowledgeService.for_storage(request.app.state.storage).list_kbs()
                   if admin or kb.confidentiality not in ("confidential", "secret")]
            if kbs:
                d["config_schema"] = {**d["config_schema"],
                                      "properties": {**props, "kb": {**props["kb"], "enum": kbs}}}
        if t in SANDBOX_TOOL_TYPES:
            d["agent_tool_only"] = True  # 3.5: given to agents, never a flow step (the palette hides it)
        out.append(d)
    return out
