"""4.5 shared label and allowlist rules for knowledge_search (design: docs/evidence/4.5.md D7, D8). Used by BOTH the
static analyzer (publish) and the engine / tool proxy (run time), so they cannot disagree. No I/O here.

- Every retrieved chunk is UNTRUSTED; confidentiality = the KB's level (joined with the query's confidentiality:
  which chunks come back depends on the query); provenance = node / agent, ``kb:<id>``, and per chunk
  ``kb:<id>/doc:<doc>/chunk:<chunk>``.
- A flow may use a KB only when the KB's ``allowed_flows`` contains the flow id.
"""

from __future__ import annotations

from typing import Any, Iterable, Optional

from agentos.engine.flows.labels import Confidentiality, Label

_RANK = {"public": 0, "internal": 1, "confidential": 2, "secret": 3}
NO_INDEX = "knowledge bases are not available to this check (fail closed)"


def max_level(levels: Iterable[str]) -> str:
    best = "public"
    for lv in levels:
        if _RANK.get(lv, 3) > _RANK[best]:
            best = lv if lv in _RANK else "secret"
    return best


def result_label(kb_id: str, level: str, by: Optional[str] = None, chunk_ids: Iterable[str] = (),
                 inbound: Optional[Label] = None) -> Label:
    sources = {f"kb:{kb_id}"}
    if by:
        sources.add(by)
    for cid in chunk_ids:
        sources.add(f"kb:{kb_id}/doc:{cid.rsplit(':', 1)[0]}/chunk:{cid}")
    conf = level if level in _RANK else Confidentiality.SECRET.value
    if inbound is not None:
        conf = max_level([conf, inbound.confidentiality])
    return Label.untrusted(confidentiality=conf, sources=sources)


def _get(index: dict[str, Any], kb_id: Any) -> Any:
    return index.get(kb_id) if isinstance(kb_id, str) else None


def access_reasons(flow_id: str, kb_id: Any, index: Optional[dict[str, Any]]) -> list[str]:
    """Why ``flow_id`` may not use ``kb_id`` (empty = allowed)."""
    if index is None:
        return [NO_INDEX]
    kb = _get(index, kb_id)
    if kb is None:
        return [f"knowledge base {kb_id!r} does not exist"]
    if flow_id not in (kb.allowed_flows or []):
        return [f"flow {flow_id!r} is not on the allowed-flows list of knowledge base {kb_id!r}"]
    return []


def level_of(kb_id: Any, index: Optional[dict[str, Any]]) -> str:
    kb = _get(index or {}, kb_id)
    return kb.confidentiality if kb is not None else Confidentiality.SECRET.value


def pinned_kb(pinned_args: dict[str, Any]) -> Optional[str]:
    v = pinned_args.get("knowledge_search.kb")
    return v if isinstance(v, str) else None


def agent_tool_scope(flow_id: str, pinned_args: dict[str, Any], index: Optional[dict[str, Any]]
                     ) -> tuple[list[str], str, list[str]]:
    """(KB ids the agent may search, the most restrictive level among them, refusal reasons) for an agent of
    ``flow_id`` with the knowledge_search tool. Unknown -> secret (fail closed)."""
    if index is None:
        return [], Confidentiality.SECRET.value, [NO_INDEX]
    pin = pinned_kb(pinned_args)
    if pin is not None:
        reasons = access_reasons(flow_id, pin, index)
        return ([] if reasons else [pin]), level_of(pin, index), reasons
    kbs = sorted(k for k, info in index.items() if flow_id in (info.allowed_flows or []))
    if not kbs:
        return [], Confidentiality.SECRET.value, [
            f"agent has the knowledge_search tool but no knowledge base allows flow {flow_id!r}"]
    return kbs, max_level(index[k].confidentiality for k in kbs), []


def agent_context_label(flow_id: str, pinned_args: dict[str, Any], index: Optional[dict[str, Any]],
                        agent_id: str) -> Label:
    """What the agent's context may contain after reading with the tool (static bound)."""
    kbs, level, _ = agent_tool_scope(flow_id, pinned_args, index)
    return Label.untrusted(confidentiality=level, sources={agent_id, *(f"kb:{k}" for k in kbs)} or {agent_id})
