"""6.1 company rules API (/api/v2/company-rules). Design: docs/evidence/6.1.md D5, D6.

- GET    /company-rules                        active version (YAML + parsed), pending changes, blocked flows (read)
- GET    /company-rules/versions               every version with who, when and the diff (read)
- POST   /company-rules/validate               parse + validate YAML, nothing stored (admin)
- POST   /company-rules/preview                "test this rule against existing flows": what would change (admin)
- PUT    /company-rules                        propose a new version; active at once unless a second admin is
                                               required (admin; audited BEFORE it is stored, with the diff)
- POST   /company-rules/versions/{n}/approve   second admin activates a pending version (admin; audited)
- POST   /company-rules/versions/{n}/reject    (admin; audited)
- POST   /company-rules/check-flow             which company rules apply to each node of a flow (build)

Activation re-evaluates every published flow version (D6) and stores the ones newly refused as "blocked by company
rule"; runs of those versions are stopped at the sink by the same rules at runtime (nothing is sent).
"""

from __future__ import annotations

import hashlib
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from agentos.storage.company_rules_store import (
    CompanyRulesStore, RulesChangeRefused, audit_diff_summary, company_rules_store_for, make_diff,
)
from agentos.engine.flows.company_rules import MAX_YAML_BYTES, CompanyRules, RulesDocumentError, parse_rules_yaml
from agentos.engine.flows.policy import SecurityPolicy
from agentos_server.audit_support import audit

router = APIRouter(tags=["v2-company-rules"])
MAX_FLOWS_CHECKED = 2000


class RulesBody(BaseModel):
    yaml: str = Field(max_length=MAX_YAML_BYTES)
    comment: str = Field(default="", max_length=500)


class FlowBody(BaseModel):
    flow: dict[str, Any]


def _storage(request: Request) -> Any:
    storage = getattr(request.app.state, "storage", None)
    if storage is None:
        raise HTTPException(status_code=503, detail="Storage is not available")
    return storage


def _store(request: Request) -> CompanyRulesStore:
    return company_rules_store_for(_storage(request))


def _policy(request: Request) -> SecurityPolicy:
    pol = getattr(request.app.state, "security_policy", None)
    if pol is None:
        pol = SecurityPolicy()
        request.app.state.security_policy = pol
    return pol


def _who(request: Request) -> str:
    p = getattr(request.state, "principal", None)
    if p is None:
        return "anonymous"
    return getattr(p, "user_id", None) or getattr(p, "actor", "anonymous")


async def _admin_count(request: Request) -> int:
    access = getattr(request.app.state, "access", None)
    if access is None:
        return 0
    from agentos.security.workspaces.context import current_workspace

    # 6.5: admins of THIS workspace (the two-admin rule is per workspace)
    return sum(1 for m in await access.members_of(current_workspace()) if m["role"] == "admin" and not m["disabled"])


def _parse(text: str) -> CompanyRules:
    try:
        return parse_rules_yaml(text)
    except RulesDocumentError as e:
        raise HTTPException(status_code=422, detail={"error": "invalid company rules", "message": str(e)})


# ------------------------------------------------------------------------------------------- evaluation (D6)


def _status(check: dict[str, Any], notes: dict[str, list[dict[str, Any]]]) -> str:
    if any(v["target_arg"] == "(company rule)" for v in check["violations"]):
        return "blocked"
    if any(n["effect"] == "approval" for ns in notes.values() for n in ns):
        return "needs_approval"
    if any(n["effect"] == "deny" and n.get("maybe") for ns in notes.values() for n in ns):
        return "checked_at_runtime"
    return "ok"


async def _check(storage: Any, policy: SecurityPolicy, rec: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """static_check (publish analyzer) + the company notes per node."""
    from agentos.engine.flows.environments import flow_definition, resolve_subflow_summaries, static_check, tool_catalog
    from agentos.engine.flows.static_analyzer import StaticFlowAnalyzer

    check = await static_check(storage, policy, rec)
    notes: dict[str, Any] = {}
    try:
        fd = flow_definition(rec)
        res = StaticFlowAnalyzer(flow=fd, policy=policy, subflow_summaries=await resolve_subflow_summaries(storage, fd),
                                 tool_catalog=await tool_catalog(storage)).verify()
        notes = res.company_notes
    except Exception:  # the definition error is already in check["violations"]
        pass
    return check, notes


async def published_versions(storage: Any) -> list[Any]:
    out: list[Any] = []
    for f in await storage.flows.list_flows():
        for v in await storage.flows.list_versions(f.id):
            if getattr(v, "status", "published") == "published" and v.version is not None:
                out.append(v)
                if len(out) >= MAX_FLOWS_CHECKED:
                    return out
    return out


async def evaluate_flows(storage: Any, base: SecurityPolicy, before: Optional[CompanyRules],
                         after: Optional[CompanyRules]) -> list[dict[str, Any]]:
    """Every published flow version under ``before`` and ``after`` rules (same publish analyzer)."""
    pol_before = base.model_copy(update={"company_rules": before})
    pol_after = base.model_copy(update={"company_rules": after})
    pol_none = base.model_copy(update={"company_rules": None})
    rows = []
    for rec in await published_versions(storage):
        b_check, b_notes = await _check(storage, pol_before, rec)
        a_check, a_notes = await _check(storage, pol_after, rec)
        n_check = (await _check(storage, pol_none, rec))[0] if after is not None else a_check
        rows.append({
            "flow_id": rec.id, "version": rec.version, "name": rec.name or rec.id,
            "before": _status(b_check, b_notes), "after": _status(a_check, a_notes),
            "valid_without_company_rules": n_check["passed"],
            "company_violations": [v for v in a_check["violations"] if v["target_arg"] == "(company rule)"],
            "notes": a_notes,
        })
    return rows


async def activate_and_reevaluate(request: Request, store: CompanyRulesStore) -> dict[str, Any]:
    """Load the active rules into the server policy and mark newly violating published flows (D6)."""
    storage = _storage(request)
    policy = _policy(request)
    n, doc, _ = await store.active()
    policy.company_rules = doc
    rows = await evaluate_flows(storage, policy, None, doc)
    blocks = [{"flow_id": r["flow_id"], "version": r["version"], "name": r["name"],
               "reasons": [v["reason"] for v in r["company_violations"]][:20]}
              for r in rows if r["valid_without_company_rules"] and r["company_violations"]]
    await store.set_blocks(blocks, n)
    from agentos_server.audit_support import audit_best_effort

    await audit_best_effort(request.app, "company_rules.reevaluate", "company_rules", f"v{n}", details={
        "checked": len(rows), "blocked_count": len(blocks),
        "blocked": [f"{b['flow_id']}@v{b['version']}"[:60] for b in blocks][:50]})
    return {"version": n, "checked": len(rows), "blocked": blocks}


# ------------------------------------------------------------------------------------------- routes


@router.get("/company-rules")
async def get_rules(request: Request) -> dict[str, Any]:
    store = _store(request)
    n, doc, text = await store.active()
    return {
        "version": n, "yaml": text, "rules": doc.model_dump(mode="json") if doc else None,
        "rules_change_approval": bool(doc and doc.rules_change_approval),
        "pending": [v.model_dump() for v in await store.pending()],
        "blocked_flows": await store.list_blocks(),
        "admins": await _admin_count(request),
    }


@router.get("/company-rules/versions")
async def list_versions(request: Request) -> list[dict[str, Any]]:
    return [v.model_dump() for v in await _store(request).history()]


@router.post("/company-rules/validate")
async def validate(body: RulesBody) -> dict[str, Any]:
    try:
        doc = parse_rules_yaml(body.yaml)
    except RulesDocumentError as e:
        return {"valid": False, "error": str(e)}
    return {"valid": True, "error": None, "rules": len(doc.rules), "parsed": doc.model_dump(mode="json")}


@router.post("/company-rules/preview")
async def preview(body: RulesBody, request: Request) -> dict[str, Any]:
    """Test the candidate rules against every published flow version; nothing is stored or changed."""
    candidate = _parse(body.yaml)
    store = _store(request)
    _, current, _ = await store.active()
    rows = await evaluate_flows(_storage(request), _policy(request), current, candidate)
    changes = [{k: r[k] for k in ("flow_id", "version", "name", "before", "after", "company_violations")}
               for r in rows if r["before"] != r["after"]]
    return {"checked": len(rows), "changes": changes}


@router.put("/company-rules")
async def propose(body: RulesBody, request: Request) -> dict[str, Any]:
    _parse(body.yaml)
    store = _store(request)
    base_n, _, base_yaml = await store.active()
    diff = make_diff(base_yaml, body.yaml, base_n, base_n + 1)
    # audited BEFORE it is stored (503 and nothing changes if the entry cannot be written)
    # the entry commits to the full diff by its hash and names the rules added / removed / changed; the diff itself
    # is kept unchangeable in the version record (the audit log holds metadata only)
    await audit(request, "company_rules.propose", "company_rules", f"v{base_n}", details={
        "base_version": base_n, "sha256": hashlib.sha256(body.yaml.encode("utf-8")).hexdigest(),
        **audit_diff_summary(base_yaml, body.yaml, diff, body.comment)})
    try:
        rec = await store.propose(body.yaml, _who(request), admin_count=await _admin_count(request),
                                  comment=body.comment)
    except RulesChangeRefused as e:
        await audit(request, "company_rules.propose", "company_rules", f"v{base_n}", outcome="refused",
                    details={"reason": str(e)[:200]})
        raise HTTPException(status_code=409, detail=str(e))
    out: dict[str, Any] = {"version": rec.model_dump()}
    if rec.status == "active":
        await audit(request, "company_rules.activate", "company_rules", f"v{rec.version}",
                    details={"version": rec.version, "approved_by": rec.decided_by, "second_admin": False})
        out["reevaluation"] = await activate_and_reevaluate(request, store)
    return out


@router.post("/company-rules/versions/{n}/approve")
async def approve(n: int, request: Request) -> dict[str, Any]:
    store = _store(request)
    rec = await store.get(n)
    await audit(request, "company_rules.approve", "company_rules", f"v{n}", details={
        "version": n, "proposed_by": rec.proposed_by if rec else None})
    try:
        rec = await store.approve(n, _who(request))
    except (RulesChangeRefused, RulesDocumentError) as e:
        await audit(request, "company_rules.approve", "company_rules", f"v{n}", outcome="refused",
                    details={"reason": str(e)[:200]})
        raise HTTPException(status_code=409, detail=str(e))
    await audit(request, "company_rules.activate", "company_rules", f"v{n}",
                details={"version": n, "approved_by": rec.decided_by, "second_admin": True})
    return {"version": rec.model_dump(), "reevaluation": await activate_and_reevaluate(request, store)}


@router.post("/company-rules/versions/{n}/reject")
async def reject(n: int, request: Request) -> dict[str, Any]:
    store = _store(request)
    await audit(request, "company_rules.reject", "company_rules", f"v{n}", details={"version": n})
    try:
        rec = await store.reject(n, _who(request))
    except RulesChangeRefused as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"version": rec.model_dump()}


@router.post("/company-rules/check-flow")
async def check_flow(body: FlowBody, request: Request) -> dict[str, Any]:
    """Which company rules apply to each node of the given (draft) flow. Read-only."""
    from agentos.storage.company_rules_store import refresh_policy
    from agentos.engine.flows.models import FlowDefinition
    from agentos.engine.flows.static_analyzer import StaticFlowAnalyzer
    from agentos.engine.flows.tool_catalog import catalog_for_storage

    storage = _storage(request)
    policy = _policy(request)
    await refresh_policy(storage, policy)
    # the editor sends its canvas record (status, version null for a draft): only the definition fields are checked
    raw = {k: v for k, v in body.flow.items() if k in FlowDefinition.model_fields and v is not None}
    try:
        fd = FlowDefinition.model_validate(raw)
    except Exception as e:
        raise HTTPException(status_code=422, detail=str(e)[:500])
    res = StaticFlowAnalyzer(flow=fd, policy=policy, tool_catalog=await catalog_for_storage(storage)).verify()
    return {
        "rules_version": (await _store(request).active_version()),
        "notes": res.company_notes,
        "company_violations": [{"node_id": v.node_id, "reason": v.reason} for v in res.violations
                               if v.target_arg == "(company rule)"],
    }
