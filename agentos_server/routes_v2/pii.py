"""6.2 PII API (v2).

- GET  /pii/policy   the PII types, their confidentiality levels and the redaction modes (read; for the UI)
- POST /pii/reveal   the value behind ONE token (storage or redaction token). Admin only. The reveal is audited
                     BEFORE the value is returned: if the audit entry cannot be written, the call fails with 503
                     and nothing is revealed. The audit entry holds the token's type and id and the reason (with
                     PII scrubbed), never the value.

Approvers (owner decision, T-14) see the exact values of the call they approve through
``POST /flows/{flow_id}/runs/{run_id}/approval-values`` (flows.py), which uses ``resolve_for_approval`` below.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from agentos.security.pii.detectors import PII_TYPES
from agentos.security.pii.events import detokenize_value
from agentos.security.pii.policy import default_policy
from agentos.security.pii.redact import MODES
from agentos.security.pii.scrub import scrub_text
from agentos.security.pii.tokens import REDACTION_TOKEN_RE, STORAGE_TOKEN_RE, pii_vault_for
from agentos_server.audit_support import audit

router = APIRouter(tags=["v2-pii"])


class RevealBody(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    reason: str = Field(min_length=3, max_length=300)


@router.get("/pii/policy")
async def pii_policy() -> dict:
    pol = default_policy()
    return {"types": list(PII_TYPES), "enabled": sorted(pol.enabled), "levels": dict(pol.levels),
            "modes": list(MODES), "ner": pol.ner is not None}


def _storage_tokens(value: Any, out: set[str], depth: int = 0) -> None:
    if depth > 32:
        return
    if isinstance(value, str):
        out.update(m.group(0) for m in STORAGE_TOKEN_RE.finditer(value))
    elif isinstance(value, dict):
        for v in value.values():
            _storage_tokens(v, out, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _storage_tokens(v, out, depth + 1)


async def resolve_for_approval(request: Request, value: Any, *, run_id: str, node_id: str) -> Any:
    """6.2 owner decision (T-14): the values an approver must see. Storage tokens in ``value`` (the arguments of a
    sink waiting for approval) are turned back into values. Each distinct token is audited as ``pii.reveal``
    (reason ``approval``, token id and type only) BEFORE anything is returned; if auditing fails nothing is."""
    tokens: set[str] = set()
    _storage_tokens(value, tokens)
    if not tokens:
        return value
    for tok in sorted(tokens):
        m = STORAGE_TOKEN_RE.fullmatch(tok)
        if m:
            await audit(request, "pii.reveal", "pii_token", m.group(2), details={
                "pii_type": m.group(1), "token_id": m.group(2), "reason": "approval", "run_id": run_id,
                "node_id": node_id})
    return await detokenize_value(value, pii_vault_for(request.app.state.storage))


@router.post("/pii/reveal")
async def reveal(request: Request, body: RevealBody) -> dict:
    tok = body.token.strip()
    m = STORAGE_TOKEN_RE.fullmatch(tok) or REDACTION_TOKEN_RE.fullmatch(tok)
    if not m:
        raise HTTPException(status_code=422, detail="not a PII token")
    pii_type, tid = m.group(1), m.group(2)
    vault = pii_vault_for(request.app.state.storage)
    found = await vault.reveal(tok)
    details = {"pii_type": pii_type, "token_id": tid, "reason": scrub_text(body.reason)[:300]}
    if found is None:
        await audit(request, "pii.reveal", "pii_token", tid, outcome="refused",
                    details={**details, "why": "unknown token or key mismatch"})
        raise HTTPException(status_code=404, detail="token not found (or not readable with this install's key)")
    await audit(request, "pii.reveal", "pii_token", tid, details=details)  # before the value leaves
    return {"type": found[0], "value": found[1]}
