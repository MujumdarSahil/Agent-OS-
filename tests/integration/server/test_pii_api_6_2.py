"""6.2 PII API (MOCK, synthetic PII): GET /pii/policy and POST /pii/reveal edge cases. The 200 / 403 / 404 paths
with real flows are in use case 29 (tests/e2e/test_usecase_29.py)."""

from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

CARD = "4539 1488 0343 6467"  # synthetic, passes Luhn


@pytest_asyncio.fixture
async def app_client(tmp_path, monkeypatch):
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    project.mkdir()
    (project / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    token = "pii-api-test-token-6-2"
    for k, v in {"AGENTOS_API_TOKEN": token, "AGENTOS_VAULT_PATH": str(home / "vault.json"),
                 "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"), "AGENTOS_API_TOKEN_FILE": str(home / "api.token"),
                 "AGENTOS_DATA_DIR": str(home / "data"), "AGENTOS_MONGO_URI": "", "AGENTOS_INPROCESS_WORKER": "1",
                 "AGENTOS_INTERNAL_DOMAINS": "corp.local"}.items():
        monkeypatch.setenv(k, v)
    from agentos_server.app import create_app

    app = create_app(str(project))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False),
                               base_url="http://localhost",
                               headers={"Host": "localhost", "Authorization": f"Bearer {token}"}) as c:
            yield app, c


@pytest.mark.asyncio
async def test_policy_endpoint(app_client):
    _, c = app_client
    r = await c.get("/api/v2/pii/policy")
    assert r.status_code == 200
    body = r.json()
    assert body["levels"]["card"] == "secret" and body["levels"]["email"] == "confidential"
    assert set(body["modes"]) == {"mask", "hash", "tokenize"} and body["ner"] is False


@pytest.mark.asyncio
async def test_approval_values_resolve_pii_for_the_approver_and_audit(app_client):
    """Owner decision (T-14): the approver sees the exact values of the call waiting for approval; the events stay
    tokenized and every resolved token is audited."""
    import asyncio
    import json
    from pathlib import Path

    app, c = app_client
    email = "jane.roe.62@customer-mail.example"  # synthetic
    src = Path(__file__).resolve().parents[3] / "examples" / "usecases" / "05-visual-builder" / "flows"
    flow = {**json.loads((src / "approval.flow.json").read_text(encoding="utf-8")), "id": "pii_gate",
            "name": "pii_gate"}
    r = await c.post("/api/v2/flows", json=flow)
    assert r.status_code == 201, r.text
    assert (await c.post("/api/v2/flows/pii_gate/publish", json={"note": "t"})).status_code == 200
    rid = (await c.post("/api/v2/flows/pii_gate/runs",
                        json={"inputs": {"to": "ops@corp.local", "body": f"customer {email}"}})).json()["run_id"]
    for _ in range(300):
        if (await c.get(f"/api/v2/flows/pii_gate/runs/{rid}")).json()["status"] == "waiting":
            break
        await asyncio.sleep(0.03)
    events = (await c.get(f"/api/v2/flows/pii_gate/runs/{rid}/events")).text
    assert email not in events and "[[pii:email:" in events, "the stored events hold tokens, not the address"
    r = await c.post(f"/api/v2/flows/pii_gate/runs/{rid}/approval-values", json={"node_id": "gate"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["waiting"] is True and f"customer {email}" in json.dumps(body["arguments"])
    entries = [e for e in await app.state.audit.entries()
               if e["action"] == "pii.reveal" and e["details"].get("reason") == "approval"]
    assert {e["details"]["pii_type"] for e in entries} == {"email"} and email not in str(entries)
    assert all(e["details"]["run_id"] == rid for e in entries)
    r = await c.post(f"/api/v2/flows/pii_gate/runs/{rid}/approval-values", json={"node_id": "nope"})
    assert r.json() == {"waiting": False}


@pytest.mark.asyncio
async def test_reveal_rejects_non_tokens_and_audits_refusals(app_client):
    from agentos.security.pii.tokens import pii_vault_for

    app, c = app_client
    r = await c.post("/api/v2/pii/reveal", json={"token": "4539148803436467", "reason": "just a number"})
    assert r.status_code == 422
    r = await c.post("/api/v2/pii/reveal", json={"token": "[pii-token:card:0123456789abcdef]", "reason": "guess"})
    assert r.status_code == 404
    tok = await pii_vault_for(app.state.storage).redaction_token("card", CARD)
    r = await c.post("/api/v2/pii/reveal", json={"token": tok, "reason": f"dispute, customer said {CARD}"})
    assert r.status_code == 200 and r.json() == {"type": "card", "value": CARD}
    entries = [e for e in await app.state.audit.entries() if e["action"] == "pii.reveal"]
    assert [e["outcome"] for e in entries] == ["refused", "ok"]
    card_digits = CARD.replace(" ", "")
    assert CARD not in str(entries) and card_digits not in str(entries)
    # hash, prev_hash, ts and the token id are random hex/digits and can hold "4539" by chance: leave them out
    # before searching for a fragment of the card.
    fixed_parts = [{**{k: v for k, v in e.items() if k not in ("hash", "prev_hash", "ts", "target")},
                    "details": {k: v for k, v in e["details"].items() if k != "token_id"}} for e in entries]
    assert "4539" not in str(fixed_parts) and "[pii:card]" in entries[-1]["details"]["reason"]
