"""6.1 Part A company rules API (MOCK, file storage, temp home via conftest).

Versioned + audited changes, the two-admin option (and its refusal with one admin), re-evaluation of published flows
("blocked by company rule"), the preview ("test against existing flows"), per-node notes, role checks.
"""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient
from tests.unit.agentos.sso.mfa_login import finish_login  # 6.4: admins pass the MFA step (D2)

from agentos.security.access import passwords as pw

LEGACY = "company-rules-test-legacy-token"
PASSWORD = "amber-quarry-willow-58"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}

RIVAL = """
rules:
  - id: competitor-domains
    kind: restrict_destinations
    destination: email_domain
    deny: [rival.example]
"""
TWO_ADMINS = RIVAL + "rules_change_approval: true\n"


def flow(fid: str, to: str) -> dict:
    return {"id": fid, "name": fid, "entrypoint": "trig", "nodes": {
        "trig": {"id": "trig", "type": "manual_trigger"},
        "send": {"id": "send", "type": "send_email", "pinned_args": {"to": to, "subject": "s", "body": "b"}}},
        "edges": [{"source": "trig", "target": "send", "arg_mapping": {}}]}


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_V1_NO_AUTH", raising=False)
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    from agentos_server.app import create_app

    return create_app(str(tmp_path))


def _client(app, **headers) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                       headers={"Host": "localhost", **headers})


async def _session(app, username: str, role: str) -> AsyncClient:
    svc = app.state.access
    if await svc.find_user(username) is None:
        await svc.create_user(username, None, role, PASSWORD)
    c = _client(app)
    r = await c.post("/api/v2/auth/login", json={"username": username, "password": PASSWORD}, headers=UI)
    r = await finish_login(c, r, username, UI)
    assert r.status_code == 200, r.text
    c.headers.update({**UI, "X-AgentOS-CSRF": r.json()["me"]["csrf_token"]})
    return c


@pytest.mark.asyncio
async def test_change_is_versioned_audited_and_reevaluates_published_flows(app):
    async with app.router.lifespan_context(app):
        admin = await _session(app, "alice", "admin")
        for fid, to in (("ok_flow", "ops@corp.example"), ("rival_flow", "ceo@rival.example")):
            assert (await admin.post("/api/v2/flows", json=flow(fid, to))).status_code in (200, 201)
            r = await admin.post(f"/api/v2/flows/{fid}/publish", json={"note": "6.1"})
            assert r.status_code == 200, r.text

        r = await admin.put("/api/v2/company-rules", json={"yaml": RIVAL, "comment": "block competitors"})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["version"]["status"] == "active" and body["version"]["version"] == 1
        assert "+  - id: competitor-domains" in body["version"]["diff"]
        assert [(b["flow_id"], b["version"]) for b in body["reevaluation"]["blocked"]] == [("rival_flow", 1)]

        got = (await admin.get("/api/v2/company-rules")).json()
        assert got["version"] == 1 and got["rules"]["rules"][0]["id"] == "competitor-domains"
        assert [b["flow_id"] for b in got["blocked_flows"]] == ["rival_flow"]
        assert app.state.security_policy.company_rules is not None  # loaded into the shared policy

        # publishing a NEW violating version is now refused, with the company notes
        await admin.post("/api/v2/flows", json=flow("rival2", "x@rival.example"))
        r = await admin.post("/api/v2/flows/rival2/publish", json={"note": "6.1"})
        assert r.status_code == 400 and "competitor-domains" in r.text
        assert r.json()["detail"]["company_notes"]["send"][0]["rule_id"] == "competitor-domains"

        # a later version without the rule clears the block
        r = await admin.put("/api/v2/company-rules", json={"yaml": "rules: []\n"})
        assert r.status_code == 200 and r.json()["reevaluation"]["blocked"] == []
        versions = (await admin.get("/api/v2/company-rules/versions")).json()
        assert [(v["version"], v["status"]) for v in versions] == [(1, "superseded"), (2, "active")]
        await admin.aclose()


@pytest.mark.asyncio
async def test_a_long_change_is_audited_by_diff_hash_and_rule_ids(app):
    """Regression (found by use case 27): the audit log keeps metadata only (strings <= 300 chars, no secret-like
    text), so the entry commits to the full diff by its SHA-256 and names the rules; the diff is in the version."""
    import hashlib

    many = "rules:\n" + "".join(
        f"  - id: deny-{i}\n    kind: restrict_destinations\n    destination: email_domain\n"
        f"    deny: [d{i}.example]\n" for i in range(30)) + f"  - id: {'x' * 50}\n    kind: forbid\n    match: {{}}\n"
    async with app.router.lifespan_context(app):
        admin = await _session(app, "alice", "admin")
        r = await admin.put("/api/v2/company-rules", json={"yaml": many, "comment": "rotate token: abc123 later"})
        assert r.status_code == 200, r.text
        v = r.json()["version"]
        assert len(v["diff"]) > 300 and v["comment"] == "rotate token: abc123 later"
        entry = [e for e in await app.state.audit.entries() if e["action"] == "company_rules.propose"][-1]
        d = entry["details"]
        assert d["diff_sha256"] == hashlib.sha256(v["diff"].encode("utf-8")).hexdigest()
        assert len(d["rules_added"]) == 31 and "deny-0" in d["rules_added"] and ("x" * 32 + "~") in d["rules_added"]
        assert d["lines_added"] > 100 and d["lines_removed"] == 0
        assert "comment" not in d and len(d["comment_sha256"]) == 64  # secret-looking text: only its hash
        await admin.aclose()


@pytest.mark.asyncio
async def test_invalid_rules_are_refused_and_nothing_stored(app):
    async with app.router.lifespan_context(app):
        admin = await _session(app, "alice", "admin")
        r = await admin.post("/api/v2/company-rules/validate", json={"yaml": "rules: [{id: x, kind: allow}]"})
        assert r.status_code == 200 and r.json()["valid"] is False
        r = await admin.put("/api/v2/company-rules", json={"yaml": "rules: [{id: x, kind: allow}]"})
        assert r.status_code == 422
        assert (await admin.get("/api/v2/company-rules/versions")).json() == []
        await admin.aclose()


@pytest.mark.asyncio
async def test_two_admin_change_approval(app):
    async with app.router.lifespan_context(app):
        alice = await _session(app, "alice", "admin")
        # one admin only: turning the option on is refused (nobody could change the rules again)
        r = await alice.put("/api/v2/company-rules", json={"yaml": TWO_ADMINS})
        assert r.status_code == 409 and "two active admins" in r.text
        bob = await _session(app, "bob", "admin")
        r = await alice.put("/api/v2/company-rules", json={"yaml": TWO_ADMINS})
        assert r.status_code == 200 and r.json()["version"]["status"] == "active"

        # now every change (also the one turning it off) waits for a second admin
        r = await alice.put("/api/v2/company-rules", json={"yaml": "rules: []\n"})
        assert r.status_code == 200
        pending = r.json()["version"]
        assert pending["status"] == "pending" and pending["needs_second_admin"] is True
        assert (await alice.get("/api/v2/company-rules")).json()["version"] == 1  # unchanged until approved
        r = await alice.post(f"/api/v2/company-rules/versions/{pending['version']}/approve")
        assert r.status_code == 409 and "second admin" in r.text  # the proposer cannot approve
        r = await bob.post(f"/api/v2/company-rules/versions/{pending['version']}/approve")
        assert r.status_code == 200 and r.json()["version"]["status"] == "active"
        assert (await alice.get("/api/v2/company-rules")).json()["version"] == pending["version"]
        await alice.aclose()
        await bob.aclose()


@pytest.mark.asyncio
async def test_stale_pending_change_cannot_be_approved(app):
    async with app.router.lifespan_context(app):
        alice = await _session(app, "alice", "admin")
        bob = await _session(app, "bob", "admin")
        assert (await alice.put("/api/v2/company-rules", json={"yaml": TWO_ADMINS})).status_code == 200
        p1 = (await alice.put("/api/v2/company-rules", json={"yaml": TWO_ADMINS + "# one\n"})).json()["version"]
        p2 = (await bob.put("/api/v2/company-rules", json={"yaml": TWO_ADMINS + "# two\n"})).json()["version"]
        assert (await bob.post(f"/api/v2/company-rules/versions/{p1['version']}/approve")).status_code == 200
        r = await alice.post(f"/api/v2/company-rules/versions/{p2['version']}/approve")
        assert r.status_code == 409 and "changed since" in r.text
        await alice.aclose()
        await bob.aclose()


@pytest.mark.asyncio
async def test_preview_lists_what_would_change_without_storing(app):
    async with app.router.lifespan_context(app):
        admin = await _session(app, "alice", "admin")
        await admin.post("/api/v2/flows", json=flow("rival_flow", "ceo@rival.example"))
        assert (await admin.post("/api/v2/flows/rival_flow/publish", json={"note": "n"})).status_code == 200
        r = await admin.post("/api/v2/company-rules/preview", json={"yaml": RIVAL})
        assert r.status_code == 200, r.text
        changes = r.json()["changes"]
        assert [(c["flow_id"], c["before"], c["after"]) for c in changes] == [("rival_flow", "ok", "blocked")]
        assert (await admin.get("/api/v2/company-rules")).json()["version"] == 0
        await admin.aclose()


@pytest.mark.asyncio
async def test_roles_and_node_notes(app):
    async with app.router.lifespan_context(app):
        admin = await _session(app, "alice", "admin")
        builder = await _session(app, "bea", "builder")
        viewer = await _session(app, "vic", "viewer")
        assert (await builder.put("/api/v2/company-rules", json={"yaml": RIVAL})).status_code == 403
        assert (await viewer.post("/api/v2/company-rules/preview", json={"yaml": RIVAL})).status_code == 403
        assert (await admin.put("/api/v2/company-rules", json={"yaml": RIVAL})).status_code == 200
        assert (await viewer.get("/api/v2/company-rules")).status_code == 200
        r = await builder.post("/api/v2/company-rules/check-flow", json={"flow": flow("f", "a@rival.example")})
        assert r.status_code == 200, r.text
        assert r.json()["notes"]["send"][0]["rule_id"] == "competitor-domains"
        assert r.json()["company_violations"][0]["node_id"] == "send"
        # the editor sends its canvas record (status, version null, node positions): accepted the same way
        editor = flow("f", "a@rival.example") | {"status": "draft", "version": None}
        for n in editor["nodes"].values():
            n["position"] = {"x": 10, "y": 20}
        r = await builder.post("/api/v2/company-rules/check-flow", json={"flow": editor})
        assert r.status_code == 200 and r.json()["rules_version"] == 1, r.text
        assert r.json()["notes"]["send"][0]["effect"] == "deny"
        assert (await viewer.post("/api/v2/company-rules/check-flow", json={"flow": flow("f", "a@x.example")})
                ).status_code == 403
        for c in (admin, builder, viewer):
            await c.aclose()
