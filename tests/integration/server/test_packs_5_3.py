"""5.3 Part A through the real app (MOCK, file storage, temp home): install = preview + approve, never automatic.

P11 install never publishes and never activates a proposal; P12 a flow only safe with its own proposal is reported
blocked under the current policy and publish stays refused until an admin approves; P13 an upgrade that adds a
destination needs re-approval; P17 uninstall deactivates pack-only policy; P16 a canary secret never appears in an
export; P19 the signature never changes what gets enabled; P20 roles (install = builder, proposals / trust = admin).
"""

from __future__ import annotations

import base64
import io
import json
import zipfile
from contextlib import asynccontextmanager

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import ASGITransport, AsyncClient
from tests.unit.agentos.sso.mfa_login import finish_login  # 6.4: admins pass the MFA step (D2)

from tests.unit.packaging import pack_fixtures as pf
from agentos.packs.manifest import load_pack
from agentos.packs.signing import public_raw_of
from agentos_server.app import create_app

LEGACY = "test-token-packs-5-3"
PASSWORD = "violet-harbor-lantern-42"
CANARY = "CANARY-PACK-EXPORT-SECRET-7c1e"  # obviously fake
ROLES = {"vera": "viewer", "alice": "approver", "bill": "builder", "ann": "admin"}
ZIP = {"Content-Type": "application/zip"}


@pytest.fixture
def project(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.setenv("AGENTOS_INTERNAL_DOMAINS", "corp.local")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_OFFLINE", raising=False)
    monkeypatch.delenv("AGENTOS_PUBLIC_URL", raising=False)
    p = tmp_path / "project"
    p.mkdir()
    (p / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return p


def _client(app, **headers) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=True), base_url="http://localhost",
                       headers={"Host": "localhost", **headers})


class Env:
    def __init__(self, app) -> None:
        self.app = app
        self.admin = _client(app, Authorization=f"Bearer {LEGACY}")
        self.sessions: dict[str, AsyncClient] = {}

    async def user(self, name: str) -> AsyncClient:
        if name in self.sessions:
            return self.sessions[name]
        acc = self.app.state.access
        if await acc.find_user(name) is None:
            await acc.create_user(name, None, ROLES[name], PASSWORD)
        c = _client(self.app, Origin="http://localhost:5173")
        r = await c.post("/api/v2/auth/login", json={"username": name, "password": PASSWORD})
        r = await finish_login(c, r, name, {})
        assert r.status_code == 200, r.text
        c.headers["X-AgentOS-CSRF"] = r.json()["me"]["csrf_token"]
        self.sessions[name] = c
        return c

    async def close(self) -> None:
        await self.admin.aclose()
        for c in self.sessions.values():
            await c.aclose()

    @property
    def policy(self):
        return self.app.state.security_policy

    async def trust(self, key: Ed25519PrivateKey, publisher: str = "Acme Test Publisher") -> str:
        pub = base64.b64encode(public_raw_of(key.public_key())).decode()
        r = await self.admin.post("/api/v2/pack-trust", json={"publisher": publisher, "public_key": pub})
        assert r.status_code == 201, r.text
        return r.json()["id"]

    async def entries(self, pack_id: str) -> list[dict]:
        return [e for e in (await self.admin.get("/api/v2/pack-policy")).json() if e["pack_id"] == pack_id]


@asynccontextmanager
async def running(project):
    app = create_app(project_path=str(project))
    async with app.router.lifespan_context(app):
        env = Env(app)
        try:
            yield env
        finally:
            await env.close()


async def _versions(env: Env, fid: str) -> list:
    return (await env.admin.get(f"/api/v2/flows/{fid}/versions")).json()


def _project(tmp_path, name):
    p = tmp_path / name
    p.mkdir()
    (p / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return p


# ------------------------------------------------------------------------------------------- P11, P12

@pytest.mark.asyncio
async def test_install_never_publishes_and_never_activates_a_proposal(project):
    key = Ed25519PrivateKey.generate()
    pack = pf.partner_pack(key=key)
    async with running(project) as env:
        await env.trust(key)
        bill = await env.user("bill")
        pv = (await bill.post("/api/v2/packs/preview", content=pack, headers=ZIP)).json()
        assert pv["signature"]["state"] == "trusted"
        verdicts = {f["id"]: f["analysis"]["verdict"] for f in pv["flows"]}
        # P12: safe only with its own proposed internal domain -> blocked under the current policy
        assert verdicts == {"pk_summary": "ok_under_current_policy", "pk_partner": "blocked_under_current_policy"}
        assert pv["policy_proposals"][0]["status"] == "new"
        sinks = {(s["flow"], s["type"]) for f in pv["flows"] for s in f["sinks"]}
        assert ("pk_partner", "send_email") in sinks
        dests = {d["value"] for f in pv["flows"] for d in f["destinations"]}
        assert {"ops@partner.example", "team@corp.local"} <= dests

        r = await bill.post("/api/v2/packs/install", content=pack, headers=ZIP)
        assert r.status_code == 201, r.text
        rec = r.json()
        assert sorted(rec["flows"]) == ["pk_partner", "pk_summary"]
        for fid in rec["flows"]:  # drafts only
            assert (await env.admin.get(f"/api/v2/flows/{fid}")).json()["status"] == "draft"
            assert await _versions(env, fid) == []
        entries = await env.entries("support-pack")
        assert [e["state"] for e in entries] == ["pending"]
        assert "partner.example" not in env.policy.internal_domains  # pending has no effect
        # template stored with provenance and materialised (third-party text, untrusted)
        tpl = (await env.admin.get("/api/v2/prompt-templates")).json()
        assert tpl[0]["id"] == "support-pack.summary" and tpl[0]["integrity"] == "untrusted"
        node = (await env.admin.get("/api/v2/flows/pk_summary")).json()["nodes"]["sum"]["config"]
        assert node["template_id"] == "support-pack.summary" and node["system_prompt"] == pf.TEMPLATE
        # KB docs imported, confidentiality from the dialog (default internal)
        kb = (await env.admin.get("/api/v2/knowledge/pack-support-pack")).json()
        assert kb["confidentiality"] == "internal"

        # publish stays refused under the current policy
        r = await env.admin.post("/api/v2/flows/pk_partner/publish", json={"note": "try"})
        assert r.status_code == 400, r.text
        # builder cannot approve the proposal (P20)
        r = await bill.post(f"/api/v2/pack-policy/{entries[0]['id']}/approve")
        assert r.status_code == 403
        ann = await env.user("ann")
        r = await ann.post(f"/api/v2/pack-policy/{entries[0]['id']}/approve")
        assert r.status_code == 200, r.text
        assert "partner.example" in env.policy.internal_domains
        r = await env.admin.post("/api/v2/flows/pk_partner/publish", json={"note": "approved policy"})
        assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_signature_does_not_change_what_gets_enabled(tmp_path, project):
    """P19: the same pack signed by a trusted publisher and unsigned installs the same drafts and pending items."""
    key = Ed25519PrivateKey.generate()
    results = []
    for i, pack in enumerate((pf.partner_pack(key=key), pf.partner_pack())):
        async with running(_project(tmp_path, f"p{i}")) as env:
            await env.trust(key)
            r = await env.admin.post("/api/v2/packs/install", content=pack, headers=ZIP,
                                     params={"confirm_unverified": "true"})
            assert r.status_code == 201, r.text
            rec = r.json()
            assert rec["signature"]["state"] == ("trusted" if i == 0 else "unsigned")
            results.append((sorted(rec["flows"]), sorted((k, v["state"]) for k, v in rec["items"].items()),
                            [e["state"] for e in await env.entries("support-pack")],
                            sorted(env.policy.internal_domains)))
    assert results[0] == results[1]


@pytest.mark.asyncio
async def test_unsigned_and_unknown_key_need_admin_confirmation(project):
    unknown = pf.build(key=Ed25519PrivateKey.generate())
    async with running(project) as env:
        bill = await env.user("bill")
        for pack in (pf.build(), unknown):
            r = await bill.post("/api/v2/packs/install", content=pack, headers=ZIP,
                                params={"confirm_unverified": "true"})
            assert r.status_code == 403, r.text
        ann = await env.user("ann")
        r = await ann.post("/api/v2/packs/install", content=unknown, headers=ZIP)
        assert r.status_code == 409 and r.json()["detail"]["needs_confirmation"] is True
        r = await ann.post("/api/v2/packs/install", content=unknown, headers=ZIP,
                           params={"confirm_unverified": "true"})
        assert r.status_code == 201, r.text
        # manifest edited after signing: invalid, refused for everyone
        raw = json.loads(load_pack(unknown).manifest_bytes)
        raw["version"] = "1.0.1"
        tampered = pf.rewrite(unknown, {"manifest.json": json.dumps(raw).encode()})
        assert (await ann.post("/api/v2/packs/preview", content=tampered,
                               headers=ZIP)).json()["signature"]["state"] == "invalid"
        r = await ann.post("/api/v2/packs/support-pack/upgrade", content=tampered, headers=ZIP,
                           params={"confirm_unverified": "true"})
        assert r.status_code == 400


@pytest.mark.asyncio
async def test_reader_refusals_through_the_api(project):
    async with running(project) as env:
        bill = await env.user("bill")
        bad = pf.raw_zip([("manifest.json", b"{}"), ("../x.md", b"x")])
        r = await bill.post("/api/v2/packs/preview", content=bad, headers=ZIP)
        assert r.status_code == 400 and r.json()["detail"]["code"] == "path_traversal"
        tampered = pf.rewrite(pf.build(key=Ed25519PrivateKey.generate()), {"kb/faq.md": b"poisoned"})
        r = await bill.post("/api/v2/packs/install", content=tampered, headers=ZIP)
        assert r.status_code == 400 and r.json()["detail"]["code"] == "hash_mismatch"
        assert (await env.admin.get("/api/v2/packs")).json() == []


# ------------------------------------------------------------------------------------------- P13 upgrade

@pytest.mark.asyncio
async def test_upgrade_that_adds_a_destination_needs_reapproval(project):
    async with running(project) as env:
        ann = await env.user("ann")
        r = await ann.post("/api/v2/packs/install", content=pf.partner_pack(), headers=ZIP,
                           params={"confirm_unverified": "true"})
        assert r.status_code == 201, r.text
        [entry] = await env.entries("support-pack")
        assert (await ann.post(f"/api/v2/pack-policy/{entry['id']}/approve")).status_code == 200

        v2 = pf.partner_pack("1.1.0", to="billing@partner.example", proposals=[
            {"kind": "internal_domain", "value": "partner.example"},
            {"kind": "http_allowlist", "value": "api.partner.example"}])
        pv = (await ann.post("/api/v2/packs/support-pack/upgrade-preview", content=v2, headers=ZIP)).json()
        widening = pv["upgrade"]["widening"]
        assert "dest|pk_partner|send|billing@partner.example" in widening
        assert any(k.startswith("proposal|http_allowlist") for k in widening)
        r = await ann.post("/api/v2/packs/support-pack/upgrade", content=v2, headers=ZIP,
                           params={"confirm_unverified": "true"})
        assert r.status_code == 409, r.text
        assert set(r.json()["detail"]["needs_reapproval"]) == set(widening)
        assert (await env.admin.get("/api/v2/packs/support-pack")).json()["version"] == "1.0.0"
        r = await ann.post("/api/v2/packs/support-pack/upgrade", content=v2, headers=ZIP,
                           params={"confirm_unverified": "true", "reapprove": widening})
        assert r.status_code == 200, r.text
        states = {e["kind"]: e["state"] for e in await env.entries("support-pack")}
        assert states == {"internal_domain": "approved", "http_allowlist": "pending"}  # unchanged stays approved
        assert "api.partner.example" not in env.policy.http_allowlist
        flow = (await env.admin.get("/api/v2/flows/pk_partner")).json()
        assert flow["nodes"]["send"]["pinned_args"]["to"] == "billing@partner.example"


@pytest.mark.asyncio
async def test_upgrade_changing_mcp_pin_is_widening(project):
    mcp = [{"name": "notes", "transport": "stdio", "command": "notes-mcp", "sha256": "a" * 64}]
    async with running(project) as env:
        ann = await env.user("ann")
        r = await ann.post("/api/v2/packs/install", content=pf.build(mcp_servers=mcp), headers=ZIP,
                           params={"confirm_unverified": "true"})
        assert r.status_code == 201, r.text
        assert r.json()["mcp_servers"][0]["state"] == "pending_review"
        srv = await env.app.state.storage.mcp_servers.get("notes")
        assert srv is not None and srv.enabled is False
        v2 = pf.build(version="1.0.1", mcp_servers=[{**mcp[0], "sha256": "b" * 64}])
        r = await ann.post("/api/v2/packs/support-pack/upgrade", content=v2, headers=ZIP,
                           params={"confirm_unverified": "true"})
        assert r.status_code == 409 and r.json()["detail"]["needs_reapproval"] == ["mcp|notes"]


# ------------------------------------------------------------------------------------------- P17 uninstall

@pytest.mark.asyncio
async def test_uninstall_deactivates_pack_only_policy(project):
    async with running(project) as env:
        ann = await env.user("ann")
        bill = await env.user("bill")
        assert (await ann.post("/api/v2/packs/install", content=pf.partner_pack(), headers=ZIP,
                               params={"confirm_unverified": "true"})).status_code == 201
        [entry] = await env.entries("support-pack")
        await ann.post(f"/api/v2/pack-policy/{entry['id']}/approve")
        assert "partner.example" in env.policy.internal_domains
        pv = (await bill.get("/api/v2/packs/support-pack/uninstall-preview")).json()
        assert pv["policy"] == [{"id": entry["id"], "kind": "internal_domain", "value": "partner.example",
                                 "list": None, "action": "deactivate", "still_in_effect_from_other_source": False}]
        assert (await bill.delete("/api/v2/packs/support-pack")).status_code == 403  # approved policy: admin
        r = await ann.delete("/api/v2/packs/support-pack")
        assert r.status_code == 200, r.text
        assert "partner.example" not in env.policy.internal_domains
        assert [e["state"] for e in await env.entries("support-pack")] == ["deactivated"]
        assert (await env.admin.get("/api/v2/flows/pk_partner")).status_code == 404
        assert (await env.admin.get("/api/v2/prompt-templates")).json() == []
        assert (await env.admin.get("/api/v2/packs")).json() == []
        assert env.policy.internal_domains == {"corp.local"}  # the YAML/env base is untouched


# ------------------------------------------------------------------------------------------- A6 export, P16

@pytest.mark.asyncio
async def test_export_round_trip_and_canary_secret_never_exported(tmp_path, project):
    flow = {"id": "exp_flow", "name": "Export me", "entrypoint": "trig",
            "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
                      "call": {"id": "call", "type": "http_request",
                               "config": {"method": "GET", "url": "https://api.corp.local/tickets",
                                          "headers": {"X-Api-Key": {"vault": "SUPPORT_API_KEY"}}}},
                      "send": {"id": "send", "type": "send_email", "config": {},
                               "pinned_args": {"to": "team@corp.local", "subject": "x", "body": "fixed"}}},
            "edges": [{"source": "trig", "target": "call"}, {"source": "call", "target": "send"}]}
    async with running(project) as env:
        await env.app.state.vault.put("SUPPORT_API_KEY", CANARY)
        r = await env.admin.post("/api/v2/flows", json=flow)
        assert r.status_code == 201, r.text
        r = await env.admin.post("/api/v2/packs/export", json={"flow_id": "exp_flow", "pack_id": "exported",
                                                               "publisher": "Me"})
        assert r.status_code == 200, r.text
        data = r.content
        assert CANARY.encode() not in data
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for n in zf.namelist():
                assert CANARY.encode() not in zf.read(n)
        pack = load_pack(data)
        assert [s.name for s in pack.manifest.required_secrets] == ["SUPPORT_API_KEY"]
        assert pack.signature is None
        assert {p.kind for p in pack.manifest.policy_proposals} == {"internal_domain"}
        assert pack.json("flows/exp_flow.json")["nodes"]["call"]["config"] == flow["nodes"]["call"]["config"]

    async with running(_project(tmp_path, "other")) as env2:
        r = await env2.admin.post("/api/v2/packs/install", content=data, headers=ZIP,
                                  params={"confirm_unverified": "true"})
        assert r.status_code == 201, r.text
        got = (await env2.admin.get("/api/v2/flows/exp_flow")).json()
        # F1: the installed copy reads the pack's own vault entry; everything else is unchanged
        want = {**flow["nodes"]["call"]["config"], "headers": {"X-Api-Key": {"vault": "pack.exported.SUPPORT_API_KEY"}}}
        assert got["nodes"]["call"]["config"] == want
        assert got["nodes"]["send"]["pinned_args"] == flow["nodes"]["send"]["pinned_args"]


# ------------------------------------------------------------------------------------------- setup wizard

@pytest.mark.asyncio
async def test_setup_wizard_secrets_models_and_flowtests(project):
    async with running(project) as env:
        ann = await env.user("ann")
        assert (await ann.post("/api/v2/packs/install", content=pf.build(), headers=ZIP,
                               params={"confirm_unverified": "true"})).status_code == 201
        bill = await env.user("bill")
        opts = (await bill.get("/api/v2/packs/support-pack/models")).json()
        assert opts[0]["flow"] == "pk_summary" and opts[0]["node"] == "sum"
        allowed = [m["id"] for m in opts[0]["models"] if m["allowed"]]
        assert allowed
        r = await bill.post("/api/v2/packs/support-pack/setup", json={
            "secrets": {"SUPPORT_API_KEY": CANARY}, "models": {"pk_summary.sum": allowed[0]}})
        assert r.status_code == 200, r.text
        assert CANARY not in r.text
        out = r.json()
        assert out["secrets"] == ["SUPPORT_API_KEY"] and out["tests"]["passed"] is True, out
        assert await env.app.state.vault.reveal("pack.support-pack.SUPPORT_API_KEY") == CANARY  # F1: namespaced
        assert await env.app.state.vault.get_info("SUPPORT_API_KEY") is None
        node = (await env.admin.get("/api/v2/flows/pk_summary")).json()["nodes"]["sum"]["config"]
        assert node["model"] == allowed[0]
        assert await _versions(env, "pk_summary") == []  # setup never publishes
        r = await bill.post("/api/v2/packs/support-pack/setup", json={"secrets": {"OTHER": "x"}})
        assert r.status_code == 400


@pytest.mark.asyncio
async def test_model_picker_offers_only_local_models_for_local_only_nodes(project):
    pack = pf.build(model_requirements=[{"flow": "pk_summary", "node": "sum", "capabilities": ["local-only"]}])
    async with running(project) as env:
        assert (await env.admin.post("/api/v2/packs/install", content=pack, headers=ZIP,
                                     params={"confirm_unverified": "true"})).status_code == 201
        [opt] = (await env.admin.get("/api/v2/packs/support-pack/models")).json()
        hosted = [m for m in opt["models"] if not m["id"].startswith(("ollama", "lmstudio", "local"))]
        assert hosted and all(not m["allowed"] and "T-13" in m["reason"] for m in hosted)
        r = await env.admin.post("/api/v2/packs/support-pack/setup",
                                 json={"models": {"pk_summary.sum": hosted[0]["id"]}, "run_tests": False})
        assert r.status_code == 400


# ------------------------------------------------------------------------------------------- P20 roles

@pytest.mark.asyncio
async def test_pack_roles(project):
    key = Ed25519PrivateKey.generate()
    pub = base64.b64encode(public_raw_of(key.public_key())).decode()
    async with running(project) as env:
        vera, alice, bill, ann = [await env.user(n) for n in ("vera", "alice", "bill", "ann")]
        pack = pf.build(key=key)
        assert (await vera.post("/api/v2/packs/preview", content=pack, headers=ZIP)).status_code == 403
        assert (await alice.post("/api/v2/packs/install", content=pack, headers=ZIP)).status_code == 403
        assert (await bill.post("/api/v2/pack-trust", json={"publisher": "x", "public_key": pub})).status_code == 403
        r = await ann.post("/api/v2/pack-trust", json={"publisher": "Acme", "public_key": pub})
        assert r.status_code == 201
        fp = r.json()["id"]
        assert (await bill.post("/api/v2/packs/install", content=pack, headers=ZIP)).status_code == 201
        assert (await vera.get("/api/v2/packs")).status_code == 200
        assert (await bill.delete(f"/api/v2/pack-trust/{fp}")).status_code == 403
        assert (await ann.delete(f"/api/v2/pack-trust/{fp}")).status_code == 200
        pv = (await ann.post("/api/v2/packs/preview", content=pack, headers=ZIP)).json()
        assert pv["signature"]["state"] == "unknown_key"  # a removed key is no longer trusted
