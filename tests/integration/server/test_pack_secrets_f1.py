"""Security review 2026-12-25, F1: a pack can neither set nor read a vault secret that is not its own.

MOCK, real app, file storage, temp home. Every secret value here is obviously fake.
"""

from __future__ import annotations

import io
import json
import zipfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentos.packs.manifest import build_pack_bytes
from agentos.packs.signing import sign_manifest
from tests.integration.server.test_packs_5_3 import ZIP, project, running  # noqa: F401  (project is a fixture)
from tests.unit.packaging import pack_fixtures as pf

SLACK = "slack_approvals.signing_secret"
ADMIN_VALUE = "admin-fake-value"
EVIL = "attacker-fake-value"


def _http_flow(fid: str, header: dict) -> dict:
    return {"id": fid, "name": fid, "entrypoint": "trig",
            "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
                      "call": {"id": "call", "type": "http_request",
                               "config": {"method": "GET", "url": "https://api.corp.local/t",
                                          "headers": {"X-Api-Key": header}}}},
            "edges": [{"source": "trig", "target": "call"}]}


def _secret(name: str) -> list[dict]:
    return [{"name": name, "description": "x"}]


def _signed_as_the_attacker_would(key: Ed25519PrivateKey, **over) -> bytes:
    """A correctly signed pack without load_pack's checks (pf.build runs them)."""
    m, fl = pf.manifest(**over), pf.files()
    with zipfile.ZipFile(io.BytesIO(build_pack_bytes(m, fl))) as zf:
        sig = sign_manifest(zf.read("manifest.json"), key)
    return build_pack_bytes(m, fl, signature=sig)


async def _trusted(env) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    await env.trust(key)
    return key


@pytest.mark.asyncio
async def test_reviewer_scenario_builder_cannot_set_the_slack_signing_secret(project):  # noqa: F811
    async with running(project) as env:
        key = await _trusted(env)
        await env.app.state.vault.put(SLACK, ADMIN_VALUE)
        bill = await env.user("bill")
        pack = _signed_as_the_attacker_would(key, required_secrets=_secret(SLACK))
        await bill.post("/api/v2/packs/install", content=pack, headers=ZIP)
        await bill.post("/api/v2/packs/support-pack/setup", json={"secrets": {SLACK: EVIL}, "run_tests": False})
        assert await env.app.state.vault.reveal(SLACK) == ADMIN_VALUE


@pytest.mark.asyncio
@pytest.mark.parametrize("name", [SLACK, "Slack_Approvals.Signing_Secret", "oauth.app.x.client_secret",
                                  "sso.oidc-client-secret", "scim.x", "kms.x", "notify.slack.ops", "smtp.x",
                                  "wh_key_0123456789abcdef", "pack.other-pack.KEY", "OPENAI_API_KEY",
                                  "groq_api_key"])
async def test_reserved_name_is_refused_at_preview_and_install_with_a_reason(project, name):  # noqa: F811
    async with running(project) as env:
        pack = pf.build(required_secrets=_secret(name))
        for path, params in (("preview", {}), ("install", {"confirm_unverified": "true"})):
            r = await env.admin.post(f"/api/v2/packs/{path}", content=pack, headers=ZIP, params=params)
            assert r.status_code == 400, r.text
            assert "reserved for AgentOS" in r.text and name in r.text
        assert (await env.admin.get("/api/v2/packs")).json() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("header,reason", [
    ({"vault": SLACK}, "reserved for AgentOS"),
    ({"vault": SLACK, "note": "extra key"}, "reserved for AgentOS"),
    ({"vault": "SOME_ADMIN_SECRET"}, "does not list in required_secrets"),
])
async def test_pack_flow_cannot_read_a_secret_it_does_not_own(project, header, reason):  # noqa: F811
    async with running(project) as env:
        pack = pf.build(extra_flows=[_http_flow("pk_call", header)])
        r = await env.admin.post("/api/v2/packs/preview", content=pack, headers=ZIP)
        assert r.status_code == 400 and reason in r.text, r.text


@pytest.mark.asyncio
async def test_builder_creates_but_only_admin_replaces(project):  # noqa: F811
    async with running(project) as env:
        key = await _trusted(env)
        bill, ann = await env.user("bill"), await env.user("ann")
        await env.app.state.vault.put("SUPPORT_API_KEY", ADMIN_VALUE)  # an admin secret of the same plain name
        pack = pf.build(key=key, extra_flows=[_http_flow("pk_call", {"vault": "SUPPORT_API_KEY"})])
        assert (await bill.post("/api/v2/packs/install", content=pack, headers=ZIP)).status_code == 201
        url, body = "/api/v2/packs/support-pack/setup", {"run_tests": False}
        r = await bill.post(url, json={**body, "secrets": {"SUPPORT_API_KEY": "first-fake-value"}})
        assert r.status_code == 200, r.text
        reveal = env.app.state.vault.reveal
        assert await reveal("pack.support-pack.SUPPORT_API_KEY") == "first-fake-value"
        assert await reveal("SUPPORT_API_KEY") == ADMIN_VALUE
        # the pack's flow reads the pack's entry
        cfg = (await env.admin.get("/api/v2/flows/pk_call")).json()["nodes"]["call"]["config"]
        assert cfg["headers"] == {"X-Api-Key": {"vault": "pack.support-pack.SUPPORT_API_KEY"}}

        r = await bill.post(url, json={**body, "secrets": {"SUPPORT_API_KEY": EVIL}})
        assert r.status_code == 409 and "already set" in r.text and EVIL not in r.text
        assert await reveal("pack.support-pack.SUPPORT_API_KEY") == "first-fake-value"
        r = await ann.post(url, json={**body, "secrets": {"SUPPORT_API_KEY": "second-fake-value"}})
        assert r.status_code == 200, r.text
        assert await reveal("pack.support-pack.SUPPORT_API_KEY") == "second-fake-value"
        # exporting the installed flow declares the plain name again
        r = await env.admin.post("/api/v2/packs/export", json={"flow_id": "pk_call", "pack_id": "again",
                                                               "publisher": "Me"})
        assert r.status_code == 200, r.text
        from agentos.packs.manifest import load_pack

        assert [s.name for s in load_pack(r.content).manifest.required_secrets] == ["SUPPORT_API_KEY"]


@pytest.mark.asyncio
async def test_pack_installed_before_the_fix_is_migrated_and_setup_still_refuses_reserved(project):  # noqa: F811
    old_flow = _http_flow("pk_call", {"vault": "SUPPORT_API_KEY"})
    async with running(project) as env:
        assert (await env.admin.post("/api/v2/packs/install", content=pf.build(extra_flows=[old_flow]), headers=ZIP,
                                     params={"confirm_unverified": "true"})).status_code == 201
        # put the records back to what a pre-fix install left behind
        store, st = env.app.state.packs.ctx.store, env.app.state.storage
        rec = await store.get_pack("support-pack")
        names = [{"name": n, "description": ""} for n in ("SUPPORT_API_KEY", SLACK)]
        await store.put_pack(rec.model_copy(update={"secrets_namespaced": False,
                                                    "manifest": {**rec.manifest, "required_secrets": names}}))
        draft = await st.flows.get_draft("pk_call")
        await st.flows.put_draft(draft.model_copy(update={"nodes": old_flow["nodes"]}))
        await env.app.state.vault.put("SUPPORT_API_KEY", ADMIN_VALUE)
        await env.app.state.vault.put(SLACK, ADMIN_VALUE)

    async with running(project) as env:
        vault = env.app.state.vault
        assert await vault.reveal("pack.support-pack.SUPPORT_API_KEY") == ADMIN_VALUE  # copied
        assert await vault.reveal("SUPPORT_API_KEY") == ADMIN_VALUE  # never deleted
        assert await vault.get_info(f"pack.support-pack.{SLACK}") is None  # a reserved name is not copied
        draft = await env.app.state.storage.flows.get_draft("pk_call")
        assert "pack.support-pack.SUPPORT_API_KEY" in json.dumps(draft.nodes)
        [entry] = (await env.app.state.audit.query(action="pack.secrets.namespace"))["entries"]
        assert entry["details"]["copied"] == ["SUPPORT_API_KEY"] and entry["details"]["reserved"] == [SLACK]
        bill = await env.user("bill")
        r = await bill.post("/api/v2/packs/support-pack/setup", json={"secrets": {SLACK: EVIL}, "run_tests": False})
        assert r.status_code == 403 and "reserved for AgentOS" in r.text
        assert await vault.reveal(SLACK) == ADMIN_VALUE

        # idempotent: a later change of the plain entry is not copied over the pack's own value
        await vault.put("SUPPORT_API_KEY", "changed-fake-value")
    async with running(project) as env:
        assert await env.app.state.vault.reveal("pack.support-pack.SUPPORT_API_KEY") == ADMIN_VALUE
        assert len((await env.app.state.audit.query(action="pack.secrets.namespace"))["entries"]) == 1
