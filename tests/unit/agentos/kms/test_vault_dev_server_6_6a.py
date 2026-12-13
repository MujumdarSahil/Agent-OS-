"""6.6a Vault Transit against a real HashiCorp Vault dev server in Docker (label: EMULATOR, Vault dev server; not a
production Vault). Skipped unless AGENTOS_TEST_VAULT_ADDR and AGENTOS_TEST_VAULT_TOKEN point at a dev server with the
Transit engine enabled and a key named ``agentos`` (see docs/evidence/6.6a.md for the exact docker commands).
"""

from __future__ import annotations

import asyncio
import base64
import os

import httpx
import pytest

from agentos.security.kms import KeyManager, KeyUnavailableError
from agentos.security.kms.providers import VaultTransitProvider
from tests.unit.agentos.kms.test_kms_6_6a import MemDocs

ADDR = os.environ.get("AGENTOS_TEST_VAULT_ADDR")
ROOT_TOKEN = os.environ.get("AGENTOS_TEST_VAULT_TOKEN")
pytestmark = pytest.mark.skipif(not (ADDR and ROOT_TOKEN), reason="Vault dev server not configured (Docker)")


def _vault(method: str, path: str, token: str, json: dict | None = None) -> httpx.Response:
    return httpx.request(method, f"{ADDR}/v1/{path}", headers={"X-Vault-Token": token}, json=json, timeout=10)


def _child_token() -> str:
    """A short-lived token allowed to use only transit/encrypt|decrypt on key agentos (least privilege)."""
    policy = ('path "transit/encrypt/agentos" { capabilities = ["update"] }\n'
              'path "transit/decrypt/agentos" { capabilities = ["update"] }\n')
    assert _vault("PUT", "sys/policies/acl/agentos-kms", ROOT_TOKEN, {"policy": policy}).status_code in (200, 204)
    r = _vault("POST", "auth/token/create", ROOT_TOKEN, {"policies": ["agentos-kms"], "ttl": "10m",
                                                         "no_default_policy": True})
    code = r.status_code
    assert code == 200  # never print the response (it carries a token)
    return r.json()["auth"]["client_token"]


def _revoke(tok: str) -> int:
    return _vault("POST", "auth/token/revoke", ROOT_TOKEN, {"token": tok}).status_code


def test_vault_dev_server_round_trip_scope_binding_and_least_privilege_token():
    tok = _child_token()
    p = VaultTransitProvider("agentos", addr=ADDR, token=tok)
    p.health()
    dk = os.urandom(32)
    blob = p.wrap(dk, "acme")
    assert blob.startswith(b"vault:v") and dk not in blob
    assert p.unwrap(blob, "acme") == dk
    with pytest.raises(KeyUnavailableError) as e:
        p.unwrap(blob, "globex")
    assert e.value.code == "scope_mismatch"
    with pytest.raises(KeyUnavailableError) as e:  # a key name the token's policy does not cover (wrong key id)
        VaultTransitProvider("other-key", addr=ADDR, token=tok).health()
    assert e.value.code == "access_denied"


def test_vault_dev_server_revoked_token_and_bad_token_fail_closed_after_ttl():
    tok = _child_token()
    now = [0.0]
    km = KeyManager(MemDocs(), VaultTransitProvider("agentos", addr=ADDR, token=tok), ttl=60, clock=lambda: now[0])
    asyncio.run(km.ensure_scope("acme"))
    dk = km.data_key("acme")
    code = _revoke(tok)  # permission revoked (by the Vault admin)
    assert code == 204
    assert km.data_key("acme") == dk  # still cached within the TTL
    now[0] += 61
    with pytest.raises(KeyUnavailableError) as e:
        km.data_key("acme")
    assert e.value.code == "access_denied"
    with pytest.raises(KeyUnavailableError) as e:
        VaultTransitProvider("agentos", addr=ADDR, token="not-a-valid-token").health()
    assert e.value.code == "access_denied"


def test_vault_dev_server_down_address_is_unreachable():
    with pytest.raises(KeyUnavailableError) as e:
        VaultTransitProvider("agentos", addr="http://127.0.0.1:1", token="x").health()
    assert e.value.code == "unreachable"


@pytest.mark.asyncio
async def test_vault_dev_server_key_version_rotation_then_agentos_rotation_rewraps_to_new_version():
    tok = _child_token()
    km = KeyManager(MemDocs(), VaultTransitProvider("agentos", addr=ADDR, token=tok))
    for s in ("_system", "default", "acme"):
        await km.ensure_scope(s)
    before = {s: km.data_key(s) for s in ("_system", "default", "acme")}
    r = _vault("POST", "transit/keys/agentos/rotate", ROOT_TOKEN)
    assert r.status_code in (200, 204), r.text
    km.invalidate()
    assert {s: km.data_key(s) for s in before} == before  # old Vault key versions still decrypt
    latest = _vault("GET", "transit/keys/agentos", ROOT_TOKEN).json()["data"]["latest_version"]
    await km.rotate(by="test")
    km.invalidate()
    assert {s: km.data_key(s) for s in before} == before
    for rec in km._records.values():
        active = [v for v in rec["versions"] if v["state"] == "active"][0]
        assert base64.b64decode(active["wrapped"]).startswith(f"vault:v{latest}:".encode())
