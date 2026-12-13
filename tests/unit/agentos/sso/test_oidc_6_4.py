"""6.4 OIDC relying party (MOCK: in-process fake IdP, throwaway keys, file stores in a temp dir, fake clock).

Covers threats T-30 .. T-41 of docs/evidence/6.4.md: forged signature, alg none, HS256-with-public-key confusion,
exp / nbf / iat, wrong iss / aud / azp, nonce and state replay, wrong browser, key rotation, unknown kid refetch rate
limit, discovery issuer mismatch, email_verified handling and the PKCE verifier.
"""

from __future__ import annotations

import pytest

pytest.importorskip("joserfc")

from joserfc.jwk import RSAKey  # noqa: E402

from agentos.security.access.sso.config import merge_config  # noqa: E402
from agentos.security.access.sso.oidc import (  # noqa: E402
    JWKS_REFETCH_MIN_S, MAX_SKEW_S, PENDING_TTL_S, OIDCClient, SSOError, pkce_challenge,
)
from agentos.integrations.notify.store import FileDocs  # noqa: E402
from tests.unit.agentos.sso.fake_idp import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeOIDCProvider  # noqa: E402

REDIRECT = "http://127.0.0.1:8000/api/v2/auth/sso/oidc/callback"


class Clock:
    def __init__(self) -> None:
        self.t = 1_800_000_000.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def env(tmp_path):
    clock = Clock()
    idp = FakeOIDCProvider(clock=clock)
    cfg = merge_config({}, {"oidc": {"enabled": True, "issuer": ISSUER, "client_id": CLIENT_ID}})["oidc"]
    client = OIDCClient(cfg, CLIENT_SECRET, REDIRECT, idp, FileDocs(tmp_path / "pending.json"), clock=clock)
    return client, idp, clock


async def _login(client, idp, **claims):
    url, binding = await client.start()
    code, state, _ = idp.authorize(url, **claims)
    return await client.finish(state, code, binding)


async def _reason(coro) -> str:
    with pytest.raises(SSOError) as ei:
        await coro
    return ei.value.reason


# ------------------------------------------------------------------ happy path


@pytest.mark.asyncio
async def test_oidc_happy_path_pkce_and_identity(env):
    client, idp, _ = env
    url, binding = await client.start()
    code, state, q = idp.authorize(url)
    assert q["redirect_uri"] == REDIRECT and q["client_id"] == CLIENT_ID and "openid" in q["scope"].split()
    assert q["code_challenge"] != "" and len(q["state"]) >= 40 and len(q["nonce"]) >= 40
    ident = await client.finish(state, code, binding)
    assert (ident.issuer, ident.subject, ident.email, ident.email_verified) == \
        (ISSUER, "user-123", "alice@corp.example", True)
    assert ident.groups == ["agentos-builders"]
    assert ("GET", "/.well-known/openid-configuration") in idp.calls and ("GET", "/jwks") in idp.calls


def test_pkce_challenge_rfc7636_vector():
    assert pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == \
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


# ------------------------------------------------------------------ signature and algorithm (T-30 .. T-32)


@pytest.mark.asyncio
async def test_oidc_forged_signature(env):
    client, idp, _ = env
    idp.sign_with = RSAKey.generate_key(2048, parameters={"kid": "k1"}, private=True)  # attacker key, same kid
    assert await _reason(_login(client, idp)) == "bad_signature"


@pytest.mark.asyncio
async def test_oidc_alg_none(env):
    client, idp, clock = env
    url, binding = await client.start()
    code, state, q = idp.authorize(url)
    idp.raw_id_token = idp.unsigned_token(idp.base_claims(q["nonce"]))
    assert await _reason(client.finish(state, code, binding)) == "alg_not_allowed"
    for alg in ("None", "NONE", ""):
        assert await _reason(client.verify_id_token(idp.unsigned_token({}, alg), "x")) == "alg_not_allowed"


@pytest.mark.asyncio
async def test_oidc_alg_confusion_hs256(env):
    client, idp, _ = env
    url, binding = await client.start()
    code, state, q = idp.authorize(url)
    pem = idp.keys[0].as_pem(private=False)
    idp.raw_id_token = idp.hs256_with_public_key(idp.base_claims(q["nonce"]), pem)
    assert await _reason(client.finish(state, code, binding)) == "alg_not_allowed"
    assert not any(path == "/jwks" for _, path in idp.calls)  # refused before any key lookup


@pytest.mark.asyncio
async def test_oidc_alg_allowlist_narrowed_by_admin(tmp_path):
    clock = Clock()
    idp = FakeOIDCProvider(clock=clock)
    idp.add_ec_key()
    cfg = merge_config({}, {"oidc": {"enabled": True, "issuer": ISSUER, "client_id": CLIENT_ID,
                                     "allowed_algs": ["RS256"]}})["oidc"]
    client = OIDCClient(cfg, CLIENT_SECRET, REDIRECT, idp, FileDocs(tmp_path / "p.json"), clock=clock)
    tok = idp.id_token(idp.base_claims("n"), alg="ES256")
    assert await _reason(client.verify_id_token(tok, "x")) == "alg_not_allowed"


@pytest.mark.asyncio
async def test_oidc_es256_accepted_with_ec_key(env):
    client, idp, _ = env
    idp.add_ec_key("ec1")
    import hashlib
    tok = idp.id_token(idp.base_claims("n1"), alg="ES256")
    claims = await client.verify_id_token(tok, hashlib.sha256(b"n1").hexdigest())
    assert claims["sub"] == "user-123"


@pytest.mark.asyncio
async def test_oidc_token_named_keys_refused(env):
    client, idp, _ = env
    for hdr in ({"jku": "https://evil.example/jwks"}, {"x5u": "https://evil.example/c"}):
        tok = idp.id_token(idp.base_claims("n"), header=hdr)
        assert await _reason(client.verify_id_token(tok, "x")) == "header_not_allowed"


@pytest.mark.asyncio
async def test_oidc_hs256_key_in_jwks_never_used(env):
    """An 'oct' key in the JWKS (shared secret) is dropped on import: HS256 stays refused anyway."""
    client, idp, _ = env
    ks = await client._fetch_jwks()
    assert all(k.key_type in ("RSA", "EC") for k in ks.keys)


# ------------------------------------------------------------------ claims (T-33, T-34)


@pytest.mark.asyncio
async def test_oidc_expired(env):
    client, idp, clock = env
    assert await _reason(_login(client, idp, exp=int(clock()) - MAX_SKEW_S - 1)) == "expired"


@pytest.mark.asyncio
async def test_oidc_expiry_within_skew_accepted(env):
    client, idp, clock = env
    assert (await _login(client, idp, exp=int(clock()) - MAX_SKEW_S + 5)).subject == "user-123"


@pytest.mark.asyncio
async def test_oidc_nbf_future(env):
    client, idp, clock = env
    assert await _reason(_login(client, idp, nbf=int(clock()) + MAX_SKEW_S + 30)) == "not_yet_valid"


@pytest.mark.asyncio
async def test_oidc_iat_future(env):
    client, idp, clock = env
    assert await _reason(_login(client, idp, iat=int(clock()) + MAX_SKEW_S + 30)) == "issued_in_future"


@pytest.mark.asyncio
async def test_oidc_missing_exp_or_iat(env):
    client, idp, _ = env
    assert await _reason(_login(client, idp, exp=None)) == "missing_exp"
    assert await _reason(_login(client, idp, iat=None)) == "missing_iat"


@pytest.mark.asyncio
async def test_oidc_wrong_audience(env):
    client, idp, _ = env
    assert await _reason(_login(client, idp, aud="another-client")) == "wrong_audience"


@pytest.mark.asyncio
async def test_oidc_wrong_issuer(env):
    client, idp, _ = env
    assert await _reason(_login(client, idp, iss="https://evil.example.test")) == "wrong_issuer"


@pytest.mark.asyncio
async def test_oidc_multi_aud_azp(env):
    client, idp, _ = env
    assert await _reason(_login(client, idp, aud=[CLIENT_ID, "other"])) == "wrong_azp"
    assert await _reason(_login(client, idp, aud=[CLIENT_ID, "other"], azp="other")) == "wrong_azp"
    assert (await _login(client, idp, aud=[CLIENT_ID, "other"], azp=CLIENT_ID)).subject == "user-123"


@pytest.mark.asyncio
async def test_oidc_missing_sub(env):
    client, idp, _ = env
    assert await _reason(_login(client, idp, sub="")) == "missing_sub"


# ------------------------------------------------------------------ nonce and state (T-35, T-36)


@pytest.mark.asyncio
async def test_oidc_nonce_mismatch(env):
    client, idp, _ = env
    assert await _reason(_login(client, idp, nonce="attacker-chosen")) == "nonce_mismatch"


@pytest.mark.asyncio
async def test_oidc_nonce_replay(env):
    """An ID token captured from one login cannot be used for another (its nonce belongs to the first)."""
    client, idp, _ = env
    url, binding = await client.start()
    code, state, q = idp.authorize(url)
    captured = idp.id_token(idp.base_claims(q["nonce"]))
    await client.finish(state, code, binding)
    url2, binding2 = await client.start()
    code2, state2, _ = idp.authorize(url2)
    idp.raw_id_token = captured
    assert await _reason(client.finish(state2, code2, binding2)) == "nonce_mismatch"


@pytest.mark.asyncio
async def test_oidc_state_reuse(env):
    client, idp, _ = env
    url, binding = await client.start()
    code, state, _ = idp.authorize(url)
    await client.finish(state, code, binding)
    assert await _reason(client.finish(state, code, binding)) == "state_unknown_or_used"


@pytest.mark.asyncio
async def test_oidc_state_wrong_browser(env):
    """Login CSRF: the attacker's own state + code delivered to the victim's browser (other binding) is refused."""
    client, idp, _ = env
    url, _attacker_binding = await client.start()
    code, state, _ = idp.authorize(url)
    _, victim_binding = await client.start()
    assert await _reason(client.finish(state, code, victim_binding)) == "state_wrong_browser"
    assert await _reason(client.finish(state, code, None)) == "state_unknown_or_used"  # and it is burnt


@pytest.mark.asyncio
async def test_oidc_state_expired(env):
    client, idp, clock = env
    url, binding = await client.start()
    code, state, _ = idp.authorize(url)
    clock.t += PENDING_TTL_S + 1
    assert await _reason(client.finish(state, code, binding)) == "state_expired"


@pytest.mark.asyncio
async def test_oidc_unknown_state(env):
    client, idp, _ = env
    assert await _reason(client.finish("made-up", "code", "b")) == "state_unknown_or_used"
    assert await _reason(client.finish(None, "code", "b")) == "state_missing"


@pytest.mark.asyncio
async def test_oidc_pkce_verifier_sent(env):
    """The IdP refuses the code without the right verifier; our client always sends it (fake IdP checks S256)."""
    client, idp, _ = env
    url, binding = await client.start()
    code, state, _ = idp.authorize(url)
    pending = await client.pending.list()
    assert len(pending) == 1 and pending[0]["verifier"] and "nonce" not in pending[0]  # nonce stored hashed only
    assert (await client.finish(state, code, binding)).subject == "user-123"


@pytest.mark.asyncio
async def test_oidc_token_endpoint_error(env):
    client, idp, _ = env
    idp.client_secret = "rotated-at-idp"
    assert await _reason(_login(client, idp)) == "token_exchange_failed"


# ------------------------------------------------------------------ keys (T-37) and discovery (T-41)


@pytest.mark.asyncio
async def test_oidc_key_rotation(env):
    client, idp, clock = env
    assert (await _login(client, idp)).subject == "user-123"      # JWKS cached with k1
    idp.rotate("k2")                                               # IdP rotates: k1 gone, k2 signs
    clock.t += JWKS_REFETCH_MIN_S + 1
    assert (await _login(client, idp)).subject == "user-123"      # unknown kid k2 -> one refetch -> ok
    old = RSAKey.generate_key(2048, parameters={"kid": "k1"}, private=True)
    idp.sign_with = old                                            # a token under the removed kid
    clock.t += JWKS_REFETCH_MIN_S + 1
    assert await _reason(_login(client, idp)) == "unknown_key"


@pytest.mark.asyncio
async def test_oidc_unknown_kid_refetch_ratelimited(env):
    client, idp, clock = env
    await _login(client, idp)
    tok = idp.id_token(idp.base_claims("n"), header={"kid": "nope-1"})
    before = sum(1 for _, p in idp.calls if p == "/jwks")
    assert await _reason(client.verify_id_token(tok, "x")) == "unknown_key"
    for i in range(5):
        tok = idp.id_token(idp.base_claims("n"), header={"kid": f"nope-{i + 2}"})
        assert await _reason(client.verify_id_token(tok, "x")) == "unknown_key"
    assert sum(1 for _, p in idp.calls if p == "/jwks") - before == 1  # one refetch, not six


@pytest.mark.asyncio
async def test_oidc_discovery_issuer_mismatch(env):
    client, idp, _ = env
    idp.discovery_issuer = "https://evil.example.test"
    assert await _reason(client.start()) == "discovery_issuer_mismatch"


# ------------------------------------------------------------------ identity mapping


@pytest.mark.asyncio
async def test_oidc_email_verified_must_be_boolean_true(env):
    client, idp, _ = env
    assert (await _login(client, idp, email_verified="true")).email_verified is False
    assert (await _login(client, idp, email_verified=False)).email_verified is False


@pytest.mark.asyncio
async def test_oidc_groups_claim_configurable(tmp_path):
    clock = Clock()
    idp = FakeOIDCProvider(clock=clock)
    cfg = merge_config({}, {"oidc": {"enabled": True, "issuer": ISSUER, "client_id": CLIENT_ID,
                                     "groups_claim": "roles"}})["oidc"]
    client = OIDCClient(cfg, CLIENT_SECRET, REDIRECT, idp, FileDocs(tmp_path / "p.json"), clock=clock)
    ident = await _login(client, idp, roles="agentos-admins")
    assert ident.groups == ["agentos-admins"]
