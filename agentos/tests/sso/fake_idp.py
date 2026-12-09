"""6.4 test-only fake OIDC provider (MOCK): in-process, throwaway RSA/EC keys generated per test, no network.

It plays the IdP's three endpoints (discovery, JWKS, token) through the same ``async request(method, url, form=...)``
interface the server uses for the real 5.1 OAuth HTTP client, and lets a test act as the user's browser at the
authorization endpoint (``authorize``). Knobs let tests forge, expire, re-sign or replay tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlsplit

from joserfc import jwt
from joserfc.jwk import ECKey, KeySet, RSAKey

ISSUER = "https://idp.example.test"
CLIENT_ID = "agentos-test-client"
CLIENT_SECRET = "test-client-secret-not-real"  # throwaway value for the fake IdP only


@dataclass
class FakeResp:
    status: int
    body: bytes

    def json(self) -> Any:
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            return None


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class FakeOIDCProvider:
    def __init__(self, issuer: str = ISSUER, clock: Callable[[], float] = time.time) -> None:
        self.issuer = issuer
        self.clock = clock
        self.keys = [RSAKey.generate_key(2048, parameters={"kid": "k1", "use": "sig", "alg": "RS256"}, private=True)]
        self.codes: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str]] = []
        self.discovery_issuer: Optional[str] = None  # override to test issuer mismatch
        self.token_overrides: dict[str, Any] = {}    # claims merged into the next ID token(s)
        self.header_overrides: dict[str, Any] = {}
        self.sign_with: Any = None                   # a key not in the JWKS (forgery)
        self.raw_id_token: Optional[str] = None      # return exactly this ID token
        self.client_secret = CLIENT_SECRET

    # ------------------------------------------------------------------ keys

    def jwks(self) -> dict[str, Any]:
        return KeySet(self.keys).as_dict(private=False)

    def rotate(self, kid: str = "k2", drop_old: bool = True) -> None:
        new = RSAKey.generate_key(2048, parameters={"kid": kid, "use": "sig", "alg": "RS256"}, private=True)
        self.keys = [new] if drop_old else [*self.keys, new]

    def add_ec_key(self, kid: str = "ec1") -> None:
        self.keys.append(ECKey.generate_key("P-256", parameters={"kid": kid, "use": "sig", "alg": "ES256"},
                                            private=True))

    # ------------------------------------------------------------------ tokens

    def id_token(self, claims: dict[str, Any], *, alg: str = "RS256", key: Any = None,
                 header: Optional[dict[str, Any]] = None) -> str:
        want = "EC" if alg.startswith("ES") else "RSA"
        key = key or self.sign_with or next(k for k in self.keys if k.key_type == want)
        hdr = {"alg": alg, "kid": key.kid, **(header or {}), **self.header_overrides}
        return jwt.encode(hdr, claims, key, algorithms=[hdr["alg"]])

    def base_claims(self, nonce: str, **extra: Any) -> dict[str, Any]:
        now = int(self.clock())
        return {"iss": self.issuer, "aud": CLIENT_ID, "sub": "user-123", "iat": now, "exp": now + 300,
                "nonce": nonce, "email": "alice@corp.example", "email_verified": True, "name": "Alice Corp",
                "preferred_username": "alice", "groups": ["agentos-builders"], **extra}

    @staticmethod
    def unsigned_token(claims: dict[str, Any], alg: str = "none") -> str:
        return f"{b64url(json.dumps({'alg': alg}).encode())}.{b64url(json.dumps(claims).encode())}."

    @staticmethod
    def hs256_with_public_key(claims: dict[str, Any], public_pem: bytes, kid: str = "k1") -> str:
        """Alg confusion: HMAC-SHA256 keyed with the IdP's PUBLIC key (hand-made: joserfc refuses to do this)."""
        h = b64url(json.dumps({"alg": "HS256", "kid": kid}).encode())
        p = b64url(json.dumps(claims).encode())
        sig = hmac.new(public_pem, f"{h}.{p}".encode(), hashlib.sha256).digest()
        return f"{h}.{p}.{b64url(sig)}"

    # ------------------------------------------------------------------ the user's browser at the IdP

    def authorize(self, auth_url: str, **claim_overrides: Any) -> tuple[str, str, dict[str, Any]]:
        """Simulates the user logging in at the IdP. Returns (code, state, the query the RP sent)."""
        q = {k: v[0] for k, v in parse_qs(urlsplit(auth_url).query).items()}
        assert q["response_type"] == "code" and q["code_challenge_method"] == "S256"
        code = secrets.token_urlsafe(16)
        self.codes[code] = {"nonce": q["nonce"], "challenge": q["code_challenge"], "client_id": q["client_id"],
                            "redirect_uri": q["redirect_uri"], "claims": claim_overrides}
        return code, q["state"], q

    # ------------------------------------------------------------------ HTTP endpoints

    async def request(self, method: str, url: str, *, form: Optional[dict[str, Any]] = None,
                      headers: Optional[dict[str, str]] = None, **_: Any) -> FakeResp:
        path = urlsplit(url).path
        self.calls.append((method, path))
        if not url.startswith(self.issuer):
            return FakeResp(404, b"{}")
        if path == "/.well-known/openid-configuration":
            return FakeResp(200, json.dumps({
                "issuer": self.discovery_issuer or self.issuer,
                "authorization_endpoint": self.issuer + "/authorize", "token_endpoint": self.issuer + "/token",
                "jwks_uri": self.issuer + "/jwks"}).encode())
        if path == "/jwks":
            return FakeResp(200, json.dumps(self.jwks()).encode())
        if path == "/token" and method == "POST":
            return self._token(form or {})
        return FakeResp(404, b"{}")

    def _token(self, form: dict[str, Any]) -> FakeResp:
        entry = self.codes.pop(form.get("code", ""), None)  # codes are single use at the IdP too
        if entry is None or form.get("client_id") != entry["client_id"] or \
                form.get("redirect_uri") != entry["redirect_uri"]:
            return FakeResp(400, b'{"error":"invalid_grant"}')
        if form.get("client_secret") != self.client_secret:
            return FakeResp(401, b'{"error":"invalid_client"}')
        verifier = form.get("code_verifier") or ""
        if b64url(hashlib.sha256(verifier.encode()).digest()) != entry["challenge"]:
            return FakeResp(400, b'{"error":"invalid_grant","error_description":"pkce"}')
        if self.raw_id_token is not None:
            tok = self.raw_id_token
        else:
            claims = {**self.base_claims(entry["nonce"]), **entry["claims"], **self.token_overrides}
            claims = {k: v for k, v in claims.items() if v is not None}
            tok = self.id_token(claims)
        return FakeResp(200, json.dumps({"access_token": "at-" + secrets.token_hex(8), "token_type": "Bearer",
                                         "id_token": tok, "expires_in": 300}).encode())
