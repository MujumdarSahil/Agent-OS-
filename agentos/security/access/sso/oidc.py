"""6.4 OIDC relying party: authorization code + PKCE (S256), ID token validation. Design: docs/evidence/6.4.md.

Library: joserfc (Authlib's JOSE implementation) does the JWS signature check; this module decides WHICH key and WHICH
algorithm may be used and validates the claims (T-30 .. T-41):

- alg allowlist (RS256 / PS256 / ES256, admin may narrow it) checked on the raw header BEFORE any key lookup: ``none``
  and every HS* are refused, so a token MACed with the IdP's public key (alg confusion) never reaches joserfc;
- the key comes only from the issuer's JWKS (cached ``JWKS_TTL_S``); an unknown ``kid`` triggers one refetch, at most
  once per ``JWKS_REFETCH_MIN_S`` (a flood of random kids cannot make us hammer the IdP);
- ``iss`` exact, ``aud`` contains our client id, ``azp`` must be our client id when present or when there are several
  audiences, ``exp`` / ``nbf`` / ``iat`` with ``MAX_SKEW_S`` of clock skew, ``nonce`` equal to the one stored for this
  login (single use: the pending login is deleted on first use).

All outbound calls go through an injected HTTP client with ``async request(method, url, form=..., headers=...)``; the
server passes the 5.1 OAuth client (net guard, no redirects, size cap, offline refusal). Tests pass a fake IdP.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urlencode

from agentos.security.access.sso.config import ALLOWED_ALGS

MAX_SKEW_S = 120
PENDING_TTL_S = 600
JWKS_TTL_S = 600
JWKS_REFETCH_MIN_S = 60
DISCOVERY_TTL_S = 3600
MAX_TOKEN_LEN = 16384


class SSOError(Exception):
    """A sign-in failure. ``reason`` is a short code for the audit log; the user sees a generic message."""

    def __init__(self, reason: str, message: str = "Single sign-on failed") -> None:
        super().__init__(message)
        self.reason = reason


class SSOUnavailable(Exception):
    """The [sso] extra is not installed."""


def require_jose() -> None:
    try:
        import joserfc  # noqa: F401
    except ImportError:  # pragma: no cover - CI installs the extra
        raise SSOUnavailable("OIDC needs the optional dependencies: pip install 'agentos-secure[sso]'") from None


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _b64url_json(segment: str) -> dict[str, Any]:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        value = json.loads(raw)
    except (ValueError, TypeError):
        raise SSOError("token_malformed") from None
    if not isinstance(value, dict):
        raise SSOError("token_malformed")
    return value


def pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


@dataclass
class OIDCIdentity:
    issuer: str
    subject: str
    email: Optional[str]
    email_verified: bool
    name: Optional[str]
    preferred_username: Optional[str]
    groups: list[str] = field(default_factory=list)


class OIDCClient:
    """One configured IdP. ``cfg`` is the ``oidc`` section of the SSO config; ``client_secret`` from the vault."""

    def __init__(self, cfg: dict[str, Any], client_secret: Optional[str], redirect_uri: str, http: Any,
                 pending: Any, clock: Callable[[], float] = time.time) -> None:
        require_jose()
        self.cfg = cfg
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.http = http
        self.pending = pending  # FileDocs / MongoDocs of pending logins (shared with SAML; ``kind`` tells them apart)
        self._clock = clock
        self._meta: Optional[tuple[float, dict[str, Any]]] = None
        self._jwks: Optional[tuple[float, Any]] = None
        self._last_refetch = -1e18

    # ------------------------------------------------------------------ provider metadata

    async def metadata(self) -> dict[str, Any]:
        issuer = self.cfg["issuer"]
        explicit = {k: self.cfg.get(k) for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")}
        if all(explicit.values()):
            return {"issuer": issuer, **explicit}
        now = self._clock()
        if self._meta is None or now - self._meta[0] > DISCOVERY_TTL_S:
            resp = await self.http.request("GET", issuer + "/.well-known/openid-configuration")
            data = resp.json() if resp.status == 200 else None
            if not isinstance(data, dict):
                raise SSOError("discovery_failed")
            if data.get("issuer") != issuer:  # T-41: a discovery document for another issuer is not ours
                raise SSOError("discovery_issuer_mismatch")
            self._meta = (now, data)
        meta = dict(self._meta[1])
        meta.update({k: v for k, v in explicit.items() if v})
        for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not isinstance(meta.get(k), str) or not meta[k].startswith("https://"):
                raise SSOError("discovery_incomplete")
        return meta

    async def _fetch_jwks(self) -> Any:
        from joserfc.jwk import KeySet

        meta = await self.metadata()
        resp = await self.http.request("GET", meta["jwks_uri"])
        data = resp.json() if resp.status == 200 else None
        if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
            raise SSOError("jwks_failed")
        # Only public asymmetric keys: an "oct" (shared secret) key in a JWKS is ignored, never used.
        keys = [k for k in data["keys"] if isinstance(k, dict) and k.get("kty") in ("RSA", "EC")
                and "d" not in k]
        try:
            ks = KeySet.import_key_set({"keys": keys})
        except Exception:
            raise SSOError("jwks_invalid") from None
        self._jwks = (self._clock(), ks)
        return ks

    async def _key_for(self, kid: Optional[str], alg: str) -> Any:
        now = self._clock()
        if self._jwks is None or now - self._jwks[0] > JWKS_TTL_S:
            await self._fetch_jwks()
        key = self._pick(self._jwks[1], kid, alg)
        if key is None and now - self._last_refetch >= JWKS_REFETCH_MIN_S:
            self._last_refetch = now  # T-37: unknown kid -> one refetch (key rotation), rate-limited
            key = self._pick(await self._fetch_jwks(), kid, alg)
        if key is None:
            raise SSOError("unknown_key")
        return key

    @staticmethod
    def _pick(ks: Any, kid: Optional[str], alg: str) -> Any:
        want = "EC" if alg.startswith("ES") else "RSA"
        cands = [k for k in ks.keys if k.key_type == want]
        if kid is not None:
            cands = [k for k in cands if k.kid == kid]
        elif len(cands) != 1:
            return None  # no kid and several keys: ambiguous -> refuse
        if not cands:
            return None
        k = cands[0]
        if k.get("alg") not in (None, alg):  # a key published for another algorithm is not used for this one
            return None
        if k.get("use") not in (None, "sig"):
            return None
        return k

    # ------------------------------------------------------------------ login start / finish

    async def start(self) -> tuple[str, str]:
        """Returns (authorization URL, browser binding value for the short-lived cookie)."""
        meta = await self.metadata()
        state, nonce, binding = (secrets.token_urlsafe(32) for _ in range(3))
        verifier = secrets.token_urlsafe(64)[:96]
        now = self._clock()
        for d in await self.pending.list():
            if now - d.get("created_ts", 0) > PENDING_TTL_S:
                await self.pending.delete(d["id"])
        await self.pending.put({"id": _sha("oidc:" + state), "kind": "oidc", "nonce_hash": _sha(nonce),
                                "binding_hash": _sha(binding), "verifier": verifier, "created_ts": now})
        query = {"response_type": "code", "client_id": self.cfg["client_id"], "redirect_uri": self.redirect_uri,
                 "scope": " ".join(self.cfg.get("scopes") or ["openid"]), "state": state, "nonce": nonce,
                 "code_challenge": pkce_challenge(verifier), "code_challenge_method": "S256"}
        sep = "&" if "?" in meta["authorization_endpoint"] else "?"
        return meta["authorization_endpoint"] + sep + urlencode(query), binding

    async def finish(self, state: Any, code: Any, binding: Any) -> OIDCIdentity:
        if not isinstance(state, str) or not state or len(state) > 256:
            raise SSOError("state_missing")
        pid = _sha("oidc:" + state)
        p = await self.pending.get(pid)
        # Single use (T-35/T-36): only the caller that deletes the pending login may continue.
        if p is None or p.get("kind") != "oidc" or not await self.pending.delete(pid):
            raise SSOError("state_unknown_or_used")
        if self._clock() - p["created_ts"] > PENDING_TTL_S:
            raise SSOError("state_expired")
        if not isinstance(binding, str) or not hmac.compare_digest(_sha(binding), p["binding_hash"]):
            raise SSOError("state_wrong_browser")  # T-36 login CSRF
        if not isinstance(code, str) or not code or len(code) > 4096:
            raise SSOError("code_missing")
        meta = await self.metadata()
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri,
                "client_id": self.cfg["client_id"], "code_verifier": p["verifier"]}
        if self.client_secret:
            form["client_secret"] = self.client_secret
        resp = await self.http.request("POST", meta["token_endpoint"], form=form)
        data = resp.json() if resp.status == 200 else None
        if not isinstance(data, dict) or not isinstance(data.get("id_token"), str):
            raise SSOError("token_exchange_failed")
        claims = await self.verify_id_token(data["id_token"], p["nonce_hash"])
        return self._identity(claims)

    # ------------------------------------------------------------------ ID token

    async def verify_id_token(self, token: str, nonce_hash: str) -> dict[str, Any]:
        from joserfc import jwt
        from joserfc.errors import JoseError

        if len(token) > MAX_TOKEN_LEN or token.count(".") != 2:
            raise SSOError("token_malformed")
        header = _b64url_json(token.split(".", 1)[0])
        alg = header.get("alg")
        allowed = [a for a in (self.cfg.get("allowed_algs") or ALLOWED_ALGS) if a in ALLOWED_ALGS]
        if not isinstance(alg, str) or alg not in allowed:
            raise SSOError("alg_not_allowed")  # T-31 none, T-32 HS*: refused before any key is touched
        if header.get("crit") or header.get("jku") or header.get("x5u") or header.get("jwk"):
            raise SSOError("header_not_allowed")  # keys named by the token itself are never fetched or trusted
        kid = header.get("kid")
        if kid is not None and (not isinstance(kid, str) or len(kid) > 256):
            raise SSOError("token_malformed")
        key = await self._key_for(kid, alg)
        try:
            claims = jwt.decode(token, key, algorithms=[alg]).claims
        except JoseError:
            raise SSOError("bad_signature") from None
        except ValueError:
            raise SSOError("bad_signature") from None
        self._check_claims(claims, nonce_hash)
        return claims

    def _check_claims(self, c: dict[str, Any], nonce_hash: str) -> None:
        now = self._clock()
        if c.get("iss") != self.cfg["issuer"]:
            raise SSOError("wrong_issuer")
        aud = c.get("aud")
        auds = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
        cid = self.cfg["client_id"]
        if cid not in auds:
            raise SSOError("wrong_audience")
        azp = c.get("azp")
        if (len(auds) > 1 or azp is not None) and azp != cid:
            raise SSOError("wrong_azp")
        for name in ("exp", "iat"):
            if not isinstance(c.get(name), (int, float)) or isinstance(c.get(name), bool):
                raise SSOError(f"missing_{name}")
        if now > c["exp"] + MAX_SKEW_S:
            raise SSOError("expired")
        if c["iat"] > now + MAX_SKEW_S:
            raise SSOError("issued_in_future")
        if "nbf" in c:
            if not isinstance(c["nbf"], (int, float)) or c["nbf"] > now + MAX_SKEW_S:
                raise SSOError("not_yet_valid")
        nonce = c.get("nonce")
        if not isinstance(nonce, str) or not hmac.compare_digest(_sha(nonce), nonce_hash):
            raise SSOError("nonce_mismatch")
        sub = c.get("sub")
        if not isinstance(sub, str) or not sub or len(sub) > 255:
            raise SSOError("missing_sub")

    def _identity(self, c: dict[str, Any]) -> OIDCIdentity:
        email = c.get("email") if isinstance(c.get("email"), str) and len(c["email"]) <= 254 else None
        groups_claim = self.cfg.get("groups_claim") or "groups"
        raw_groups = c.get(groups_claim)
        if isinstance(raw_groups, str):
            raw_groups = [raw_groups]
        groups = [g for g in raw_groups or [] if isinstance(g, str) and len(g) <= 256][:200] \
            if isinstance(raw_groups, list) else []
        return OIDCIdentity(
            issuer=c["iss"], subject=c["sub"], email=email,
            email_verified=c.get("email_verified") is True,  # a string "true" is not verified
            name=c.get("name") if isinstance(c.get("name"), str) else None,
            preferred_username=c.get("preferred_username") if isinstance(c.get("preferred_username"), str) else None,
            groups=groups,
        )
