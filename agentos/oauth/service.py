"""5.1 OAuthService: provider apps, Authorization Code + PKCE, token refresh, disconnect, and the provider API calls
the transports and inbox triggers need (docs/evidence/5.1.md D1-D7, D10).

Invariants (each is tested in agentos/tests/oauth/):
- Tokens, codes, PKCE verifiers and client secrets exist only in the vault and in local variables of this module;
  they are never returned, logged, put in an exception message, an audit detail, an event or run state.
- ``state``: 32 random bytes; stored as sha256(state); bound to the browser (HttpOnly binding cookie) and, for a
  logged-in user, to the 3.4 session; single use (atomic consume before the token exchange); 10 minutes.
- The redirect URI is fixed by server configuration (``redirect_uri`` passed in by the app), never by a request.
- PKCE S256 always.
- Refresh: before expiry (300 s margin), one refresh per connection at a time (in-process lock + optional
  distributed lock, renewed while the provider call runs), the new tokens fenced by a compare-and-set on
  ``token_generation``. A refused refresh first checks whether another worker already rotated the tokens (then it
  returns those); "needs re-authorization" is written only if the generation is unchanged and this worker still holds
  the lock, and a later successful refresh of the same generation restores the connection.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import secrets
import time
import uuid
from typing import Any, Callable, Optional
from urllib.parse import urlencode, urlsplit

from agentos.oauth.http import OAuthHttp, OAuthHTTPError, Resp, oauth_error_code
from agentos.oauth.models import OAuthApp, OAuthConnection, PendingAuth
from agentos.oauth.providers import (
    ProviderConfigError,
    missing_scopes,
    parse_granted,
    provider_for,
    scopes_for,
)
from agentos.oauth.store import OAuthStore
from agentos.oauth.tokens import (
    TokenSet,
    TokenVault,
    app_secret_name,
    pending_verifier_name,
    unwrap_secret,
    wrap_secret,
)

logger = logging.getLogger(__name__)

STATE_TTL_S = 600.0
REFRESH_MARGIN_S = 300.0
LOCK_WAIT_S = 15.0
LOCK_LEASE_S = 30.0
LOCK_RENEW_EVERY_S = 10.0  # renewed while the provider call runs, so a slow provider cannot outlive the lease
WINNER_WAIT_STEPS = 10  # a refused refresh polls the vault this many times for another worker's new tokens
WINNER_WAIT_STEP_S = 0.2  # (counted in steps, not the service clock, which tests freeze)
CALLBACK_PATH = "/api/v2/oauth/callback"


class OAuthError(Exception):
    """AgentOS-written, safe to show. ``code`` is a short machine reason (audit / UI)."""

    def __init__(self, message: str, code: str = "error", status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def sha256_hex(v: str) -> str:
    return hashlib.sha256(v.encode("utf-8")).hexdigest()


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)[:96]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
    return verifier, challenge


def compute_redirect_uri(public_url: Optional[str], port: int) -> str:
    """D3: AGENTOS_PUBLIC_URL (must be https) or the loopback address; never a value from a request."""
    if public_url:
        p = urlsplit(public_url.strip())
        if p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment:
            raise ProviderConfigError("AGENTOS_PUBLIC_URL must be an https:// URL without credentials, query or "
                                      "fragment (OAuth redirect URIs must use TLS)")
        return f"https://{p.netloc}{p.path.rstrip('/')}{CALLBACK_PATH}"
    if not (1 <= int(port) <= 65535):
        raise ProviderConfigError("invalid server port for the OAuth redirect URI")
    return f"http://127.0.0.1:{int(port)}{CALLBACK_PATH}"


class _NoLock:
    async def acquire_or_renew(self, lease_timeout_s: float = 15.0) -> bool:
        return True

    async def release(self) -> None:
        return None


class OAuthService:
    def __init__(self, store: OAuthStore, vault: Any, *, redirect_uri: str, http: Optional[OAuthHttp] = None,
                 notify: Any = None, audit: Any = None, clock: Callable[[], float] = time.time,
                 lock_factory: Optional[Callable[[str], Any]] = None) -> None:
        self.store = store
        self.vault = vault
        self.tokens = TokenVault(vault)
        self.redirect_uri = redirect_uri
        self.http = http or OAuthHttp()
        self.notify = notify
        self.audit = audit
        self.clock = clock
        self.lock_factory = lock_factory  # Platform: conn_id -> MongoLeaderLock("oauth_refresh:<id>")
        self._locks: dict[str, asyncio.Lock] = {}

    # ================================================================== audit (background events only)
    async def _audit(self, action: str, target: str, details: dict[str, Any], outcome: str = "ok",
                     actor: str = "system") -> None:
        if self.audit is None:
            return
        try:
            await self.audit.record(action, "oauth_connection", target, outcome=outcome, details=details,
                                    actor=actor, source="system")
        except Exception as e:  # never raises; the event already happened
            logger.error("audit write failed for %s: %s", action, type(e).__name__)

    # ================================================================== provider apps (admin)
    async def save_app(self, app: OAuthApp, client_secret: Optional[str], *, create: bool) -> OAuthApp:
        provider_for(app)  # config errors (tenant missing, generic URLs) -> ProviderConfigError
        if app.provider == "generic" and app.custom is not None:
            from agentos.flows.net_guard import SSRFBlockedError, check_url

            for u in (app.custom.authorize_url, app.custom.token_url, app.custom.revoke_url,
                      app.custom.userinfo_url):
                if u:
                    try:
                        check_url(u, self.http.allowlist, self.http.resolver)
                    except SSRFBlockedError as e:
                        raise ProviderConfigError(f"generic provider URL refused by the network guard: {e}") from None
        existing = await self.store.get_app(app.id)
        if create and existing is not None:
            raise OAuthError(f"provider app {app.id!r} already exists", "exists", 409)
        if not create and existing is None:
            raise OAuthError(f"provider app {app.id!r} does not exist", "not_found", 404)
        ref = existing.client_secret_ref if existing else None
        if client_secret is not None:
            ref = app_secret_name(app.id)
            await self.vault.put(ref, wrap_secret(client_secret), provider="oauth")
        app = app.model_copy(update={"client_secret_ref": ref,
                                     "created_by": existing.created_by if existing else app.created_by,
                                     "created_at": existing.created_at if existing else app.created_at})
        await self.store.put_app(app)
        return app

    async def delete_app(self, app_id: str) -> bool:
        if any(c.app_id == app_id and c.status != "revoked" for c in await self.store.list_connections()):
            raise OAuthError("disconnect the connections that use this provider app first", "in_use", 409)
        app = await self.store.get_app(app_id)
        if app and app.client_secret_ref:
            try:
                await self.vault.delete(app.client_secret_ref)
            except Exception:
                pass
        return await self.store.delete_app(app_id)

    async def _client_secret(self, app: OAuthApp) -> Optional[str]:
        if not app.client_secret_ref:
            return None
        try:
            return unwrap_secret(await self.vault.reveal(app.client_secret_ref))
        except Exception:
            raise OAuthError("the provider app's client secret is missing from the vault", "no_secret") from None

    # ================================================================== authorization
    async def start(self, app_id: str, purpose: str, name: str, *, username: Optional[str], role: Optional[str],
                    actor: str, session_hash: Optional[str], confidentiality: str = "confidential",
                    reauthorize: Optional[str] = None) -> tuple[str, str, str]:
        """Returns (authorize_url, binding_cookie_value, connection_id). The cookie value goes ONLY into an
        HttpOnly cookie on the starting browser; only its sha256 is stored."""
        app = await self.store.get_app(app_id)
        if app is None:
            raise OAuthError(f"provider app {app_id!r} does not exist", "not_found", 404)
        prov = provider_for(app)
        if reauthorize:
            conn = await self.store.get_connection(reauthorize)
            if conn is None or conn.app_id != app_id:
                raise OAuthError("unknown connection", "not_found", 404)
            if not conn.can_use(username, role) or (role != "admin" and conn.created_by != username):
                raise OAuthError("only the owner or an admin can re-authorize this connection", "forbidden", 403)
            purpose, name, confidentiality, conn_id = conn.purpose, conn.name, conn.confidentiality, conn.id
        else:
            conn_id = f"conn_{uuid.uuid4().hex[:16]}"
        sc = scopes_for(app, purpose)
        self.http._offline_check(prov.authorize_url)
        state = secrets.token_urlsafe(32)
        binding = secrets.token_urlsafe(32)
        verifier, challenge = pkce_pair()
        state_hash = sha256_hex(state)
        now = self.clock()
        await self.vault.put(pending_verifier_name(state_hash), wrap_secret(verifier), provider="oauth")
        await self.store.put_pending(PendingAuth(
            id=state_hash, app_id=app.id, connection_id=conn_id, purpose=purpose, name=name,
            requested_scopes=list(sc.request), binding_hash=sha256_hex(binding), session_hash=session_hash,
            username=username, role=role, actor=actor, reauthorize=bool(reauthorize),
            confidentiality=confidentiality, created_ts=now, expires_ts=now + STATE_TTL_S,
        ))
        await self._prune(now)
        params = {
            "response_type": "code", "client_id": app.client_id, "redirect_uri": self.redirect_uri,
            "scope": prov.scope_separator.join(sc.request), "state": state,
            "code_challenge": challenge, "code_challenge_method": "S256", **prov.extra_authorize_params,
        }
        url = f"{prov.authorize_url}?{urlencode(params)}"
        if self.http.rewrite is not None:  # tests: the browser goes to the fake provider too
            url = self.http.rewrite(url)
        return url, binding, conn_id

    async def _prune(self, now: float) -> None:
        for h in await self.store.prune_pending(now):
            try:
                await self.vault.delete(pending_verifier_name(h))
            except Exception:
                pass

    async def callback(self, *, state: Optional[str], code: Optional[str], error: Optional[str],
                       binding_cookie: Optional[str], session_hash: Optional[str]) -> OAuthConnection:
        if not state or not isinstance(state, str) or len(state) > 200:
            raise OAuthError("missing or invalid state", "state_invalid")
        state_hash = sha256_hex(state)
        pending = await self.store.consume_pending(state_hash)  # single use, BEFORE any other check
        verifier: Optional[str] = None
        if pending is not None:
            try:
                verifier = unwrap_secret(await self.vault.reveal(pending_verifier_name(state_hash)))
            except Exception:
                verifier = None
            try:
                await self.vault.delete(pending_verifier_name(state_hash))
            except Exception:
                pass
        if pending is None:
            raise OAuthError("unknown or already used authorization (state)", "state_unknown")
        now = self.clock()
        if now > pending.expires_ts:
            raise OAuthError("the authorization expired (10 minutes); start again", "state_expired")
        if not binding_cookie or sha256_hex(binding_cookie) != pending.binding_hash:
            raise OAuthError("this authorization was started in a different browser session", "state_wrong_session")
        if pending.session_hash and session_hash and session_hash != pending.session_hash:
            raise OAuthError("this authorization was started by a different login session", "state_wrong_session")
        if error:
            raise OAuthError("the provider refused the authorization", "provider_denied")
        if not code or len(code) > 2000:
            raise OAuthError("the provider returned no authorization code", "no_code")
        if verifier is None:
            raise OAuthError("the PKCE verifier is missing", "pkce_missing")
        app = await self.store.get_app(pending.app_id)
        if app is None:
            raise OAuthError("the provider app was deleted", "not_found", 404)
        prov = provider_for(app)
        secret = await self._client_secret(app)
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri,
                "client_id": app.client_id, "client_secret": secret, "code_verifier": verifier}
        resp = await self.http.request("POST", prov.token_url, form=form)
        data = resp.json() if resp.status == 200 else None
        if not isinstance(data, dict) or (app.provider == "slack" and not data.get("ok")) \
                or not (data.get("access_token") or (data.get("authed_user") or {}).get("access_token")):
            raise OAuthError(f"the token exchange failed (HTTP {resp.status}"
                             f"{', ' + oauth_error_code(resp) if oauth_error_code(resp) else ''})", "exchange_failed")
        tokens = self._token_set(data, now, generation=0)
        granted = parse_granted(app.provider, data.get("scope"))
        sc = scopes_for(app, pending.purpose)
        missing = missing_scopes(sc.required, granted)
        account = await self._account(app, prov, data, tokens.access_token)
        existing = await self.store.get_connection(pending.connection_id) if pending.reauthorize else None
        gen = (existing.token_generation + 1) if existing else 0
        tokens.generation = gen
        conn = OAuthConnection(
            id=pending.connection_id, app_id=app.id, provider=app.provider, name=pending.name,
            purpose=pending.purpose, account=account, requested_scopes=pending.requested_scopes,
            granted_scopes=granted, status="insufficient_scopes" if missing else "active",
            status_reason=("missing scopes: " + ", ".join(missing)) if missing else "",
            confidentiality=pending.confidentiality,  # type: ignore[arg-type]
            created_by=existing.created_by if existing else (pending.username or pending.actor),
            shared_with=existing.shared_with if existing else [],
            created_at=existing.created_at if existing else now,
            last_used_at=existing.last_used_at if existing else None,
            expires_at=tokens.expires_at, token_generation=gen,
        )
        await self.tokens.put(conn.id, tokens)
        await self.store.put_connection(conn)
        return conn

    def _token_set(self, data: dict[str, Any], now: float, generation: int,
                   previous: Optional[TokenSet] = None) -> TokenSet:
        access = data.get("access_token") or (data.get("authed_user") or {}).get("access_token")
        refresh = data.get("refresh_token") or (previous.refresh_token if previous else None)
        exp = data.get("expires_in")
        expires_at = now + float(exp) if isinstance(exp, (int, float)) and exp > 0 else None
        return TokenSet(access_token=str(access), refresh_token=refresh, expires_at=expires_at,
                        generation=generation)

    async def _account(self, app: OAuthApp, prov: Any, data: dict[str, Any], access: str) -> str:
        """The account identity (email / workspace / login) for display; metadata only."""
        try:
            if app.provider == "slack":
                return str((data.get("team") or {}).get("name") or "")[:200]
            if not prov.userinfo_url:
                return ""
            resp = await self.http.request("GET", prov.userinfo_url, headers={"Authorization": f"Bearer {access}"})
            info = resp.json() if resp.status == 200 else {}
            if not isinstance(info, dict):
                return ""
            for k in ("email", "mail", "userPrincipalName", "login", "preferred_username", "sub"):
                if isinstance(info.get(k), str) and info[k]:
                    return info[k][:200]
        except OAuthHTTPError:
            return ""
        return ""

    # ================================================================== use / refresh
    async def connection_for_use(self, conn_id: str, *, need: str) -> OAuthConnection:
        """``need``: send | read | api. Unusable / wrong-purpose connections are refused (D4)."""
        conn = await self.store.get_connection(conn_id)
        if conn is None:
            raise OAuthError(f"OAuth connection {conn_id!r} does not exist", "not_found", 404)
        if conn.status == "insufficient_scopes":
            raise OAuthError(f"OAuth connection {conn.name!r} was granted fewer scopes than needed; "
                             "re-authorize it", "insufficient_scopes", 409)
        if conn.status == "needs_reauth":
            raise OAuthError(f"OAuth connection {conn.name!r} needs re-authorization", "needs_reauth", 409)
        if conn.status != "active":
            raise OAuthError(f"OAuth connection {conn.name!r} is {conn.status}", conn.status, 409)
        ok = {"send": ("send", "send+read"), "read": ("read", "send+read"), "api": ("api",)}[need]
        if conn.purpose not in ok:
            raise OAuthError(f"OAuth connection {conn.name!r} is a {conn.purpose!r} connection, not {need!r}",
                             "wrong_purpose", 409)
        return conn

    def _lock(self, conn_id: str) -> asyncio.Lock:
        lk = self._locks.get(conn_id)
        if lk is None:
            lk = self._locks[conn_id] = asyncio.Lock()
        return lk

    async def access_token(self, conn_id: str, *, need: str) -> str:
        conn = await self.connection_for_use(conn_id, need=need)
        tokens = await self.tokens.get(conn.id)
        if tokens is None:
            raise OAuthError(f"OAuth connection {conn.name!r} has no tokens; re-authorize it", "no_tokens", 409)
        if not self._expiring(tokens):
            await self._touch(conn.id)
            return tokens.access_token
        tokens = await self.refresh(conn.id)
        await self._touch(conn.id)
        return tokens.access_token

    def _expiring(self, t: TokenSet) -> bool:
        return t.expires_at is not None and t.expires_at - self.clock() < REFRESH_MARGIN_S

    async def _touch(self, conn_id: str) -> None:
        now = self.clock()

        def fn(c: OAuthConnection) -> Optional[OAuthConnection]:
            if c.last_used_at is not None and now - c.last_used_at < 60:
                return None
            return c.model_copy(update={"last_used_at": now})

        try:
            await self.store.update_connection(conn_id, fn)
        except Exception:
            pass

    async def refresh(self, conn_id: str, *, force: bool = False) -> TokenSet:
        async with self._lock(conn_id):
            dist = self.lock_factory(conn_id) if self.lock_factory else _NoLock()
            deadline = self.clock() + LOCK_WAIT_S
            while not await dist.acquire_or_renew(LOCK_LEASE_S):
                await asyncio.sleep(0.2)  # another worker is refreshing this connection
                current = await self.tokens.get(conn_id)
                if current is not None and not self._expiring(current) and not force:
                    return current
                if self.clock() > deadline:
                    raise OAuthError("a token refresh is in progress on another worker", "refresh_busy", 503)
            lost = asyncio.Event()

            async def keep_lease() -> None:
                while True:
                    await asyncio.sleep(LOCK_RENEW_EVERY_S)
                    if not await dist.acquire_or_renew(LOCK_LEASE_S):
                        lost.set()  # another worker took the lock: this one must not declare the connection broken
                        return

            async def holds() -> bool:
                return not lost.is_set() and await dist.acquire_or_renew(LOCK_LEASE_S)

            renewer = None if isinstance(dist, _NoLock) else asyncio.create_task(keep_lease())
            try:
                return await self._refresh_locked(conn_id, force=force, holds=holds)
            finally:
                if renewer is not None:
                    renewer.cancel()
                    try:
                        await renewer
                    except (asyncio.CancelledError, Exception):
                        pass
                await dist.release()

    async def _rotated_elsewhere(self, conn_id: str, expected: int, sent_refresh: Optional[str],
                                 steps: int) -> Optional[TokenSet]:
        """Tokens another worker stored after ours were read (newer generation or a different refresh token)."""
        for i in range(steps + 1):
            latest = await self.tokens.get(conn_id)
            if latest is not None and (latest.generation > expected or latest.refresh_token != sent_refresh):
                return latest
            if i < steps:
                await asyncio.sleep(WINNER_WAIT_STEP_S)
        return None

    async def _refresh_failed(self, conn: OAuthConnection, reason: str, *, expected: int,
                              sent_refresh: Optional[str], holds: Callable[[], Any]) -> TokenSet:
        """A refused refresh: maybe another worker rotated the refresh token first. Returns its tokens, or raises."""
        won = await self._rotated_elsewhere(conn.id, expected, sent_refresh, WINNER_WAIT_STEPS)
        if won is not None:
            return won
        if not await holds():
            raise OAuthError("a token refresh is in progress on another worker", "refresh_busy", 503)
        if not await self._mark_needs_reauth(conn, reason, expected_generation=expected):
            won = await self._rotated_elsewhere(conn.id, expected, sent_refresh, WINNER_WAIT_STEPS)
            if won is not None:
                return won
        raise OAuthError(f"OAuth connection {conn.name!r} needs re-authorization", "needs_reauth", 409)

    async def _refresh_locked(self, conn_id: str, *, force: bool, holds: Callable[[], Any]) -> TokenSet:
        conn = await self.store.get_connection(conn_id)
        current = await self.tokens.get(conn_id)
        if conn is None or current is None:
            raise OAuthError("unknown connection or no tokens", "no_tokens", 409)
        if not force and not self._expiring(current):
            return current  # someone refreshed while we waited for the lock: no token call
        expected = conn.token_generation
        if not current.refresh_token:
            return await self._refresh_failed(conn, "no refresh token (the access token expired)",
                                              expected=expected, sent_refresh=None, holds=holds)
        app = await self.store.get_app(conn.app_id)
        if app is None:
            raise OAuthError("the provider app was deleted", "not_found", 404)
        prov = provider_for(app)
        form = {"grant_type": "refresh_token", "refresh_token": current.refresh_token,
                "client_id": app.client_id, "client_secret": await self._client_secret(app)}
        try:
            resp = await self.http.request("POST", prov.token_url, form=form)
        except OAuthHTTPError as e:
            raise OAuthError(f"token refresh failed: {e}", "refresh_unreachable", 502) from None
        data = resp.json() if resp.status == 200 else None
        if not isinstance(data, dict) or not data.get("access_token") or (app.provider == "slack" and not data.get("ok")):
            code = oauth_error_code(resp)
            return await self._refresh_failed(conn, f"refresh refused (HTTP {resp.status}{', ' + code if code else ''})",
                                              expected=expected, sent_refresh=current.refresh_token, holds=holds)
        new = self._token_set(data, self.clock(), generation=expected + 1, previous=current)
        recovered = False

        # Even if the lock was lost meanwhile, these tokens are the provider's newest (it already retired the old
        # refresh token), so they are stored; the generation compare-and-set alone decides which refresh wins.
        def cas(c: OAuthConnection) -> Optional[OAuthConnection]:
            nonlocal recovered
            if c.token_generation != expected:
                return None  # fenced: a newer refresh already won
            update: dict[str, Any] = {"token_generation": expected + 1, "expires_at": new.expires_at}
            recovered = c.status == "needs_reauth"  # marked by a worker whose refresh of this generation was refused
            if recovered:
                update.update(status="active", status_reason="")
            return c.model_copy(update=update)

        won = await self.store.update_connection(conn_id, cas)
        if won is None:
            latest = await self._rotated_elsewhere(conn_id, expected, current.refresh_token, WINNER_WAIT_STEPS)
            latest = latest or await self.tokens.get(conn_id)
            if latest is None:
                raise OAuthError("token refresh lost a race and found no tokens", "refresh_race", 503)
            return latest
        await self.tokens.put(conn_id, new)  # access + rotated refresh token in ONE vault write
        if recovered:
            await self._audit("oauth.refresh.recovered", conn_id, {"provider": conn.provider, "name": conn.name,
                                                                   "generation": expected + 1})
        return new

    async def _mark_needs_reauth(self, conn: OAuthConnection, reason: str, *, expected_generation: int) -> bool:
        """Fenced: only while the connection is still at the generation whose refresh failed. True = marked."""
        def mark(c: OAuthConnection) -> Optional[OAuthConnection]:
            if c.token_generation != expected_generation:
                return None  # another refresh already advanced the tokens: the connection is not broken
            return c.model_copy(update={"status": "needs_reauth", "status_reason": reason[:200]})

        if await self.store.update_connection(conn.id, mark) is None:
            return False
        await self._audit("oauth.refresh.failed", conn.id, {"provider": conn.provider, "name": conn.name,
                                                           "reason": reason[:200]}, outcome="failed")
        if self.notify is not None:
            try:
                await self.notify.fire("oauth_reauth_required", conn.id,
                                       reason=f"OAuth connection needs re-authorization ({conn.provider})")
            except Exception as e:
                logger.warning("alert evaluation failed: %s", type(e).__name__)
        return True

    # ================================================================== disconnect / share
    async def disconnect(self, conn_id: str) -> dict[str, Any]:
        conn = await self.store.get_connection(conn_id)
        if conn is None:
            raise OAuthError("unknown connection", "not_found", 404)
        tokens = await self.tokens.get(conn_id)
        revoked: Optional[bool] = None
        app = await self.store.get_app(conn.app_id)
        if tokens is not None and app is not None:
            revoked = await self._revoke(app, tokens)
        deleted = await self.tokens.delete(conn_id)
        await self.store.update_connection(
            conn_id, lambda c: c.model_copy(update={"status": "revoked", "status_reason": "disconnected",
                                                    "expires_at": None}))
        return {"revoked_at_provider": revoked, "tokens_deleted": deleted}

    async def _revoke(self, app: OAuthApp, tokens: TokenSet) -> Optional[bool]:
        """True/False = provider answered; None = the provider has no revocation endpoint (Microsoft)."""
        prov = provider_for(app)
        if not prov.revoke_url:
            return None
        try:
            if app.provider == "slack":
                r = await self.http.request("POST", prov.revoke_url,
                                            headers={"Authorization": f"Bearer {tokens.access_token}"})
                return r.status == 200 and bool((r.json() or {}).get("ok"))
            if app.provider == "github":
                secret = await self._client_secret(app) or ""
                basic = base64.b64encode(f"{app.client_id}:{secret}".encode()).decode()
                r = await self.http.request("DELETE", prov.revoke_url.format(client_id=app.client_id),
                                            headers={"Authorization": f"Basic {basic}",
                                                     "Accept": "application/vnd.github+json"},
                                            json_body={"access_token": tokens.access_token})
                return r.status in (200, 204)
            r = await self.http.request("POST", prov.revoke_url,
                                        form={"token": tokens.refresh_token or tokens.access_token,
                                              "client_id": app.client_id})
            return r.status == 200
        except (OAuthHTTPError, OAuthError):
            return False

    async def share(self, conn_id: str, users: list[str]) -> OAuthConnection:
        clean = sorted({u.strip() for u in users if isinstance(u, str) and u.strip()})[:100]
        conn = await self.store.update_connection(conn_id, lambda c: c.model_copy(update={"shared_with": clean}))
        if conn is None:
            raise OAuthError("unknown connection", "not_found", 404)
        return conn

    # ================================================================== provider API calls (transports)
    async def api(self, conn_id: str, need: str, method: str, url: str, **kw: Any) -> Resp:
        token = await self.access_token(conn_id, need=need)
        headers = {**(kw.pop("headers", None) or {}), "Authorization": f"Bearer {token}"}
        resp = await self.http.request(method, url, headers=headers, **kw)
        if resp.status == 401:  # revoked or expired early: one forced refresh, then give up
            tokens = await self.refresh(conn_id, force=True)
            headers["Authorization"] = f"Bearer {tokens.access_token}"
            resp = await self.http.request(method, url, headers=headers, **kw)
        return resp
