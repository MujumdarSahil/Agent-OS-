"""6.4 SSO runtime: loads the admin's SSO config, builds the OIDC client, links accounts. Wired in create_app.

Holds no FastAPI or Mongo imports. ``http`` is the outbound client for IdP calls (the 5.1 OAuth HTTP client in the
server; a fake IdP in tests). The OIDC client is rebuilt whenever the config or the client secret changes, so a
config change also drops the cached JWKS and discovery document.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Callable, Optional

from agentos.security.access.sso.config import OIDC_SECRET_NAME, default_config, merge_config, sso_enabled
from agentos.security.access.sso.service import SSOAccounts

CONFIG_ID = "sso"
OIDC_CALLBACK_PATH = "/api/v2/auth/sso/oidc/callback"
SAML_ACS_PATH = "/api/v2/auth/sso/saml/acs"


def compute_oidc_redirect_uri(public_url: Optional[str], port: int) -> str:
    """Fixed from server configuration (AGENTOS_PUBLIC_URL https, else loopback); never from a request (T-40)."""
    if public_url:
        return public_url.strip().rstrip("/") + OIDC_CALLBACK_PATH
    return f"http://127.0.0.1:{int(port)}{OIDC_CALLBACK_PATH}"


class SSORuntime:
    def __init__(self, access: Any, store: Any, vault: Any, http: Any, redirect_uri: str,
                 clock: Callable[[], float] = time.time) -> None:
        self.access = access      # AccessService (settings store holds the config document)
        self.store = store        # AccessStore (sso_pending, sso_identities, ...)
        self.vault = vault
        self.http = http
        self.redirect_uri = redirect_uri
        self._clock = clock
        self._oidc: Optional[tuple[str, Any]] = None
        self._saml: Optional[tuple[str, Any]] = None
        # Same base as the OIDC redirect URI (server configuration, never the request).
        self.saml_acs_url = redirect_uri[: -len(OIDC_CALLBACK_PATH)] + SAML_ACS_PATH \
            if redirect_uri.endswith(OIDC_CALLBACK_PATH) else redirect_uri

    @property
    def accounts(self) -> SSOAccounts:
        return SSOAccounts(self.access, self.store.sso_identities)

    @property
    def scim_tokens(self) -> Any:
        from agentos.security.access.sso.scim import SCIMTokens

        return SCIMTokens(self.store.scim_tokens, clock=self._clock)

    @property
    def scim(self) -> Any:
        from agentos.security.access.sso.scim import SCIMService

        return SCIMService(self.access, self.accounts, self.store.scim_groups, self.config, clock=self._clock)

    async def config(self) -> dict[str, Any]:
        doc = await self.access.store.settings.get(CONFIG_ID)
        base = default_config()
        if not doc:
            return base
        return {**base, **doc, "oidc": {**base["oidc"], **(doc.get("oidc") or {})},
                "saml": {**base["saml"], **(doc.get("saml") or {})}}

    async def preview_config(self, patch: Any) -> dict[str, Any]:
        """Validated new config (raises SSOConfigError); nothing saved."""
        return merge_config(await self.config(), patch)

    async def save_config(self, new: dict[str, Any], actor: str) -> dict[str, Any]:
        new = {**new, "id": CONFIG_ID, "updated_ts": self._clock(), "updated_by": actor}
        await self.access.store.settings.put(new)
        self._oidc = None
        self._saml = None
        return new

    async def set_client_secret(self, secret: str) -> None:
        await self.vault.put(OIDC_SECRET_NAME, secret, provider="sso")
        cfg = await self.config()
        cfg["oidc"]["has_client_secret"] = True
        await self.access.store.settings.put({**cfg, "id": CONFIG_ID})
        self._oidc = None

    async def enabled(self) -> bool:
        return sso_enabled(await self.config())

    async def oidc_client(self) -> Any:
        from agentos.security.access.sso.oidc import OIDCClient, SSOError

        cfg = await self.config()
        o = cfg["oidc"]
        if not o.get("enabled"):
            raise SSOError("oidc_disabled", "OIDC single sign-on is not enabled")
        secret = None
        if o.get("has_client_secret"):
            try:
                secret = await self.vault.reveal(OIDC_SECRET_NAME)
            except Exception:
                raise SSOError("client_secret_missing", "OIDC client secret is not readable; an admin must set it "
                                                        "again") from None
        fp = hashlib.sha256(json.dumps([o, secret or "", self.redirect_uri], sort_keys=True).encode()).hexdigest()
        if self._oidc is None or self._oidc[0] != fp:
            self._oidc = (fp, OIDCClient(o, secret, self.redirect_uri, self.http, self.store.sso_pending,
                                         clock=self._clock))
        return self._oidc[1]

    async def saml_client(self) -> Any:
        from agentos.security.access.sso.oidc import SSOError
        from agentos.security.access.sso.saml import SAMLClient

        s = (await self.config())["saml"]
        if not s.get("enabled"):
            raise SSOError("saml_disabled", "SAML single sign-on is not enabled")
        fp = hashlib.sha256(json.dumps([s, self.saml_acs_url], sort_keys=True).encode()).hexdigest()
        if self._saml is None or self._saml[0] != fp:
            self._saml = (fp, SAMLClient(s, self.saml_acs_url, self.store.sso_pending, self.store.saml_replay,
                                         clock=self._clock))
        return self._saml[1]
