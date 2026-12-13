"""6.4 SSO accounts: turn a verified IdP identity (OIDC or SAML) into an AgentOS user. Design: docs/evidence/6.4.md.

- Link key: SHA-256("<provider>|<issuer>|<subject>") -> user id, in the ``sso_identities`` store (T-38).
- First login: link to an existing user only by a VERIFIED email and only when the admin enabled ``link_by_email``;
  otherwise create the user only when ``jit_create`` is on; otherwise refuse.
- Role: from the admin's group rules (``map_role``), recomputed at every login; no rule and no default -> refused (T-39).
  Break-glass users are never managed by SSO (their role and flag are admin-set only).
"""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from typing import Any, Optional

from agentos.security.access.sso.config import map_role
from agentos.security.access.sso.oidc import SSOError

_USERNAME_CHARS = re.compile(r"[^a-z0-9._-]+")


def identity_key(provider: str, issuer: str, subject: str) -> str:
    return hashlib.sha256(f"{provider}|{issuer}|{subject}".encode("utf-8")).hexdigest()


@dataclass
class SSOLoginResult:
    user: dict[str, Any]
    created: bool
    linked: bool
    role_before: Optional[str]
    role_after: str


class SSOAccounts:
    def __init__(self, access: Any, identities: Any) -> None:
        self.access = access          # AccessService
        self.identities = identities  # FileDocs / MongoDocs

    async def _unique_username(self, *candidates: Optional[str]) -> str:
        for cand in candidates:
            if not cand:
                continue
            base = _USERNAME_CHARS.sub("-", cand.split("@", 1)[0].strip().lower()).strip("-._")[:56]
            if len(base) < 3:
                continue
            name = base
            for _ in range(20):
                if await self.access.find_user(name) is None:
                    return name
                name = f"{base}-{secrets.token_hex(2)}"
        return f"sso-{secrets.token_hex(6)}"

    async def login(self, cfg: dict[str, Any], provider: str, issuer: str, subject: str, *,
                    email: Optional[str], email_verified: bool, groups: list[str],
                    display_name: Optional[str], preferred_username: Optional[str]) -> SSOLoginResult:
        role = map_role(cfg, groups)
        if role is None:
            raise SSOError("no_role_mapping", "Your account is not allowed to use AgentOS (no matching group)")
        key = identity_key(provider, issuer, subject)
        link = await self.identities.get(key)
        user = await self.access.get_user(link["user_id"]) if link else None
        created = linked = False
        if user is None:
            if link is not None:
                await self.identities.delete(key)  # the linked user was deleted
            user = await self._scim_match(subject, email if email_verified else None)
            linked = user is not None
            if user is not None:
                pass
            elif cfg.get("link_by_email") and email and email_verified:
                user = await self.access.find_user_by_email(email)
                if user is not None and user.get("break_glass"):
                    user = None  # a break-glass account is never taken over by an IdP identity
                linked = user is not None
            elif cfg.get("link_by_email") and email and not email_verified:
                existing = await self.access.find_user_by_email(email)
                if existing is not None:
                    raise SSOError("email_not_verified", "Your email address is not verified by the identity provider")
            if user is None:
                if not cfg.get("jit_create"):
                    raise SSOError("no_account", "There is no AgentOS account for you; ask an admin")
                username = await self._unique_username(preferred_username, email, display_name)
                user = await self.access.create_external_user(
                    username, display_name or username, role,
                    email=email if email_verified else None, sso={"provider": provider, "issuer": issuer})
                created = True
            if not await self.identities.insert_if_absent({"id": key, "user_id": user["id"], "provider": provider}):
                other = await self.identities.get(key)  # a concurrent first login linked it first
                user = await self.access.get_user(other["user_id"]) if other else user
        if user.get("disabled"):
            raise SSOError("user_disabled", "Your AgentOS account is disabled")
        if user.get("break_glass"):
            raise SSOError("break_glass_account", "This account signs in with a password only")
        before = user["role"]
        if before != role:
            user = await self.access.set_role_from_idp(user["id"], role)
        return SSOLoginResult(user=user, created=created, linked=linked, role_before=before if not created else None,
                              role_after=role)

    async def _scim_match(self, subject: str, verified_email: Optional[str]) -> Optional[dict[str, Any]]:
        """6.4: a user provisioned by SCIM whose SCIM userName equals the IdP subject (SAML NameID / OIDC sub) or the
        verified email. Only SCIM users (same IdP admin, T-57): a local or break-glass account is never matched."""
        want = {subject.lower()} | ({verified_email.lower()} if verified_email else set())
        hits = [u for u in await self.access.list_users()
                if (u.get("sso") or {}).get("provider") == "scim" and not u.get("break_glass")
                and not (u.get("scim") or {}).get("deleted")
                and ((u.get("scim") or {}).get("user_name") or "").lower() in want]
        return hits[0] if len(hits) == 1 else None

    async def unlink_user(self, user_id: str) -> int:
        n = 0
        for d in await self.identities.list():
            if d.get("user_id") == user_id:
                n += int(await self.identities.delete(d["id"]))
        return n
