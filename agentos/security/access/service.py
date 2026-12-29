"""AccessService: users, password login, server-side sessions, personal access tokens (3.4).

Design: docs/evidence/3.4.md. No FastAPI or Mongo imports (ports and adapters); the server wires it up.

- Sessions: the raw id (256 bits) goes to the browser in an HttpOnly cookie; only its sha256 is stored.
  Idle timeout 12 h, absolute 7 days; ``last_seen`` is written at most once a minute.
- PATs: ``aos_pat_`` + 256 random bits, shown once, stored as sha256. The token acts with its owner's CURRENT role.
- Login: an unknown or disabled user is checked against a dummy hash, so every failed login costs one scrypt.
- CSRF token: HMAC-SHA256(key derived from the server secret, session hash). Never stored.
- Access policy (owner decision 2026-12-29): self sign-up (off by default; a sign-up is a *pending* account with no
  access until an admin approves it and picks its role) and whether admins must use MFA (off by default;
  ``AGENTOS_REQUIRE_ADMIN_MFA=1`` forces it on). Stored as the ``access_policy`` settings document.
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import hashlib
import hmac
import os
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Optional

from agentos.security.access import passwords as pw
from agentos.security.access.permissions import CAPABILITIES, HANDLER_VERIFIED, ROLES, principal_allows
from agentos.security.workspaces.ids import DEFAULT_WORKSPACE

USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,64}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
SESSION_IDLE_S = 12 * 3600
SESSION_ABSOLUTE_S = 7 * 24 * 3600
TOUCH_EVERY_S = 60
TOKEN_PREFIX = "aos_pat_"
TOKEN_DEFAULT_DAYS = 90
TOKEN_MAX_DAYS = 365
LEGACY_PRINCIPAL = "legacy-local-token"
HASH_CONCURRENCY = 2  # scrypt uses ~128 MiB each: bound the memory a burst of logins can take
ACCESS_POLICY_ID = "access_policy"
MAX_PENDING_SIGNUPS = 50  # a flood of sign-up requests cannot grow the user store without bound
_TRUE = {"1", "true", "yes", "on"}


def admin_mfa_forced() -> bool:
    """``AGENTOS_REQUIRE_ADMIN_MFA=1``: admins must use MFA, whatever the stored policy says (server deployments)."""
    return os.environ.get("AGENTOS_REQUIRE_ADMIN_MFA", "").strip().lower() in _TRUE


class AccessError(Exception):
    status = 400


class NotFound(AccessError):
    status = 404


class PendingApproval(AccessError):
    """Correct password, but the account is a sign-up request that no admin has approved yet."""

    status = 403

    def __init__(self) -> None:
        super().__init__("Your account is waiting for an admin to approve it")


class Conflict(AccessError):
    status = 409


@dataclass(frozen=True)
class Principal:
    """Who is calling: a logged-in user (session), a user's API token (pat), or the legacy local token."""

    kind: str  # "session" | "pat" | "legacy"
    role: str
    user_id: Optional[str] = None
    username: Optional[str] = None
    display_name: Optional[str] = None
    token_name: Optional[str] = None
    token_id: Optional[str] = None
    session_hash: Optional[str] = None
    # 6.5: the workspace this principal acts in (session: its current workspace; PAT: the workspace it is bound to;
    # legacy token: "default") and the role is the role IN that workspace. None: a user with no membership at all.
    workspace_id: Optional[str] = "default"
    super_admin: bool = False  # 6.5: only grants /api/v2/super/* (session only); never data access by itself

    @property
    def actor(self) -> str:
        """The audit-log actor."""
        if self.kind == "legacy":
            return LEGACY_PRINCIPAL
        if self.kind == "pat":
            return f"token:{self.token_name}@{self.username}"
        return self.username or "unknown"

    @property
    def actor_id(self) -> str:
        """Stable id for published_by / decided_by / separation of duties."""
        return self.user_id or LEGACY_PRINCIPAL

    def public(self) -> dict[str, Any]:
        return {"kind": self.kind, "role": self.role, "user_id": self.user_id, "username": self.username,
                "display_name": self.display_name or (LEGACY_PRINCIPAL if self.kind == "legacy" else None),
                "token_name": self.token_name,
                # 6.5: what this principal may do in its CURRENT workspace (instance_admin only in "default")
                "capabilities": sorted(c for c in CAPABILITIES
                                       if c not in ("public", *HANDLER_VERIFIED) and principal_allows(self, c)),
                "workspace_id": self.workspace_id, "super_admin": self.super_admin}


def validate_user_email(value: Any) -> Optional[str]:
    """5.2: an approver's email (ASCII local@domain, no look-alike characters); "" clears it."""
    from agentos.integrations.approvals.models import EMAIL_RE
    from agentos.engine.flows.destinations import is_confusable

    if not isinstance(value, str):
        raise AccessError("email must be text")
    v = value.strip()
    if not v:
        return None
    if len(v) > 254 or not v.isascii() or not EMAIL_RE.fullmatch(v) or is_confusable(v, "email"):
        raise AccessError("email must be a plain ASCII address like name@company.com")
    return v.lower()


GROUP_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
MAX_GROUPS = 20


def validate_groups(value: Any) -> list[str]:
    """6.1 (O1): a user's groups, e.g. ["finance"]. Lowercase ASCII names; [] clears."""
    if not isinstance(value, list) or len(value) > MAX_GROUPS:
        raise AccessError(f"groups must be a list of at most {MAX_GROUPS} names")
    out: set[str] = set()
    for g in value:
        if not isinstance(g, str) or not GROUP_RE.fullmatch(g.strip().lower()):
            raise AccessError("each group must be 1-64 characters: a-z, 0-9, '.', '_' or '-'")
        out.add(g.strip().lower())
    return sorted(out)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def iso(ts: Optional[float]) -> Optional[str]:
    return None if ts is None else _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).isoformat()


def _clean_text(value: Any, field: str, max_len: int) -> str:
    if not isinstance(value, str):
        raise AccessError(f"{field} must be text")
    value = value.strip()
    if not value or len(value) > max_len or _CONTROL.search(value):
        raise AccessError(f"{field} must be 1-{max_len} printable characters")
    return value


class AccessService:
    def __init__(self, store: Any, secret_key: bytes, clock: Callable[[], float] = time.time) -> None:
        self.store = store
        self._clock = clock
        # 6.6a: bytes or a key handle (the "_system" data key); the CSRF key is derived on use
        self._secret_key = secret_key
        self._sem: Optional[asyncio.Semaphore] = None
        self._dummy_hash: Optional[str] = None
        self._legacy_cache: Optional[tuple[float, bool]] = None

    # ------------------------------------------------------------------ hashing

    def _semaphore(self) -> asyncio.Semaphore:
        if self._sem is None:
            self._sem = asyncio.Semaphore(HASH_CONCURRENCY)
        return self._sem

    async def _hash(self, password: str) -> str:
        async with self._semaphore():
            return await asyncio.to_thread(pw.hash_password, password)

    async def _verify(self, password: str, encoded: str) -> bool:
        async with self._semaphore():
            return await asyncio.to_thread(pw.verify_password, password, encoded)

    async def warm(self) -> None:
        """Make the dummy hash used for unknown users (call at startup so the first login is not slower)."""
        if self._dummy_hash is None:
            self._dummy_hash = await self._hash(secrets.token_urlsafe(16))

    # ------------------------------------------------------------------ users

    @staticmethod
    def public_user(u: dict[str, Any]) -> dict[str, Any]:
        return {"id": u["id"], "username": u["username"], "display_name": u.get("display_name") or u["username"],
                "role": u["role"], "disabled": bool(u.get("disabled")), "email": u.get("email") or None,
                "pending": bool(u.get("pending")),  # sign-up request waiting for an admin (no access)
                "groups": list(u.get("groups") or []),  # 6.1: two-person approval "different groups"
                "break_glass": bool(u.get("break_glass")),  # 6.4: password login while SSO is on (MFA always)
                "sso": (u.get("sso") or {}).get("provider"),  # 6.4: oidc / saml / scim, or None for local users
                "created_at": iso(u.get("created_ts")), "super_admin": bool(u.get("super_admin")),  # 6.5
                "updated_at": iso(u.get("updated_ts")), "password_changed_at": iso(u.get("password_changed_ts"))}

    async def list_users(self) -> list[dict[str, Any]]:
        return sorted(await self.store.users.list(), key=lambda u: u.get("username_lower", ""))

    async def user_count(self) -> int:
        return len(await self.store.users.list())

    async def get_user(self, user_id: str) -> Optional[dict[str, Any]]:
        return await self.store.users.get(user_id) if isinstance(user_id, str) and user_id else None

    async def find_user(self, username: Any) -> Optional[dict[str, Any]]:
        if not isinstance(username, str) or not username or len(username) > 128:
            return None
        claim = await self.store.usernames.get(username.strip().lower())
        return await self.get_user(claim["user_id"]) if claim else None

    async def has_enabled_admin(self, excluding: Optional[str] = None) -> bool:
        return any(u["role"] == "admin" and not u.get("disabled") and u["id"] != excluding
                   for u in await self.store.users.list())

    @staticmethod
    def validate_new_user(username: Any, display_name: Any, role: Any, password: Any) -> tuple[str, str]:
        """Checks a new user without side effects; returns (username, display name)."""
        uname = _clean_text(username, "Username", 64)
        if not USERNAME_RE.fullmatch(uname.lower()):
            raise AccessError("Username must be 3-64 characters: letters, digits, '.', '_' or '-'")
        if role not in ROLES:
            raise AccessError(f"Role must be one of: {', '.join(ROLES)}")
        dname = _clean_text(display_name, "Display name", 100) if display_name else uname
        try:
            pw.check_password_rules(password, uname)
        except pw.PasswordRuleError as e:
            raise AccessError(str(e)) from None
        return uname, dname

    @staticmethod
    def validate_token_request(name: Any, days: Any) -> None:
        _clean_text(name, "Token name", 64)
        if not isinstance(days, int) or isinstance(days, bool) or not (1 <= days <= TOKEN_MAX_DAYS):
            raise AccessError(f"Expiry must be 1-{TOKEN_MAX_DAYS} days")

    async def verify_user_password(self, user_id: str, password: Any) -> bool:
        u = await self.get_user(user_id)
        if u is None or not isinstance(password, str) or len(password) > pw.MAX_LENGTH:
            return False
        return await self._verify(password, u["password_hash"])

    async def create_user(self, username: Any, display_name: Any, role: Any, password: Any) -> dict[str, Any]:
        uname, dname = self.validate_new_user(username, display_name, role, password)
        lower = uname.lower()
        password_hash = await self._hash(password)
        uid = uuid.uuid4().hex
        if not await self.store.usernames.insert_if_absent({"id": lower, "user_id": uid}):
            raise Conflict("A user with this username already exists")
        now = self._clock()
        doc = {"id": uid, "username": uname, "username_lower": lower, "display_name": dname, "role": role,
               "disabled": False, "created_ts": now, "updated_ts": now, "password_hash": password_hash,
               "password_changed_ts": now}
        await self.store.users.put(doc)
        await self._put_member(DEFAULT_WORKSPACE, uid, role)  # 6.5: users are created into "default"
        return self.public_user(doc)

    # ------------------------------------------------------------------ access policy and self sign-up

    async def access_policy(self) -> dict[str, Any]:
        doc = await self.store.settings.get(ACCESS_POLICY_ID) or {}
        forced = admin_mfa_forced()
        return {"allow_signup": bool(doc.get("allow_signup")),
                "require_admin_mfa": forced or bool(doc.get("require_admin_mfa")),
                "require_admin_mfa_forced": forced}

    async def set_access_policy(self, *, allow_signup: Any = None, require_admin_mfa: Any = None,
                                dry_run: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
        """Returns (before, after). ``dry_run``: all checks, nothing saved (the route audits in between)."""
        before = await self.access_policy()
        doc = dict(await self.store.settings.get(ACCESS_POLICY_ID) or {"id": ACCESS_POLICY_ID})
        for name, value in (("allow_signup", allow_signup), ("require_admin_mfa", require_admin_mfa)):
            if value is None:
                continue
            if not isinstance(value, bool):
                raise AccessError(f"{name} must be true or false")
            doc[name] = value
        if before["require_admin_mfa_forced"] and require_admin_mfa is False:
            raise Conflict("AGENTOS_REQUIRE_ADMIN_MFA is set on the server, so admin MFA cannot be turned off here")
        doc["id"], doc["updated_ts"] = ACCESS_POLICY_ID, self._clock()
        after = {"allow_signup": bool(doc.get("allow_signup")),
                 "require_admin_mfa": before["require_admin_mfa_forced"] or bool(doc.get("require_admin_mfa")),
                 "require_admin_mfa_forced": before["require_admin_mfa_forced"]}
        if not dry_run:
            await self.store.settings.put(doc)
        return before, after

    async def pending_count(self) -> int:
        return sum(1 for u in await self.store.users.list() if u.get("pending"))

    async def create_pending_user(self, username: Any, display_name: Any, password: Any) -> dict[str, Any]:
        """A sign-up request: disabled, no workspace membership, so no access at all until an admin approves it.
        No email: the user's email is where approval links go (5.2), so only an admin sets it."""
        uname, dname = self.validate_new_user(username, display_name, "viewer", password)
        lower = uname.lower()
        password_hash = await self._hash(password)
        uid = uuid.uuid4().hex
        if not await self.store.usernames.insert_if_absent({"id": lower, "user_id": uid}):
            raise Conflict("This username is taken")
        now = self._clock()
        doc = {"id": uid, "username": uname, "username_lower": lower, "display_name": dname, "role": "viewer",
               "disabled": True, "pending": True, "created_ts": now, "updated_ts": now,
               "password_hash": password_hash, "password_changed_ts": now}
        await self.store.users.put(doc)
        return self.public_user(doc)

    async def _pending(self, user_id: str) -> dict[str, Any]:
        u = await self.get_user(user_id)
        if u is None:
            raise NotFound("User not found")
        if not u.get("pending"):
            raise Conflict("This account is not a sign-up request")
        return u

    async def approve_user(self, user_id: str, role: Any, *, dry_run: bool = False) -> dict[str, Any]:
        """The admin approves a sign-up request and picks its role; the user becomes a member of "default"."""
        u = await self._pending(user_id)
        if role not in ROLES:
            raise AccessError(f"Role must be one of: {', '.join(ROLES)}")
        new = {**u, "role": role, "disabled": False, "pending": False, "updated_ts": self._clock()}
        if not dry_run:
            await self.store.users.put(new)
            await self._put_member(DEFAULT_WORKSPACE, user_id, role)
        return self.public_user(new)

    async def reject_user(self, user_id: str, *, dry_run: bool = False) -> dict[str, Any]:
        """The admin rejects a sign-up request: the account and its username claim are removed."""
        u = await self._pending(user_id)
        if not dry_run:
            await self.store.users.delete(user_id)
            claim = await self.store.usernames.get(u["username_lower"])
            if claim and claim.get("user_id") == user_id:
                await self.store.usernames.delete(u["username_lower"])
        return self.public_user(u)

    async def create_external_user(self, username: str, display_name: str, role: str, *, email: Optional[str],
                                   sso: dict[str, Any]) -> dict[str, Any]:
        """6.4: a user created by SSO (just-in-time) or SCIM. No usable password ("!" never verifies)."""
        uname = _clean_text(username, "Username", 64)
        if not USERNAME_RE.fullmatch(uname.lower()):
            raise AccessError("Username must be 3-64 characters: letters, digits, '.', '_' or '-'")
        if role not in ROLES:
            raise AccessError(f"Role must be one of: {', '.join(ROLES)}")
        dname = _clean_text(display_name or uname, "Display name", 100)
        mail = None
        if email:
            try:
                mail = validate_user_email(email)
            except AccessError:
                mail = None
        uid = uuid.uuid4().hex
        if not await self.store.usernames.insert_if_absent({"id": uname.lower(), "user_id": uid}):
            raise Conflict("A user with this username already exists")
        now = self._clock()
        doc = {"id": uid, "username": uname, "username_lower": uname.lower(), "display_name": dname, "role": role,
               "disabled": False, "created_ts": now, "updated_ts": now, "password_hash": "!", "password_changed_ts": None,
               "email": mail, "sso": {k: v for k, v in sso.items() if k in ("provider", "issuer", "idp")}}
        await self.store.users.put(doc)
        await self._put_member(DEFAULT_WORKSPACE, uid, role)  # 6.5: IdP roles apply to "default" (owner decision)
        return doc

    async def find_user_by_email(self, email: Any) -> Optional[dict[str, Any]]:
        """6.4: the user whose admin-set email equals ``email`` (case-insensitive); None when none or ambiguous."""
        if not isinstance(email, str) or not email or len(email) > 254:
            return None
        want = email.strip().lower()
        found = [u for u in await self.store.users.list() if (u.get("email") or "").lower() == want]
        return found[0] if len(found) == 1 else None

    async def set_role_from_idp(self, user_id: str, role: str) -> dict[str, Any]:
        """6.4: role recomputed from IdP groups. Never removes the last enabled admin (the role then stays)."""
        try:
            await self.update_user(user_id, role=role)
        except Conflict:
            pass
        return await self.get_user(user_id) or {}

    async def update_user(self, user_id: str, *, display_name: Any = None, role: Any = None,
                          disabled: Any = None, email: Any = None, groups: Any = None, break_glass: Any = None,
                          dry_run: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
        """Returns (before, after) public views. Refuses to remove the last enabled admin. ``dry_run``: all checks,
        nothing saved (the route audits between the check and the change)."""
        u = await self.get_user(user_id)
        if u is None:
            raise NotFound("User not found")
        new = dict(u)
        if display_name is not None:
            new["display_name"] = _clean_text(display_name, "Display name", 100)
        if role is not None:
            if role not in ROLES:
                raise AccessError(f"Role must be one of: {', '.join(ROLES)}")
            new["role"] = role
        if disabled is not None:
            if not isinstance(disabled, bool):
                raise AccessError("disabled must be true or false")
            if u.get("pending") and not disabled:
                raise Conflict("This is a sign-up request: approve or reject it instead")
            new["disabled"] = disabled
        if email is not None:  # 5.2: approval email recipient address (admin-set; "" clears it; not verified)
            new["email"] = validate_user_email(email)
        if groups is not None:  # 6.1: admin-set (the users route is admin-only and audits the change)
            new["groups"] = validate_groups(groups)
        if break_glass is not None:  # 6.4: admin-set only (the users route is admin-only and audits it)
            if not isinstance(break_glass, bool):
                raise AccessError("break_glass must be true or false")
            new["break_glass"] = break_glass
        was_admin = u["role"] == "admin" and not u.get("disabled")
        still_admin = new["role"] == "admin" and not new.get("disabled")
        if was_admin and not still_admin and not await self.has_enabled_admin(excluding=user_id):
            raise Conflict("At least one enabled admin is required")
        new["updated_ts"] = self._clock()
        if dry_run:
            return self.public_user(u), self.public_user(new)
        await self.store.users.put(new)
        if new["role"] != u["role"] and await self.membership(DEFAULT_WORKSPACE, user_id) is not None:
            await self._put_member(DEFAULT_WORKSPACE, user_id, new["role"])  # 6.5: keep the mirror current
        if new.get("disabled") and not u.get("disabled"):
            await self.revoke_user_sessions(user_id)
            await self.revoke_user_tokens(user_id)
        return self.public_user(u), self.public_user(new)

    async def set_password(self, user_id: str, new_password: Any, *, current_password: Any = None,
                           keep_session_hash: Optional[str] = None, require_current: bool = False) -> int:
        """Change (``require_current``: the user's own change) or reset (admin) a password. Revokes every session
        of the user except ``keep_session_hash``. Returns the number of sessions revoked."""
        u = await self.get_user(user_id)
        if u is None:
            raise NotFound("User not found")
        if require_current and not (isinstance(current_password, str)
                                    and await self._verify(current_password, u["password_hash"])):
            raise AccessError("Current password is not correct")
        try:
            pw.check_password_rules(new_password, u["username"])
        except pw.PasswordRuleError as e:
            raise AccessError(str(e)) from None
        new_hash = await self._hash(new_password)
        now = self._clock()
        await self.store.users.put({**u, "password_hash": new_hash, "password_changed_ts": now, "updated_ts": now})
        return await self.revoke_user_sessions(user_id, except_hash=keep_session_hash)

    async def check_login(self, username: Any, password: Any) -> Optional[dict[str, Any]]:
        """The user for a correct username + password, else None. Same cost for every failure (no enumeration)."""
        u = await self.find_user(username)
        if not isinstance(password, str) or len(password) > pw.MAX_LENGTH:
            password = ""
        if u is not None and u.get("pending") and str(u.get("password_hash", "")).startswith("scrypt$"):
            # a sign-up request: one scrypt like every other attempt; only the right password learns it is pending
            if await self._verify(password, u["password_hash"]):
                raise PendingApproval()
            return None
        if u is None or u.get("disabled") or not str(u.get("password_hash", "")).startswith("scrypt$"):
            # 6.4: an SSO / SCIM user without a password costs the same scrypt as an unknown user (no enumeration)
            await self.warm()
            await self._verify(password, self._dummy_hash or "")
            return None
        return u if await self._verify(password, u["password_hash"]) else None

    # ------------------------------------------------------------------ 6.5 workspace memberships
    # Role in "default" = user["role"] (authoritative: the 3.4 last-admin guard and 6.4 IdP role mapping act on it); the
    # "default" membership record says the user is a member and mirrors that role. Every other workspace: the
    # membership record's role. No record: not a member (no access at all in that workspace).

    @staticmethod
    def _mid(workspace_id: str, user_id: str) -> str:
        return f"{workspace_id}:{user_id}"

    async def _put_member(self, workspace_id: str, user_id: str, role: str, by: Optional[str] = None) -> dict[str, Any]:
        old = await self.store.members.get(self._mid(workspace_id, user_id))
        doc = {"id": self._mid(workspace_id, user_id), "workspace_id": workspace_id, "user_id": user_id, "role": role,
               "added_ts": (old or {}).get("added_ts") or self._clock(), "added_by": (old or {}).get("added_by") or by}
        await self.store.members.put(doc)
        return doc

    async def membership(self, workspace_id: str, user_id: str) -> Optional[dict[str, Any]]:
        if not workspace_id or not user_id:
            return None
        return await self.store.members.get(self._mid(workspace_id, user_id))

    async def role_in(self, user: dict[str, Any], workspace_id: Optional[str]) -> Optional[str]:
        """The user's role in ``workspace_id``; None when not a member (or disabled)."""
        if not workspace_id or user.get("disabled"):
            return None
        m = await self.membership(workspace_id, user["id"])
        if m is None:
            return None
        role = user["role"] if workspace_id == DEFAULT_WORKSPACE else m.get("role")
        return role if role in ROLES else None

    async def memberships_of(self, user_id: str) -> list[dict[str, Any]]:
        out = [m for m in await self.store.members.list() if m.get("user_id") == user_id]
        u = await self.get_user(user_id)
        for m in out:
            if m["workspace_id"] == DEFAULT_WORKSPACE and u is not None:
                m["role"] = u["role"]
        return sorted(out, key=lambda m: (m["workspace_id"] != DEFAULT_WORKSPACE, m["workspace_id"]))

    async def members_of(self, workspace_id: str) -> list[dict[str, Any]]:
        """Members of one workspace with their public user view (never users of other workspaces)."""
        out = []
        for m in await self.store.members.list():
            if m.get("workspace_id") != workspace_id:
                continue
            u = await self.get_user(m["user_id"])
            if u is None:
                continue
            role = u["role"] if workspace_id == DEFAULT_WORKSPACE else m["role"]
            out.append({"user_id": u["id"], "username": u["username"],
                        "display_name": u.get("display_name") or u["username"], "role": role,
                        "disabled": bool(u.get("disabled")), "added_at": iso(m.get("added_ts"))})
        return sorted(out, key=lambda x: x["username"].lower())

    async def _admins_in(self, workspace_id: str, excluding: Optional[str] = None) -> int:
        return sum(1 for m in await self.members_of(workspace_id)
                   if m["role"] == "admin" and not m["disabled"] and m["user_id"] != excluding)

    async def find_member_candidate(self, ident: Any) -> Optional[dict[str, Any]]:
        """A user by EXACT username or email (owner decision: no instance-wide listing for workspace admins)."""
        if not isinstance(ident, str) or not ident.strip():
            return None
        u = await self.find_user(ident.strip())
        if u is None and "@" in ident:
            u = await self.find_user_by_email(ident.strip())
        return u if u is not None and not u.get("disabled") else None

    async def set_member(self, workspace_id: str, user_id: str, role: Any, by: Optional[str] = None) -> dict[str, Any]:
        """Add a member or change their role (refuses to leave a workspace without an enabled admin)."""
        if role not in ROLES:
            raise AccessError(f"Role must be one of: {', '.join(ROLES)}")
        u = await self.get_user(user_id)
        if u is None or u.get("disabled"):
            raise NotFound("User not found")
        if workspace_id == DEFAULT_WORKSPACE:
            await self.update_user(user_id, role=role)  # authoritative role + last enabled admin guard
            return await self._put_member(workspace_id, user_id, role, by)
        old = await self.membership(workspace_id, user_id)
        if old is not None and old.get("role") == "admin" and role != "admin" \
                and await self._admins_in(workspace_id, excluding=user_id) == 0:
            raise Conflict("At least one enabled admin is required in this workspace")
        return await self._put_member(workspace_id, user_id, role, by)

    async def remove_member(self, workspace_id: str, user_id: str) -> bool:
        m = await self.membership(workspace_id, user_id)
        if m is None:
            return False
        u = await self.get_user(user_id)
        role = (u or {}).get("role") if workspace_id == DEFAULT_WORKSPACE else m.get("role")
        if role == "admin" and await self._admins_in(workspace_id, excluding=user_id) == 0:
            raise Conflict("At least one enabled admin is required in this workspace")
        removed = await self.store.members.delete(self._mid(workspace_id, user_id))
        # sessions sitting in that workspace fall back on their next request; tokens bound to it stop working
        for t in await self.store.tokens.list():
            if t.get("user_id") == user_id and (t.get("workspace_id") or DEFAULT_WORKSPACE) == workspace_id \
                    and t.get("revoked_ts") is None:
                await self.store.tokens.put({**t, "revoked_ts": self._clock()})
        return removed

    async def ensure_default_memberships(self) -> int:
        """Migration (owner decision 2026-12-10): every existing user becomes an explicit member of "default" with
        their current role. Idempotent; returns how many memberships were created."""
        n = 0
        for u in await self.store.users.list():
            if u.get("pending"):  # a sign-up request is nobody's member until an admin approves it
                continue
            if await self.membership(DEFAULT_WORKSPACE, u["id"]) is None:
                await self._put_member(DEFAULT_WORKSPACE, u["id"], u["role"], "migration:006")
                n += 1
        return n

    async def ensure_super_admin(self) -> Optional[str]:
        """The instance has a super-admin: when none exists, the oldest enabled admin gets the flag (the first setup
        admin on a new install). Returns the user id flagged now, or None."""
        users = await self.store.users.list()
        if any(u.get("super_admin") for u in users):
            return None
        admins = sorted((u for u in users if u["role"] == "admin" and not u.get("disabled")),
                        key=lambda u: u.get("created_ts") or 0)
        if not admins:
            return None
        await self.store.users.put({**admins[0], "super_admin": True, "updated_ts": self._clock()})
        return admins[0]["id"]

    async def switch_workspace(self, session_hash: str, user_id: str, workspace_id: str) -> None:
        """Explicit switch of a session's current workspace (the caller checks the workspace is active)."""
        u = await self.get_user(user_id)
        if u is None or await self.role_in(u, workspace_id) is None:
            raise NotFound("Workspace not found")  # not a member and unknown look the same
        s = await self.store.sessions.get(session_hash)
        if s is None or s.get("user_id") != user_id:
            raise NotFound("Session not found")
        await self.store.sessions.put({**s, "workspace_id": workspace_id})

    # ------------------------------------------------------------------ sessions

    async def create_session(self, user: dict[str, Any], ip: str = "", user_agent: str = "") -> str:
        """New session for ``user``; returns the raw id (for the cookie only; never stored)."""
        raw = secrets.token_urlsafe(32)
        now = self._clock()
        await self.store.sessions.put({"id": sha256_hex(raw), "user_id": user["id"], "created_ts": now,
                                       "last_seen_ts": now, "ip": (ip or "")[:64],
                                       "user_agent": (user_agent or "")[:200]})
        await self._prune_sessions(now)
        return raw

    def _expired(self, s: dict[str, Any], now: float) -> bool:
        return now - s["created_ts"] > SESSION_ABSOLUTE_S or now - s["last_seen_ts"] > SESSION_IDLE_S

    async def _prune_sessions(self, now: float) -> None:
        for s in await self.store.sessions.list():
            if self._expired(s, now):
                await self.store.sessions.delete(s["id"])

    async def resolve_session(self, raw: Any) -> Optional[Principal]:
        if not isinstance(raw, str) or not raw or len(raw) > 128:
            return None
        h = sha256_hex(raw)
        s = await self.store.sessions.get(h)
        if s is None:
            return None
        now = self._clock()
        if self._expired(s, now):
            await self.store.sessions.delete(h)
            return None
        u = await self.get_user(s["user_id"])
        if u is None or u.get("disabled"):
            return None
        # 6.5: the session's current workspace; when the user is no longer a member there, their first membership
        # ("default" first). No membership at all: role None (only "self" routes: logout, profile, switch).
        ws = s.get("workspace_id") or DEFAULT_WORKSPACE
        role = await self.role_in(u, ws)
        if role is None:
            ws, role = None, None
            for m in await self.memberships_of(u["id"]):
                r = await self.role_in(u, m["workspace_id"])
                if r is not None:
                    ws, role = m["workspace_id"], r
                    break
        if ws != s.get("workspace_id") or now - s["last_seen_ts"] > TOUCH_EVERY_S:
            await self.store.sessions.put({**s, "last_seen_ts": now, "workspace_id": ws})
        return Principal("session", role, u["id"], u["username"], u.get("display_name"), session_hash=h,  # type: ignore[arg-type]
                         workspace_id=ws, super_admin=bool(u.get("super_admin")))

    async def revoke_session(self, session_hash: str) -> bool:
        return await self.store.sessions.delete(session_hash)

    async def revoke_user_sessions(self, user_id: str, except_hash: Optional[str] = None) -> int:
        n = 0
        for s in await self.store.sessions.list():
            if s["user_id"] == user_id and s["id"] != except_hash:
                n += int(await self.store.sessions.delete(s["id"]))
        return n

    def csrf_token(self, session_hash: str) -> str:
        from agentos.security.kms.manager import key_bytes

        csrf_key = hmac.new(key_bytes(self._secret_key), b"agentos-csrf-v1", hashlib.sha256).digest()
        return hmac.new(csrf_key, session_hash.encode("ascii"), hashlib.sha256).hexdigest()

    def check_csrf(self, session_hash: str, provided: Any) -> bool:
        return isinstance(provided, str) and hmac.compare_digest(self.csrf_token(session_hash), provided)

    # ------------------------------------------------------------------ API tokens

    def public_token(self, t: dict[str, Any]) -> dict[str, Any]:
        now = self._clock()
        return {"token_id": t["token_id"], "user_id": t["user_id"], "name": t["name"], "prefix": t["prefix"],
                "created_at": iso(t["created_ts"]), "expires_at": iso(t["expires_ts"]),
                "last_used_at": iso(t.get("last_used_ts")), "revoked_at": iso(t.get("revoked_ts")),
                "active": t.get("revoked_ts") is None and t["expires_ts"] > now,
                "workspace_id": t.get("workspace_id") or DEFAULT_WORKSPACE}

    async def create_token(self, user_id: str, name: Any, days: Any = TOKEN_DEFAULT_DAYS,
                           workspace_id: str = DEFAULT_WORKSPACE) -> tuple[str, dict[str, Any]]:
        """Returns (the token, shown once; its public view). 6.5: bound to ``workspace_id`` for its whole life (the
        caller passes the workspace the request acts in); the user must be a member there."""
        self.validate_token_request(name, days)
        tname = _clean_text(name, "Token name", 64)
        u = await self.get_user(user_id)
        if u is None or u.get("disabled"):
            raise NotFound("User not found")
        if await self.role_in(u, workspace_id) is None:
            raise AccessError("You are not a member of this workspace")
        raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
        h = sha256_hex(raw)
        now = self._clock()
        doc = {"id": h, "token_id": h[:16], "user_id": user_id, "name": tname, "prefix": raw[:len(TOKEN_PREFIX) + 4],
               "created_ts": now, "expires_ts": now + days * 86400, "last_used_ts": None, "revoked_ts": None,
               "workspace_id": workspace_id}
        await self.store.tokens.put(doc)
        return raw, self.public_token(doc)

    async def resolve_token(self, raw: Any) -> Optional[Principal]:
        if not isinstance(raw, str) or not raw.startswith(TOKEN_PREFIX) or len(raw) > 128:
            return None
        t = await self.store.tokens.get(sha256_hex(raw))
        now = self._clock()
        if t is None or t.get("revoked_ts") is not None or t["expires_ts"] <= now:
            return None
        u = await self.get_user(t["user_id"])
        if u is None or u.get("disabled"):
            return None
        # 6.5: a token acts only in its own workspace (tokens from before 6.5: "default"), with the owner's CURRENT
        # role there; not (or no longer) a member: the token does not authenticate. Never super-admin.
        ws = t.get("workspace_id") or DEFAULT_WORKSPACE
        role = await self.role_in(u, ws)
        if role is None:
            return None
        if now - (t.get("last_used_ts") or 0) > TOUCH_EVERY_S:
            await self.store.tokens.put({**t, "last_used_ts": now})
        return Principal("pat", role, u["id"], u["username"], u.get("display_name"), token_name=t["name"],
                         token_id=t["token_id"], workspace_id=ws)

    async def list_tokens(self, user_id: Optional[str] = None) -> list[dict[str, Any]]:
        docs = [t for t in await self.store.tokens.list() if user_id is None or t["user_id"] == user_id]
        return [self.public_token(t) for t in sorted(docs, key=lambda t: t["created_ts"])]

    async def revoke_token(self, token_id: str, user_id: Optional[str] = None) -> dict[str, Any]:
        """Revoke by public token id; with ``user_id`` only that user's token (own-token management)."""
        for t in await self.store.tokens.list():
            if t["token_id"] == token_id and (user_id is None or t["user_id"] == user_id):
                if t.get("revoked_ts") is None:
                    t = {**t, "revoked_ts": self._clock()}
                    await self.store.tokens.put(t)
                return self.public_token(t)
        raise NotFound("Token not found")

    async def revoke_user_tokens(self, user_id: str) -> int:
        n = 0
        for t in await self.store.tokens.list():
            if t["user_id"] == user_id and t.get("revoked_ts") is None:
                await self.store.tokens.put({**t, "revoked_ts": self._clock()})
                n += 1
        return n

    # ------------------------------------------------------------------ legacy token setting

    async def legacy_token_disabled(self, max_age_s: float = 5.0) -> bool:
        now = self._clock()
        if self._legacy_cache is not None and now - self._legacy_cache[0] < max_age_s:
            return self._legacy_cache[1]
        doc = await self.store.settings.get("legacy_token")
        value = bool(doc and doc.get("disabled"))
        self._legacy_cache = (now, value)
        return value

    async def set_legacy_token_disabled(self, disabled: bool) -> None:
        if disabled and not await self.has_enabled_admin():
            raise Conflict("Create an enabled admin user before disabling the legacy local token")
        await self.store.settings.put({"id": "legacy_token", "disabled": bool(disabled),
                                       "updated_ts": self._clock()})
        self._legacy_cache = (self._clock(), bool(disabled))
