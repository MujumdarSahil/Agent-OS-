"""6.4 SCIM 2.0 provisioning (RFC 7643/7644 subset: Users and Groups). Design: docs/evidence/6.4.md (T-55 .. T-57).

- Bearer tokens per IdP: ``aos_scim_`` + 256 random bits, shown once; only the SHA-256 is stored; admin-revocable.
- SCIM manages ONLY the users it created (``sso.provider == "scim"``). Local users, break-glass users and SSO users
  created at login are invisible to SCIM (404) and can never be changed, disabled or deleted through it.
- SCIM can never set a role, the break-glass flag or a password: ``roles``, ``entitlements``, ``password`` and
  ``groups`` in a User body are ignored. The role comes ONLY from the admin's group rules (``map_role``) applied to
  the SCIM groups the user is a member of; no rule and no default role -> the user stays disabled (fail closed).
- Deprovisioning (``active: false``, ``DELETE``) disables the user through ``AccessService.update_user``, which revokes
  every session and API token of the user in the same call: access ends with that one request (T-56). A deleted SCIM
  user is kept (audit trail) but hidden from SCIM.
- The last enabled admin is never disabled or demoted (409), as everywhere else in AgentOS.

No FastAPI or Mongo imports; the server routes call this module.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
import uuid
from typing import Any, Callable, Optional

from agentos.security.access.permissions import ROLES
from agentos.security.access.sso.config import map_role

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
TOKEN_PREFIX = "aos_scim_"
MAX_TOKENS = 10
MAX_PAGE = 200
MAX_MEMBERS = 5000
MAX_GROUPS = 1000
_FILTER_RE = re.compile(r'^\s*([A-Za-z][A-Za-z0-9.]*)\s+eq\s+"((?:[^"\\]|\\.){0,512})"\s*$', re.IGNORECASE)
_MEMBER_PATH_RE = re.compile(r'^members\[\s*value\s+eq\s+"([^"]{1,128})"\s*\]$', re.IGNORECASE)
_EMAIL_PATH_RE = re.compile(r'^emails(\[[^\]]{0,128}\])?(\.value)?$', re.IGNORECASE)


class SCIMError(Exception):
    def __init__(self, status: int, detail: str, scim_type: Optional[str] = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.scim_type = scim_type

    def body(self) -> dict[str, Any]:
        out: dict[str, Any] = {"schemas": [ERROR_SCHEMA], "status": str(self.status), "detail": self.detail}
        if self.scim_type:
            out["scimType"] = self.scim_type
        return out


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _iso(ts: Optional[float]) -> Optional[str]:
    if not ts:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _text(v: Any, field: str, max_len: int = 256, *, required: bool = False) -> Optional[str]:
    if v is None or v == "":
        if required:
            raise SCIMError(400, f"{field} is required", "invalidValue")
        return None
    if not isinstance(v, str) or len(v) > max_len or any(ord(c) < 32 for c in v):
        raise SCIMError(400, f"{field} must be text of at most {max_len} characters", "invalidValue")
    return v.strip()


def _bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):  # Entra ID sends "False"
        return v.strip().lower() == "true"
    raise SCIMError(400, "active must be true or false", "invalidValue")


def parse_filter(flt: Any, allowed: tuple[str, ...]) -> Optional[tuple[str, str]]:
    if flt in (None, ""):
        return None
    m = _FILTER_RE.match(flt) if isinstance(flt, str) and len(flt) <= 600 else None
    if not m or m.group(1) not in allowed:
        raise SCIMError(400, f"Only 'eq' filters on {', '.join(allowed)} are supported", "invalidFilter")
    return m.group(1), m.group(2).replace('\\"', '"').replace("\\\\", "\\")


def page(items: list[dict[str, Any]], start_index: Any, count: Any) -> dict[str, Any]:
    try:
        start = max(1, int(start_index)) if start_index not in (None, "") else 1
        cnt = min(MAX_PAGE, max(0, int(count))) if count not in (None, "") else MAX_PAGE
    except (TypeError, ValueError):
        raise SCIMError(400, "startIndex and count must be integers", "invalidValue") from None
    chunk = items[start - 1:start - 1 + cnt]
    return {"schemas": [LIST_SCHEMA], "totalResults": len(items), "startIndex": start, "itemsPerPage": len(chunk),
            "Resources": chunk}


# ---------------------------------------------------------------------------------------------- tokens


class SCIMTokens:
    def __init__(self, docs: Any, clock: Callable[[], float] = time.time) -> None:
        self.docs = docs
        self._clock = clock

    @staticmethod
    def public(d: dict[str, Any]) -> dict[str, Any]:
        return {"id": d["id"], "name": d["name"], "created_at": _iso(d.get("created_ts")),
                "created_by": d.get("created_by"), "last_used_at": _iso(d.get("last_used_ts")),
                "revoked": bool(d.get("revoked_ts"))}

    async def list(self) -> list[dict[str, Any]]:
        return sorted(await self.docs.list(), key=lambda d: d.get("created_ts", 0))

    async def create(self, name: Any, actor: str) -> tuple[str, dict[str, Any]]:
        nm = _text(name, "name", 64, required=True)
        active = [d for d in await self.docs.list() if not d.get("revoked_ts")]
        if len(active) >= MAX_TOKENS:
            raise SCIMError(409, f"At most {MAX_TOKENS} active SCIM tokens; revoke one first")
        raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
        doc = {"id": uuid.uuid4().hex, "name": nm, "hash": _sha(raw), "created_ts": self._clock(),
               "created_by": actor, "last_used_ts": None, "revoked_ts": None}
        await self.docs.put(doc)
        return raw, doc

    async def revoke(self, token_id: str) -> Optional[dict[str, Any]]:
        d = await self.docs.get(token_id) if isinstance(token_id, str) else None
        if d is None:
            return None
        if not d.get("revoked_ts"):
            d = {**d, "revoked_ts": self._clock()}
            await self.docs.put(d)
        return d

    async def verify(self, raw: Any) -> Optional[dict[str, Any]]:
        if not isinstance(raw, str) or not raw.startswith(TOKEN_PREFIX) or len(raw) > 128:
            return None
        h = _sha(raw)
        hit = None
        for d in await self.docs.list():
            if hmac.compare_digest(d.get("hash", ""), h) and not d.get("revoked_ts"):
                hit = d
        if hit is not None and self._clock() - (hit.get("last_used_ts") or 0) > 60:
            await self.docs.put({**hit, "last_used_ts": self._clock()})
        return hit


# ---------------------------------------------------------------------------------------------- provisioning


class SCIMService:
    """``config`` returns the current SSO config (role rules, default role)."""

    def __init__(self, access: Any, accounts: Any, groups: Any, config: Callable[[], Any],
                 clock: Callable[[], float] = time.time) -> None:
        self.access = access        # AccessService
        self.accounts = accounts    # SSOAccounts (unique usernames, identity unlink)
        self.groups = groups        # FileDocs / MongoDocs of SCIM groups
        self._config = config
        self._clock = clock
        self.events: list[dict[str, Any]] = []  # role / enabled changes made by this instance, for the audit log

    # ------------------------------------------------------------------ users: helpers

    @staticmethod
    def managed(u: Optional[dict[str, Any]]) -> bool:
        return bool(u) and (u.get("sso") or {}).get("provider") == "scim" and not u.get("break_glass") \
            and not (u.get("scim") or {}).get("deleted")

    async def _user(self, user_id: Any) -> dict[str, Any]:
        u = await self.access.get_user(user_id) if isinstance(user_id, str) and len(user_id) <= 64 else None
        if not self.managed(u):
            raise SCIMError(404, "User not found")
        return u

    async def _managed_users(self) -> list[dict[str, Any]]:
        return [u for u in await self.access.list_users() if self.managed(u)]

    async def _groups_of(self, user_id: str) -> list[dict[str, Any]]:
        return [g for g in await self.groups.list() if user_id in (g.get("members") or [])]

    async def user_resource(self, u: dict[str, Any]) -> dict[str, Any]:
        s = u.get("scim") or {}
        out: dict[str, Any] = {
            "schemas": [USER_SCHEMA], "id": u["id"], "userName": s.get("user_name") or u["username"],
            "displayName": u.get("display_name") or u["username"],
            "name": {"formatted": u.get("display_name") or u["username"]},
            "active": bool(s.get("active", True)),
            "groups": [{"value": g["id"], "display": g.get("displayName")} for g in await self._groups_of(u["id"])],
            "meta": {"resourceType": "User", "created": _iso(u.get("created_ts")),
                     "lastModified": _iso(u.get("updated_ts")), "location": f"Users/{u['id']}"},
        }
        if s.get("external_id"):
            out["externalId"] = s["external_id"]
        if u.get("email"):
            out["emails"] = [{"value": u["email"], "primary": True, "type": "work"}]
        return out

    @staticmethod
    def _primary_email(emails: Any) -> Optional[str]:
        if emails is None:
            return None
        if not isinstance(emails, list):
            raise SCIMError(400, "emails must be a list", "invalidValue")
        vals = [e for e in emails if isinstance(e, dict) and isinstance(e.get("value"), str)]
        primary = [e for e in vals if e.get("primary") is True] or vals
        return primary[0]["value"][:254] if primary else None

    @staticmethod
    def _display(body: dict[str, Any]) -> Optional[str]:
        dn = body.get("displayName")
        name = body.get("name") if isinstance(body.get("name"), dict) else {}
        if not dn:
            dn = name.get("formatted") or " ".join(x for x in (name.get("givenName"), name.get("familyName"))
                                                   if isinstance(x, str) and x)
        return _text(dn or None, "displayName", 100)

    async def _username_taken(self, user_name: str, except_id: Optional[str] = None) -> bool:
        low = user_name.lower()
        return any((u.get("scim") or {}).get("user_name", "").lower() == low and u["id"] != except_id
                   for u in await self._managed_users())

    async def _save_scim(self, user_id: str, **fields: Any) -> dict[str, Any]:
        u = await self.access.get_user(user_id)
        u = {**u, "scim": {**(u.get("scim") or {}), **fields}, "updated_ts": self._clock()}
        await self.access.store.users.put(u)
        return u

    async def apply_role_and_state(self, user_id: str) -> dict[str, Any]:
        """Recompute role (group rules) and enabled state; disabling revokes sessions and tokens at once."""
        from agentos.security.access.service import Conflict

        u = await self.access.get_user(user_id)
        s = u.get("scim") or {}
        names = [g.get("displayName") for g in await self._groups_of(user_id)]
        role = map_role(await self._config(), names)
        blocked = role is None
        if s.get("role_blocked") != blocked:
            u = await self._save_scim(user_id, role_blocked=blocked)
        disabled = bool(s.get("deleted")) or not s.get("active", True) or blocked
        try:
            if role is not None and role != u["role"] and not u.get("break_glass"):
                await self.access.update_user(user_id, role=role)
                self.events.append({"action": "user.role_change", "user_id": user_id,
                                    "details": {"from": u["role"], "to": role, "via": "scim"}})
            if disabled != bool(u.get("disabled")):
                await self.access.update_user(user_id, disabled=disabled)
                why = "deleted" if s.get("deleted") else "inactive" if not s.get("active", True) else \
                    "no_role_mapping" if blocked else None
                self.events.append({"action": "user.disable" if disabled else "user.enable", "user_id": user_id,
                                    "details": {"via": "scim", "reason": why,
                                                "sessions_and_tokens_revoked": disabled}})
        except Conflict as e:
            raise SCIMError(409, str(e), "mutability") from None
        return await self.access.get_user(user_id)

    # ------------------------------------------------------------------ users: operations

    async def list_users(self, flt: Any, start_index: Any, count: Any) -> dict[str, Any]:
        f = parse_filter(flt, ("userName", "externalId", "id"))
        users = sorted(await self._managed_users(), key=lambda u: u.get("created_ts", 0))
        if f:
            attr, val = f

            def s(u: dict[str, Any]) -> dict[str, Any]:
                return u.get("scim") or {}

            if attr == "userName":
                users = [u for u in users if (s(u).get("user_name") or "").lower() == val.lower()]
            elif attr == "externalId":
                users = [u for u in users if s(u).get("external_id") == val]
            else:
                users = [u for u in users if u["id"] == val]
        return page([await self.user_resource(u) for u in users], start_index, count)

    async def get_user(self, user_id: str) -> dict[str, Any]:
        return await self.user_resource(await self._user(user_id))

    async def create_user(self, body: Any) -> dict[str, Any]:
        from agentos.security.access.service import AccessError, Conflict

        if not isinstance(body, dict):
            raise SCIMError(400, "Body must be a SCIM User", "invalidSyntax")
        user_name = _text(body.get("userName"), "userName", 254, required=True)
        if await self._username_taken(user_name):
            raise SCIMError(409, "A user with this userName exists", "uniqueness")
        external_id = _text(body.get("externalId"), "externalId", 256)
        active = _bool(body["active"]) if "active" in body else True
        email = self._primary_email(body.get("emails"))
        display = self._display(body) or user_name
        username = await self.accounts._unique_username(user_name, email, display)
        try:
            u = await self.access.create_external_user(username, display, ROLES[0], email=email,
                                                       sso={"provider": "scim"})
        except (AccessError, Conflict) as e:
            raise SCIMError(400, str(e), "invalidValue") from None
        # Stored disabled first: it is enabled only once the role rules give it a role (fail closed).
        await self.access.store.users.put({**u, "disabled": True, "scim": {
            "user_name": user_name, "external_id": external_id, "active": active, "role_blocked": True}})
        u = await self.apply_role_and_state(u["id"])
        return await self.user_resource(u)

    async def replace_user(self, user_id: str, body: Any) -> dict[str, Any]:
        u = await self._user(user_id)
        if not isinstance(body, dict):
            raise SCIMError(400, "Body must be a SCIM User", "invalidSyntax")
        await self._set_fields(u, {"userName": body.get("userName"), "externalId": body.get("externalId"),
                                   "active": body.get("active", True), "emails": body.get("emails"),
                                   "displayName": self._display(body)}, replace=True)
        return await self.user_resource(await self.apply_role_and_state(user_id))

    async def _set_fields(self, u: dict[str, Any], f: dict[str, Any], *, replace: bool = False) -> None:
        from agentos.security.access.service import AccessError

        scim: dict[str, Any] = {}
        if "userName" in f:
            un = _text(f["userName"], "userName", 254, required=True)
            if await self._username_taken(un, except_id=u["id"]):
                raise SCIMError(409, "A user with this userName exists", "uniqueness")
            scim["user_name"] = un
        if "externalId" in f:
            scim["external_id"] = _text(f["externalId"], "externalId", 256)
        if "active" in f:
            scim["active"] = _bool(f["active"])
        email_set = "emails" in f and (f["emails"] is not None or replace)
        email = self._primary_email(f["emails"]) if email_set else None
        display = _text(f.get("displayName"), "displayName", 100) if f.get("displayName") else None
        if scim:
            await self._save_scim(u["id"], **scim)
        try:
            if display:
                await self.access.update_user(u["id"], display_name=display)
            if email_set:
                await self.access.update_user(u["id"], email=email or "")
        except AccessError as e:
            raise SCIMError(400, str(e), "invalidValue") from None

    async def patch_user(self, user_id: str, body: Any) -> dict[str, Any]:
        u = await self._user(user_id)
        fields: dict[str, Any] = {}
        for op, path, value in _patch_ops(body):
            if op == "remove":
                if path == "externalId":
                    fields["externalId"] = None
                continue  # removing anything else is ignored (never the role: SCIM cannot hold one)
            if path is None:
                if not isinstance(value, dict):
                    raise SCIMError(400, "A patch without path needs an object value", "invalidValue")
                items = list(value.items())
            else:
                items = [(path, value)]
            for k, v in items:
                key = k.rsplit(":", 1)[-1] if k.startswith("urn:") else k
                if key in ("active", "userName", "externalId", "displayName"):
                    fields[key] = v
                elif key == "name" and isinstance(v, dict):
                    fields["displayName"] = self._display({"name": v})
                elif key == "name.formatted":
                    fields["displayName"] = v
                elif _EMAIL_PATH_RE.match(key):
                    fields["emails"] = v if isinstance(v, list) else [{"value": v, "primary": True}]
                # roles, entitlements, password, groups, x509Certificates and unknown attributes: ignored (T-57)
        await self._set_fields(u, fields)
        return await self.user_resource(await self.apply_role_and_state(user_id))

    async def delete_user(self, user_id: str) -> dict[str, Any]:
        await self._user(user_id)
        groups = await self._groups_of(user_id)
        await self._save_scim(user_id, active=False, deleted=True)
        try:
            u = await self.apply_role_and_state(user_id)
        except SCIMError:
            await self._save_scim(user_id, active=True, deleted=False)  # last admin: nothing changed
            raise
        for g in groups:
            await self.groups.put({**g, "members": [m for m in g["members"] if m != user_id],
                                   "updated_ts": self._clock()})
        await self.accounts.unlink_user(user_id)
        return u

    # ------------------------------------------------------------------ groups

    async def group_resource(self, g: dict[str, Any]) -> dict[str, Any]:
        members = []
        for uid in g.get("members") or []:
            u = await self.access.get_user(uid)
            if self.managed(u):
                members.append({"value": uid, "display": (u.get("scim") or {}).get("user_name") or u["username"]})
        out = {"schemas": [GROUP_SCHEMA], "id": g["id"], "displayName": g["displayName"], "members": members,
               "meta": {"resourceType": "Group", "created": _iso(g.get("created_ts")),
                        "lastModified": _iso(g.get("updated_ts")), "location": f"Groups/{g['id']}"}}
        if g.get("externalId"):
            out["externalId"] = g["externalId"]
        return out

    async def _group(self, group_id: Any) -> dict[str, Any]:
        g = await self.groups.get(group_id) if isinstance(group_id, str) and len(group_id) <= 64 else None
        if g is None:
            raise SCIMError(404, "Group not found")
        return g

    async def _members(self, value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list) or len(value) > MAX_MEMBERS:
            raise SCIMError(400, "members must be a list", "invalidValue")
        out: list[str] = []
        for m in value:
            uid = m.get("value") if isinstance(m, dict) else None
            if not self.managed(await self.access.get_user(uid) if isinstance(uid, str) else None):
                raise SCIMError(400, "members must be users provisioned by SCIM", "invalidValue")
            if uid not in out:
                out.append(uid)
        return out

    async def _recompute(self, user_ids: set[str]) -> None:
        for uid in sorted(user_ids):
            if self.managed(await self.access.get_user(uid)):
                await self.apply_role_and_state(uid)

    async def list_groups(self, flt: Any, start_index: Any, count: Any) -> dict[str, Any]:
        f = parse_filter(flt, ("displayName", "externalId", "id"))
        groups = sorted(await self.groups.list(), key=lambda g: g.get("created_ts", 0))
        if f:
            attr, val = f
            groups = [g for g in groups if g.get(attr) == val]
        return page([await self.group_resource(g) for g in groups], start_index, count)

    async def get_group(self, group_id: str) -> dict[str, Any]:
        return await self.group_resource(await self._group(group_id))

    async def create_group(self, body: Any) -> dict[str, Any]:
        if not isinstance(body, dict):
            raise SCIMError(400, "Body must be a SCIM Group", "invalidSyntax")
        name = _text(body.get("displayName"), "displayName", 256, required=True)
        all_groups = await self.groups.list()
        if len(all_groups) >= MAX_GROUPS:
            raise SCIMError(409, f"At most {MAX_GROUPS} SCIM groups")
        if any(g["displayName"] == name for g in all_groups):
            raise SCIMError(409, "A group with this displayName exists", "uniqueness")
        members = await self._members(body.get("members"))
        now = self._clock()
        g = {"id": uuid.uuid4().hex, "displayName": name, "externalId": _text(body.get("externalId"), "externalId"),
             "members": members, "created_ts": now, "updated_ts": now}
        await self.groups.put(g)
        await self._recompute(set(members))
        return await self.group_resource(g)

    async def _save_group(self, g: dict[str, Any], before: list[str]) -> dict[str, Any]:
        g = {**g, "updated_ts": self._clock()}
        await self.groups.put(g)
        await self._recompute(set(before) | set(g["members"]))  # a rename can change the role of every member
        return await self.group_resource(g)

    async def replace_group(self, group_id: str, body: Any) -> dict[str, Any]:
        g = await self._group(group_id)
        if not isinstance(body, dict):
            raise SCIMError(400, "Body must be a SCIM Group", "invalidSyntax")
        name = _text(body.get("displayName"), "displayName", 256, required=True)
        if any(o["displayName"] == name and o["id"] != group_id for o in await self.groups.list()):
            raise SCIMError(409, "A group with this displayName exists", "uniqueness")
        before = list(g.get("members") or [])
        members = await self._members(body.get("members"))
        return await self._save_group({**g, "displayName": name, "members": members,
                                       "externalId": _text(body.get("externalId"), "externalId")}, before)

    async def patch_group(self, group_id: str, body: Any) -> dict[str, Any]:
        g = await self._group(group_id)
        before = list(g.get("members") or [])
        members = list(before)
        name = g["displayName"]
        for op, path, value in _patch_ops(body):
            mp = _MEMBER_PATH_RE.match(path or "")
            obj = value if path is None and isinstance(value, dict) else {}
            if path == "members" or "members" in obj:
                vals = value if path == "members" else obj["members"]
                if op == "remove":
                    drop = {m.get("value") for m in vals or [] if isinstance(m, dict)}
                    members = [m for m in members if m not in drop] if vals else []
                elif op == "add":
                    members += [m for m in await self._members(vals) if m not in members]
                else:
                    members = await self._members(vals)
            elif mp and op == "remove":
                members = [m for m in members if m != mp.group(1)]
            if op in ("replace", "add") and (path == "displayName" or "displayName" in obj):
                name = _text(value if path else obj["displayName"], "displayName", 256, required=True)
        if len(members) > MAX_MEMBERS:
            raise SCIMError(400, "Too many members", "invalidValue")
        if name != g["displayName"] and any(o["displayName"] == name for o in await self.groups.list()):
            raise SCIMError(409, "A group with this displayName exists", "uniqueness")
        return await self._save_group({**g, "displayName": name, "members": members}, before)

    async def delete_group(self, group_id: str) -> None:
        g = await self._group(group_id)
        await self.groups.delete(group_id)
        await self._recompute(set(g.get("members") or []))


def _patch_ops(body: Any) -> list[tuple[str, Optional[str], Any]]:
    if not isinstance(body, dict) or PATCH_SCHEMA not in (body.get("schemas") or []):
        raise SCIMError(400, "Body must be a SCIM PatchOp", "invalidSyntax")
    ops = body.get("Operations")
    if not isinstance(ops, list) or not ops or len(ops) > 100:
        raise SCIMError(400, "Operations must be a list of 1-100 operations", "invalidSyntax")
    out = []
    for o in ops:
        if not isinstance(o, dict):
            raise SCIMError(400, "Each operation is an object", "invalidSyntax")
        op = o.get("op")
        if not isinstance(op, str) or op.lower() not in ("add", "remove", "replace"):
            raise SCIMError(400, "op must be add, remove or replace", "invalidSyntax")
        path = o.get("path")
        if path is not None and (not isinstance(path, str) or len(path) > 256):
            raise SCIMError(400, "path must be text", "invalidPath")
        out.append((op.lower(), path, o.get("value")))
    return out
