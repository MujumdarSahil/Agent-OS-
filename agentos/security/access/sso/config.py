"""6.4 SSO configuration (admin-only) and group -> role mapping. Design: docs/evidence/6.4.md.

One document ``{"id": "sso", ...}`` in the access settings store. Secrets are never in it: the OIDC client secret is in
the vault under ``OIDC_SECRET_NAME``; the document only says whether one is set.
"""

from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import urlsplit

from agentos.security.access.permissions import ROLES

OIDC_SECRET_NAME = "sso.oidc-client-secret"  # file storage keys allow [A-Za-z0-9_.-] only
ALLOWED_ALGS = ("RS256", "PS256", "ES256")  # T-31/T-32: asymmetric only; never none, never HS*
DEFAULT_SCOPES = ("openid", "email", "profile")
MAX_RULES = 50
_CLAIM_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
_GROUP_MAX = 256


class SSOConfigError(ValueError):
    """Safe to show."""


def default_config() -> dict[str, Any]:
    return {
        "id": "sso",
        "oidc": {"enabled": False, "issuer": "", "client_id": "", "has_client_secret": False,
                 "authorization_endpoint": "", "token_endpoint": "", "jwks_uri": "",
                 "scopes": list(DEFAULT_SCOPES), "groups_claim": "groups", "allowed_algs": list(ALLOWED_ALGS),
                 "display_name": "Single sign-on"},
        "saml": {"enabled": False, "idp_entity_id": "", "idp_sso_url": "", "idp_x509_cert": "",
                 "sp_entity_id": "", "groups_attribute": "groups", "email_attribute": "email",
                 "display_name": "SAML single sign-on"},
        "role_rules": [],            # [{"group": "agentos-admins", "role": "admin"}]
        "default_role": None,        # None: a user matching no rule is refused
        "jit_create": False,         # create users on first SSO login
        "link_by_email": False,      # link a first SSO login to an existing user by VERIFIED email
        "break_glass_enabled": True,  # D3
    }


def _https_url(value: Any, field: str) -> str:
    if value in (None, ""):
        return ""
    if not isinstance(value, str) or len(value) > 2048:
        raise SSOConfigError(f"{field} must be a URL")
    p = urlsplit(value.strip())
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.fragment:
        raise SSOConfigError(f"{field} must be an https:// URL without credentials or fragment")
    return value.strip()


def _text(value: Any, field: str, max_len: int, *, allow_empty: bool = True) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str) or len(value) > max_len or any(ord(c) < 32 for c in value):
        raise SSOConfigError(f"{field} must be text of at most {max_len} characters")
    if not value.strip() and not allow_empty:
        raise SSOConfigError(f"{field} is required")
    return value.strip()


def _bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise SSOConfigError(f"{field} must be true or false")
    return value


def validate_rules(rules: Any) -> list[dict[str, str]]:
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise SSOConfigError(f"role_rules must be a list of at most {MAX_RULES} rules")
    out = []
    for r in rules:
        if not isinstance(r, dict):
            raise SSOConfigError("each role rule is {group, role}")
        group = _text(r.get("group"), "group", _GROUP_MAX, allow_empty=False)
        if r.get("role") not in ROLES:
            raise SSOConfigError(f"role must be one of: {', '.join(ROLES)}")
        out.append({"group": group, "role": r["role"]})
    return out


def _merge_oidc(cur: dict[str, Any], o: Any) -> None:
    if not isinstance(o, dict):
        raise SSOConfigError("oidc must be an object")
    bad = set(o) - (set(default_config()["oidc"]) - {"has_client_secret"})
    if bad:
        raise SSOConfigError(f"unknown oidc settings: {', '.join(sorted(bad))}")
    if "issuer" in o:
        cur["issuer"] = _https_url(o["issuer"], "issuer").rstrip("/")
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if k in o:
            cur[k] = _https_url(o[k], k)
    if "client_id" in o:
        cur["client_id"] = _text(o["client_id"], "client_id", 256)
    if "display_name" in o:
        cur["display_name"] = _text(o["display_name"], "display_name", 60) or "Single sign-on"
    if "groups_claim" in o:
        v = _text(o["groups_claim"], "groups_claim", 128)
        if v and not _CLAIM_RE.fullmatch(v):
            raise SSOConfigError("groups_claim must be a claim name")
        cur["groups_claim"] = v or "groups"
    if "scopes" in o:
        sc = o["scopes"]
        if not isinstance(sc, list) or len(sc) > 20 or \
                not all(isinstance(s, str) and _CLAIM_RE.fullmatch(s) for s in sc):
            raise SSOConfigError("scopes must be a list of scope names")
        cur["scopes"] = sorted(set(sc) | {"openid"})
    if "allowed_algs" in o:
        algs = o["allowed_algs"]
        if not isinstance(algs, list) or not algs or any(a not in ALLOWED_ALGS for a in algs):
            raise SSOConfigError(f"allowed_algs must be a non-empty subset of {', '.join(ALLOWED_ALGS)}")
        cur["allowed_algs"] = [a for a in ALLOWED_ALGS if a in algs]
    if "enabled" in o:
        cur["enabled"] = _bool(o["enabled"], "oidc.enabled")


def _pem_certificate(text: str) -> str:
    """Exactly one public X.509 certificate in PEM; private keys and other PEM blocks are refused (T-50)."""
    from cryptography import x509

    t = text.strip()
    if "PRIVATE KEY" in t or t.count("-----BEGIN ") != 1 or not t.startswith("-----BEGIN CERTIFICATE-----"):
        raise SSOConfigError("idp_x509_cert must be one PEM certificate (BEGIN CERTIFICATE), never a private key")
    try:
        cert = x509.load_pem_x509_certificate(t.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise SSOConfigError("idp_x509_cert is not a valid PEM certificate") from None
    key = cert.public_key()
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
        raise SSOConfigError("idp_x509_cert: RSA keys must be at least 2048 bits")
    if not isinstance(key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
        raise SSOConfigError("idp_x509_cert must hold an RSA or EC key")
    return t


def _merge_saml(cur: dict[str, Any], s: Any) -> None:
    if not isinstance(s, dict):
        raise SSOConfigError("saml must be an object")
    bad = set(s) - set(default_config()["saml"])
    if bad:
        raise SSOConfigError(f"unknown saml settings: {', '.join(sorted(bad))}")
    if "idp_sso_url" in s:
        cur["idp_sso_url"] = _https_url(s["idp_sso_url"], "idp_sso_url")
    for k, n in (("idp_entity_id", 1024), ("sp_entity_id", 1024), ("groups_attribute", 256),
                 ("email_attribute", 256), ("display_name", 60)):
        if k in s:
            cur[k] = _text(s[k], k, n)
    if "idp_x509_cert" in s:
        cert = s["idp_x509_cert"] or ""
        if not isinstance(cert, str) or len(cert) > 16384:
            raise SSOConfigError("idp_x509_cert must be a PEM certificate")
        cur["idp_x509_cert"] = _pem_certificate(cert) if cert.strip() else ""
    if "enabled" in s:
        cur["enabled"] = _bool(s["enabled"], "saml.enabled")


def merge_config(current: dict[str, Any], patch: Any) -> dict[str, Any]:
    """Validated new config from an admin patch (unknown keys refused). ``has_client_secret`` is server-set."""
    if not isinstance(patch, dict):
        raise SSOConfigError("config must be an object")
    base = default_config()
    new = {**base, **current}
    new["oidc"] = {**base["oidc"], **(current.get("oidc") or {})}
    new["saml"] = {**base["saml"], **(current.get("saml") or {})}
    allowed_top = {"oidc", "saml", "role_rules", "default_role", "jit_create", "link_by_email", "break_glass_enabled"}
    unknown = set(patch) - allowed_top
    if unknown:
        raise SSOConfigError(f"unknown settings: {', '.join(sorted(unknown))}")
    if "oidc" in patch:
        _merge_oidc(new["oidc"], patch["oidc"])
    if "saml" in patch:
        _merge_saml(new["saml"], patch["saml"])
    if "role_rules" in patch:
        new["role_rules"] = validate_rules(patch["role_rules"])
    if "default_role" in patch:
        if patch["default_role"] is not None and patch["default_role"] not in ROLES:
            raise SSOConfigError(f"default_role must be null or one of: {', '.join(ROLES)}")
        new["default_role"] = patch["default_role"]
    for k in ("jit_create", "link_by_email", "break_glass_enabled"):
        if k in patch:
            new[k] = _bool(patch[k], k)
    o = new["oidc"]
    if o["enabled"] and not (o["issuer"] and o["client_id"]):
        raise SSOConfigError("OIDC needs issuer and client_id before it can be enabled")
    s = new["saml"]
    if s["enabled"] and not (s["idp_entity_id"] and s["idp_sso_url"] and s["idp_x509_cert"] and s["sp_entity_id"]):
        raise SSOConfigError("SAML needs idp_entity_id, idp_sso_url, idp_x509_cert and sp_entity_id before it can "
                             "be enabled")
    return new


def sso_enabled(cfg: dict[str, Any]) -> bool:
    return bool((cfg.get("oidc") or {}).get("enabled") or (cfg.get("saml") or {}).get("enabled"))


def map_role(cfg: dict[str, Any], groups: Any) -> Optional[str]:
    """Highest role among the rules matching ``groups`` (exact, case-sensitive); else the default role (or None)."""
    names: set[str] = set()
    if isinstance(groups, str):
        names = {groups}
    elif isinstance(groups, (list, tuple)):
        names = {g for g in groups if isinstance(g, str) and len(g) <= _GROUP_MAX}
    best = -1
    for rule in cfg.get("role_rules") or []:
        if rule.get("group") in names and rule.get("role") in ROLES:
            best = max(best, ROLES.index(rule["role"]))
    if best >= 0:
        return ROLES[best]
    d = cfg.get("default_role")
    return d if d in ROLES else None


def public_config(cfg: dict[str, Any]) -> dict[str, Any]:
    base = default_config()
    out = {**base, **cfg, "oidc": {**base["oidc"], **(cfg.get("oidc") or {})},
           "saml": {**base["saml"], **(cfg.get("saml") or {})}}
    out.pop("id", None)
    return out
