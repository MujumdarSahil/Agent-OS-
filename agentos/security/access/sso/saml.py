"""6.4 SAML 2.0 service provider (SP-initiated, HTTP-Redirect AuthnRequest, HTTP-POST response). Design: docs/evidence/6.4.md.

Library: python3-saml (OneLogin) with xmlsec does ALL XML signature work; this module never touches signatures itself.
It decides what a valid login is and adds the checks python3-saml leaves optional (T-50 .. T-54):

- the XML is parsed first with defusedxml, DTDs forbidden: any DOCTYPE (XXE, entity expansion) is refused before the
  library sees it; the encoded response is size-capped;
- strict mode, ``wantAssertionsSigned`` (the assertion itself must carry a valid signature by the configured IdP
  certificate; a signed message around an unsigned assertion is NOT enough), SHA-1 refused, exactly one assertion,
  issuer == configured IdP entity id; python3-saml reads every value from the signed assertion by its signed ID, which
  is what defeats XML signature wrapping (tests cover the classic wrapping shapes);
- SP-initiated only: the assertion's SubjectConfirmationData must carry ``InResponseTo`` equal to an AuthnRequest we
  sent, still pending (single use, 10 minutes) and started in THIS browser (binding cookie); unsolicited responses
  are refused;
- exactly one bearer SubjectConfirmation, its ``Recipient`` must equal our ACS URL exactly and it must carry
  ``NotOnOrAfter``; the Audience must be present and contain our SP entity id; ``Destination``, when present, must
  equal our ACS URL;
- replay cache: the assertion ID is stored until its NotOnOrAfter (plus skew); a second use is refused even if the
  pending request were somehow still there;
- transient NameIDs are refused (they change at every login, so they cannot be linked to an account).

The ACS URL comes from server configuration (``AGENTOS_PUBLIC_URL`` or loopback), never from the request.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urlencode

from agentos.security.access.sso.oidc import PENDING_TTL_S, SSOError, SSOUnavailable

MAX_RESPONSE_B64 = 262144
MAX_SKEW_S = 120
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
POST_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
REDIRECT_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"


def require_saml() -> None:
    try:
        import defusedxml  # noqa: F401
        import onelogin.saml2.response  # noqa: F401
    except ImportError:  # pragma: no cover - CI installs the extra
        raise SSOUnavailable("SAML needs the optional dependencies: pip install 'agentos-secure[sso]'") from None


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass
class SAMLIdentity:
    issuer: str
    subject: str
    email: Optional[str]
    name: Optional[str]
    groups: list[str] = field(default_factory=list)


def onelogin_settings(cfg: dict[str, Any], acs_url: str) -> dict[str, Any]:
    return {
        "strict": True,
        "debug": False,
        "sp": {"entityId": cfg["sp_entity_id"],
               "assertionConsumerService": {"url": acs_url, "binding": POST_BINDING},
               "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
               "x509cert": "", "privateKey": ""},
        "idp": {"entityId": cfg["idp_entity_id"],
                "singleSignOnService": {"url": cfg["idp_sso_url"], "binding": REDIRECT_BINDING},
                "x509cert": cfg["idp_x509_cert"]},
        "security": {"authnRequestsSigned": False, "wantMessagesSigned": False, "wantAssertionsSigned": True,
                     "wantAssertionsEncrypted": False, "wantNameId": True, "wantNameIdEncrypted": False,
                     "wantAttributeStatement": False, "requestedAuthnContext": False,
                     "rejectDeprecatedAlgorithm": True, "allowRepeatAttributeName": True,
                     "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
                     "digestAlgorithm": "http://www.w3.org/2001/04/xmlenc#sha256"},
    }


class SAMLClient:
    """One configured IdP. ``cfg`` is the ``saml`` section of the SSO config."""

    def __init__(self, cfg: dict[str, Any], acs_url: str, pending: Any, replay: Any,
                 clock: Callable[[], float] = time.time) -> None:
        require_saml()
        from onelogin.saml2.settings import OneLogin_Saml2_Settings

        self.cfg = cfg
        self.acs_url = acs_url
        self.pending = pending    # shared with OIDC; ``kind`` tells them apart
        self.replay = replay      # assertion IDs already used
        self._clock = clock
        self.settings = OneLogin_Saml2_Settings(onelogin_settings(cfg, acs_url), sp_validation_only=True)

    # ------------------------------------------------------------------ start

    async def start(self) -> tuple[str, str]:
        """Returns (IdP redirect URL carrying the AuthnRequest, browser binding value for the cookie)."""
        from onelogin.saml2.authn_request import OneLogin_Saml2_Authn_Request

        req = OneLogin_Saml2_Authn_Request(self.settings, set_nameid_policy=False)
        binding = secrets.token_urlsafe(32)
        now = self._clock()
        for d in await self.pending.list():
            if now - d.get("created_ts", 0) > PENDING_TTL_S:
                await self.pending.delete(d["id"])
        await self.pending.put({"id": _sha("saml:" + req.get_id()), "kind": "saml", "request_id": req.get_id(),
                                "binding_hash": _sha(binding), "created_ts": now})
        sep = "&" if "?" in self.cfg["idp_sso_url"] else "?"
        return self.cfg["idp_sso_url"] + sep + urlencode({"SAMLRequest": req.get_request()}), binding

    # ------------------------------------------------------------------ finish

    @staticmethod
    def _decode(saml_response: Any) -> bytes:
        if not isinstance(saml_response, str) or not saml_response or len(saml_response) > MAX_RESPONSE_B64:
            raise SSOError("saml_response_missing")
        try:
            raw = base64.b64decode("".join(saml_response.split()), validate=True)
        except (binascii.Error, ValueError):
            raise SSOError("saml_malformed") from None
        return raw

    @staticmethod
    def _preparse(raw: bytes) -> Any:
        """defusedxml first: a DOCTYPE (XXE, billion laughs) or external entity is refused here (T-51)."""
        from xml.etree.ElementTree import ParseError

        from defusedxml import DefusedXmlException
        from defusedxml.ElementTree import fromstring

        try:
            root = fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
        except DefusedXmlException:
            raise SSOError("saml_dtd_forbidden") from None
        except (ParseError, ValueError):
            raise SSOError("saml_malformed") from None
        if root.tag != "{urn:oasis:names:tc:SAML:2.0:protocol}Response":
            raise SSOError("saml_not_a_response")
        return root

    async def finish(self, saml_response: Any, binding: Any) -> SAMLIdentity:
        from onelogin.saml2.errors import OneLogin_Saml2_Error, OneLogin_Saml2_ValidationError
        from onelogin.saml2.response import OneLogin_Saml2_Response

        raw = self._decode(saml_response)
        root = self._preparse(raw)
        # The message-level InResponseTo is NOT signed: it is only a lookup key. The value that counts is the one in
        # the signed assertion, compared below.
        req_id = root.get("InResponseTo")
        if not isinstance(req_id, str) or not req_id or len(req_id) > 256:
            raise SSOError("saml_unsolicited")  # IdP-initiated / unsolicited responses are refused (T-53)
        pid = _sha("saml:" + req_id)
        p = await self.pending.get(pid)
        if p is None or p.get("kind") != "saml" or not await self.pending.delete(pid):
            raise SSOError("saml_unknown_request")
        if self._clock() - p["created_ts"] > PENDING_TTL_S:
            raise SSOError("saml_request_expired")
        if not isinstance(binding, str) or not hmac.compare_digest(_sha(binding), p["binding_hash"]):
            raise SSOError("saml_wrong_browser")
        request_data = self._request_data()
        try:
            resp = OneLogin_Saml2_Response(self.settings, base64.b64encode(raw).decode("ascii"))
            resp.is_valid(request_data, request_id=p["request_id"], raise_exceptions=True)
            self._extra_checks(resp, p["request_id"])
            ident = self._identity(resp)
            assertion_id = resp.get_assertion_id()
        except SSOError:
            raise
        except OneLogin_Saml2_ValidationError as e:
            raise SSOError(_reason(e)) from None
        except (OneLogin_Saml2_Error, ValueError, TypeError, AttributeError, IndexError, KeyError):
            raise SSOError("saml_invalid") from None
        except Exception:  # lxml / xmlsec errors on hostile input: refuse, never crash the route
            raise SSOError("saml_invalid") from None
        await self._remember(assertion_id, resp.get_assertion_not_on_or_after())
        return ident

    def _request_data(self) -> dict[str, Any]:
        from urllib.parse import urlsplit

        u = urlsplit(self.acs_url)
        https = u.scheme == "https"
        host = u.hostname if u.port is None else f"{u.hostname}:{u.port}"
        return {"https": "on" if https else "off", "http_host": host, "script_name": u.path,
                "get_data": {}, "post_data": {}}

    def _extra_checks(self, resp: Any, request_id: str) -> None:
        doc = resp.document
        dest = doc.get("Destination")
        if dest is not None and dest != self.acs_url:
            raise SSOError("saml_wrong_destination")
        auds = resp.get_audiences()
        if not auds:
            raise SSOError("saml_no_audience")  # python3-saml skips the audience check when there is none
        if self.cfg["sp_entity_id"] not in auds:
            raise SSOError("saml_wrong_audience")
        # Values read from the SIGNED assertion (python3-saml selects it by the signature's reference ID).
        scds = resp._query_assertion(
            "/saml:Subject/saml:SubjectConfirmation[@Method='%s']/saml:SubjectConfirmationData" % BEARER)
        if len(scds) != 1:
            raise SSOError("saml_subject_confirmation")
        scd = scds[0]
        if scd.get("Recipient") != self.acs_url:
            raise SSOError("saml_wrong_recipient")  # python3-saml only checks Recipient when present
        if scd.get("InResponseTo") != request_id:
            raise SSOError("saml_in_response_to")
        if not scd.get("NotOnOrAfter") or resp.get_assertion_not_on_or_after() is None:
            raise SSOError("saml_no_not_on_or_after")
        if resp.get_nameid_format() == TRANSIENT:
            raise SSOError("saml_transient_nameid")

    def _identity(self, resp: Any) -> SAMLIdentity:
        subject = resp.get_nameid()
        if not isinstance(subject, str) or not subject or len(subject) > 255:
            raise SSOError("saml_no_nameid")
        attrs = resp.get_attributes() or {}

        def first(name: str) -> Optional[str]:
            v = attrs.get(name) or []
            return v[0] if v and isinstance(v[0], str) and len(v[0]) <= 254 else None

        groups = [g for g in attrs.get(self.cfg.get("groups_attribute") or "groups") or []
                  if isinstance(g, str) and len(g) <= 256][:200]
        return SAMLIdentity(issuer=self.cfg["idp_entity_id"], subject=subject,
                            email=first(self.cfg.get("email_attribute") or "email"),
                            name=first("displayName") or first("name"), groups=groups)

    async def _remember(self, assertion_id: Optional[str], not_on_or_after: Optional[float]) -> None:
        if not assertion_id:
            raise SSOError("saml_no_assertion_id")
        now = self._clock()
        for d in await self.replay.list():
            if d.get("expires_ts", 0) < now:
                await self.replay.delete(d["id"])
        expires = max(float(not_on_or_after or 0), now) + MAX_SKEW_S
        key = _sha(self.cfg["idp_entity_id"] + "|" + assertion_id)
        if not await self.replay.insert_if_absent({"id": key, "expires_ts": expires}):
            raise SSOError("saml_replay")  # T-52


_REASONS = {
    "INVALID_SIGNATURE": "saml_bad_signature",
    "INVALID_SIGNED_ELEMENT": "saml_bad_signature",
    "NO_SIGNED_ASSERTION": "saml_unsigned_assertion",
    "NO_SIGNED_MESSAGE": "saml_unsigned_assertion",
    "WRONG_NUMBER_OF_ASSERTIONS": "saml_assertion_count",
    "WRONG_NUMBER_OF_SIGNATURES": "saml_bad_signature",
    "WRONG_NUMBER_OF_SIGNATURES_IN_RESPONSE": "saml_bad_signature",
    "WRONG_NUMBER_OF_SIGNATURES_IN_ASSERTION": "saml_bad_signature",
    "DUPLICATED_REFERENCE_IN_SIGNED_ELEMENTS": "saml_bad_signature",
    "DUPLICATED_ID_IN_SIGNED_ELEMENTS": "saml_bad_signature",
    "ID_NOT_FOUND_IN_SIGNED_ELEMENT": "saml_bad_signature",
    "UNEXPECTED_SIGNED_ELEMENTS": "saml_bad_signature",
    "DEPRECATED_SIGNATURE_METHOD": "saml_deprecated_algorithm",
    "DEPRECATED_DIGEST_METHOD": "saml_deprecated_algorithm",
    "WRONG_AUDIENCE": "saml_wrong_audience",
    "WRONG_ISSUER": "saml_wrong_issuer",
    "WRONG_DESTINATION": "saml_wrong_destination",
    "WRONG_INRESPONSETO": "saml_in_response_to",
    "ASSERTION_EXPIRED": "saml_expired",
    "ASSERTION_TOO_EARLY": "saml_not_yet_valid",
    "WRONG_SUBJECTCONFIRMATION": "saml_subject_confirmation",
    "STATUS_CODE_IS_NOT_SUCCESS": "saml_idp_status",
    "SESSION_EXPIRED": "saml_expired",
}


def _reason(e: Any) -> str:
    from onelogin.saml2.errors import OneLogin_Saml2_ValidationError as V

    for name, reason in _REASONS.items():
        if getattr(V, name, object()) == getattr(e, "code", None):
            return reason
    return "saml_invalid"
