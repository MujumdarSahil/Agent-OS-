"""Test-only SAML 2.0 IdP for 6.4 (no network, throwaway keys made per instance).

Builds SAML responses from a template and signs them with python3-saml's ``OneLogin_Saml2_Utils.add_sign`` (xmlsec):
no hand-written signature code. Every security-relevant part can be overridden or removed so the tests can build
forged, expired, wrong-audience, unsigned and wrapped responses.
"""

from __future__ import annotations

import base64
import datetime as dt
import secrets
from typing import Any, Optional
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape, quoteattr

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
UNSPECIFIED = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1"
OMIT = object()


def make_key_and_cert(cn: str = "fake-saml-idp") -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30)).sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption()).decode()
    return key_pem, cert.public_bytes(serialization.Encoding.PEM).decode()


def iso(offset_s: float = 0) -> str:
    t = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=offset_s)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def request_id_from_redirect(url: str) -> str:
    """The AuthnRequest ID from the SP's redirect URL (HTTP-Redirect binding: deflate + base64)."""
    from defusedxml.ElementTree import fromstring
    from onelogin.saml2.utils import OneLogin_Saml2_Utils

    q = parse_qs(urlsplit(url).query)
    xml = OneLogin_Saml2_Utils.decode_base64_and_inflate(q["SAMLRequest"][0])
    return fromstring(xml).get("ID")


def _present(v: Any) -> bool:
    return v is not OMIT and v is not None


class FakeSAMLIdP:
    def __init__(self, entity_id: str = "https://idp.example.test/saml", *, sp_entity_id: str, acs_url: str) -> None:
        self.entity_id = entity_id
        self.sp_entity_id = sp_entity_id
        self.acs_url = acs_url
        self.key_pem, self.cert_pem = make_key_and_cert()

    def config(self, **extra: Any) -> dict[str, Any]:
        return {"enabled": True, "idp_entity_id": self.entity_id, "idp_sso_url": "https://idp.example.test/sso",
                "idp_x509_cert": self.cert_pem, "sp_entity_id": self.sp_entity_id, **extra}

    # ------------------------------------------------------------------ building blocks

    def assertion_xml(self, request_id: Optional[str], nameid: str = "alice@corp.test", *,
                      attributes: Optional[dict[str, list[str]]] = None, assertion_id: Optional[str] = None,
                      issuer: Any = None, audience: Any = None, recipient: Any = None,
                      scd_not_on_or_after: Any = None, cond_not_on_or_after: Any = None, not_before: Any = None,
                      nameid_format: str = UNSPECIFIED, scd_in_response_to: Any = None,
                      method: str = "urn:oasis:names:tc:SAML:2.0:cm:bearer") -> str:
        aid = assertion_id or "_a" + secrets.token_hex(16)
        issuer = self.entity_id if issuer is None else issuer
        audience = self.sp_entity_id if audience is None else audience
        recipient = self.acs_url if recipient is None else recipient
        scd_noa = iso(300) if scd_not_on_or_after is None else scd_not_on_or_after
        cond_noa = iso(300) if cond_not_on_or_after is None else cond_not_on_or_after
        nb = iso(-60) if not_before is None else not_before
        irt = request_id if scd_in_response_to is None else scd_in_response_to
        scd_attrs = "".join(f" {k}={quoteattr(str(v))}" for k, v in
                            (("NotOnOrAfter", scd_noa), ("Recipient", recipient), ("InResponseTo", irt))
                            if _present(v))
        aud_xml = "" if audience is OMIT else (
            f"<saml:AudienceRestriction><saml:Audience>{escape(audience)}</saml:Audience></saml:AudienceRestriction>")
        attrs = ""
        for name, values in (attributes or {}).items():
            vals = "".join(f'<saml:AttributeValue xsi:type="xs:string">{escape(v)}</saml:AttributeValue>'
                           for v in values)
            attrs += f"<saml:Attribute Name={quoteattr(name)}>{vals}</saml:Attribute>"
        attr_stmt = f"<saml:AttributeStatement>{attrs}</saml:AttributeStatement>" if attrs else ""
        return (
            f'<saml:Assertion xmlns:saml="{SAML}" xmlns:xs="http://www.w3.org/2001/XMLSchema" '
            f'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="{aid}" Version="2.0" IssueInstant="{iso()}">'
            f"<saml:Issuer>{escape(issuer)}</saml:Issuer>"
            f"<saml:Subject><saml:NameID Format={quoteattr(nameid_format)}>{escape(nameid)}</saml:NameID>"
            f"<saml:SubjectConfirmation Method={quoteattr(method)}><saml:SubjectConfirmationData{scd_attrs}/>"
            f"</saml:SubjectConfirmation></saml:Subject>"
            f'<saml:Conditions NotBefore="{nb}" NotOnOrAfter="{cond_noa}">{aud_xml}</saml:Conditions>'
            f'<saml:AuthnStatement AuthnInstant="{iso()}" SessionIndex="_s{secrets.token_hex(8)}"><saml:AuthnContext>'
            f"<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
            f"</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>{attr_stmt}</saml:Assertion>")

    def sign(self, xml: str, *, key_pem: Optional[str] = None, cert_pem: Optional[str] = None,
             sha1: bool = False) -> str:
        """Signs the element owning the FIRST saml:Issuer (the assertion when given an assertion)."""
        from onelogin.saml2.constants import OneLogin_Saml2_Constants as C
        from onelogin.saml2.utils import OneLogin_Saml2_Utils

        out = OneLogin_Saml2_Utils.add_sign(
            xml, key_pem or self.key_pem, cert_pem or self.cert_pem,
            sign_algorithm=RSA_SHA1 if sha1 else C.RSA_SHA256, digest_algorithm=SHA1 if sha1 else C.SHA256)
        out = out.decode("utf-8") if isinstance(out, bytes) else out
        return out.split("?>", 1)[1] if out.startswith("<?xml") else out

    def response_xml(self, request_id: Optional[str], assertions: str, *, destination: Any = None,
                     in_response_to: Any = None, status: str = "urn:oasis:names:tc:SAML:2.0:status:Success",
                     extensions: str = "") -> str:
        dest = self.acs_url if destination is None else destination
        irt = request_id if in_response_to is None else in_response_to
        attrs = "".join(f" {k}={quoteattr(str(v))}" for k, v in (("Destination", dest), ("InResponseTo", irt))
                        if _present(v))
        ext = f"<samlp:Extensions>{extensions}</samlp:Extensions>" if extensions else ""
        return (f'<samlp:Response xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" ID="_r{secrets.token_hex(16)}" '
                f'Version="2.0" IssueInstant="{iso()}"{attrs}><saml:Issuer>{escape(self.entity_id)}</saml:Issuer>'
                f'{ext}<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>{assertions}</samlp:Response>')

    @staticmethod
    def b64(xml: str) -> str:
        return base64.b64encode(xml.encode("utf-8")).decode("ascii")

    # ------------------------------------------------------------------ the happy path

    def response(self, request_id: Optional[str], nameid: str = "alice@corp.test", *,
                 attributes: Optional[dict[str, list[str]]] = None, **assertion_kw: Any) -> str:
        """A valid, assertion-signed response (base64), as a real IdP would POST it."""
        a = self.sign(self.assertion_xml(request_id, nameid, attributes=attributes, **assertion_kw))
        return self.b64(self.response_xml(request_id, a))
