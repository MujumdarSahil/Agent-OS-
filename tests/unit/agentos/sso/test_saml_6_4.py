"""6.4 SAML service provider (MOCK: in-process fake IdP, throwaway keys, file stores in a temp dir).

Covers threats T-50 .. T-54 of docs/evidence/6.4.md: forged and missing signatures, a signed message around an unsigned
assertion, SHA-1, XML signature wrapping (extra assertion, assertion moved into Extensions, tampered NameID, comment
injection), XXE / DTD, replay (pending request single use + assertion-ID cache), unsolicited and unknown InResponseTo,
wrong browser, wrong audience / recipient / destination / issuer, missing audience / recipient / NotOnOrAfter,
expired and not-yet-valid assertions, transient NameIDs and the certificate check in the admin config.
"""

from __future__ import annotations

import base64

import pytest

pytest.importorskip("onelogin.saml2.response")

from agentos.security.access.sso.config import SSOConfigError, merge_config  # noqa: E402
from agentos.security.access.sso.oidc import SSOError  # noqa: E402
from agentos.security.access.sso.saml import SAMLClient  # noqa: E402
from agentos.integrations.notify.store import FileDocs  # noqa: E402
from tests.unit.agentos.sso.fake_saml_idp import (  # noqa: E402
    OMIT, FakeSAMLIdP, iso, make_key_and_cert, request_id_from_redirect,
)

ACS = "https://agentos.example.test/api/v2/auth/sso/saml/acs"
SP = "https://agentos.example.test/saml/sp"


@pytest.fixture
def env(tmp_path):
    idp = FakeSAMLIdP(sp_entity_id=SP, acs_url=ACS)
    cfg = merge_config({}, {"saml": idp.config()})["saml"]
    pending = FileDocs(tmp_path / "pending.json")
    client = SAMLClient(cfg, ACS, pending, FileDocs(tmp_path / "replay.json"))
    return client, idp, pending


async def _start(client):
    url, binding = await client.start()
    return request_id_from_redirect(url), binding, url


async def _reason(coro) -> str:
    with pytest.raises(SSOError) as ei:
        await coro
    return ei.value.reason


# ------------------------------------------------------------------ happy path


@pytest.mark.asyncio
async def test_saml_happy_path_identity_and_groups(env):
    client, idp, _ = env
    rid, binding, url = await _start(client)
    assert url.startswith("https://idp.example.test/sso?SAMLRequest=")
    ident = await client.finish(idp.response(rid, attributes={"email": ["alice@corp.test"],
                                                             "groups": ["agentos-admins", "eng"],
                                                             "displayName": ["Alice A"]}), binding)
    assert ident.issuer == idp.entity_id and ident.subject == "alice@corp.test"
    assert ident.email == "alice@corp.test" and ident.groups == ["agentos-admins", "eng"] and ident.name == "Alice A"


@pytest.mark.asyncio
async def test_saml_loopback_acs_with_port(tmp_path):
    acs = "http://127.0.0.1:8000/api/v2/auth/sso/saml/acs"
    idp = FakeSAMLIdP(sp_entity_id=SP, acs_url=acs)
    cfg = merge_config({}, {"saml": idp.config()})["saml"]
    client = SAMLClient(cfg, acs, FileDocs(tmp_path / "p.json"), FileDocs(tmp_path / "r.json"))
    rid, binding, _ = await _start(client)
    assert (await client.finish(idp.response(rid), binding)).subject == "alice@corp.test"


# ------------------------------------------------------------------ signatures (T-50)


@pytest.mark.asyncio
async def test_saml_forged_signature_other_key(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    key, cert = make_key_and_cert("attacker")
    a = idp.sign(idp.assertion_xml(rid, "admin@corp.test"), key_pem=key, cert_pem=cert)
    assert await _reason(client.finish(idp.b64(idp.response_xml(rid, a)), binding)) == "saml_bad_signature"


@pytest.mark.asyncio
async def test_saml_unsigned_assertion_refused(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    resp = idp.response_xml(rid, idp.assertion_xml(rid))
    assert await _reason(client.finish(idp.b64(resp), binding)) == "saml_unsigned_assertion"


@pytest.mark.asyncio
async def test_saml_signed_message_unsigned_assertion_refused(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    signed_msg = idp.sign(idp.response_xml(rid, idp.assertion_xml(rid)))  # signs the Response (first Issuer)
    assert await _reason(client.finish(idp.b64(signed_msg), binding)) == "saml_unsigned_assertion"


@pytest.mark.asyncio
async def test_saml_sha1_signature_refused(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    a = idp.sign(idp.assertion_xml(rid), sha1=True)
    assert await _reason(client.finish(idp.b64(idp.response_xml(rid, a)), binding)) in (
        "saml_deprecated_algorithm", "saml_bad_signature")


@pytest.mark.asyncio
async def test_saml_tampered_nameid_after_signing(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    a = idp.sign(idp.assertion_xml(rid, "bob@corp.test")).replace("bob@corp.test", "admin@corp.test")
    assert await _reason(client.finish(idp.b64(idp.response_xml(rid, a)), binding)) == "saml_bad_signature"


# ------------------------------------------------------------------ XML signature wrapping


@pytest.mark.asyncio
async def test_saml_wrapping_extra_unsigned_assertion(env):
    client, idp, _ = env
    for evil_first in (True, False):
        rid, binding, _ = await _start(client)
        good = idp.sign(idp.assertion_xml(rid, "bob@corp.test"))
        evil = idp.assertion_xml(rid, "admin@corp.test")
        body = evil + good if evil_first else good + evil
        assert await _reason(client.finish(idp.b64(idp.response_xml(rid, body)), binding)) in (
            "saml_assertion_count", "saml_bad_signature", "saml_invalid")


@pytest.mark.asyncio
async def test_saml_wrapping_signed_assertion_moved_to_extensions(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    good = idp.sign(idp.assertion_xml(rid, "bob@corp.test"))
    evil = idp.assertion_xml(rid, "admin@corp.test")
    resp = idp.response_xml(rid, evil, extensions=good)
    reason = await _reason(client.finish(idp.b64(resp), binding))
    assert reason in ("saml_unsigned_assertion", "saml_bad_signature", "saml_assertion_count", "saml_invalid")


@pytest.mark.asyncio
async def test_saml_wrapping_same_id_evil_assertion(env):
    """Evil assertion reuses the signed assertion's ID; the signed one is hidden inside the evil one's Advice."""
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    good = idp.sign(idp.assertion_xml(rid, "bob@corp.test", assertion_id="_same"))
    evil = idp.assertion_xml(rid, "admin@corp.test", assertion_id="_same")
    evil = evil.replace("<saml:AuthnStatement", f"<saml:Advice>{good}</saml:Advice><saml:AuthnStatement", 1)
    reason = await _reason(client.finish(idp.b64(idp.response_xml(rid, evil)), binding))
    assert reason in ("saml_unsigned_assertion", "saml_bad_signature", "saml_assertion_count", "saml_invalid")


@pytest.mark.asyncio
async def test_saml_comment_injection_does_not_truncate_nameid(env):
    """A comment added inside the signed NameID (c14n ignores comments) must not shorten the identity."""
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    a = idp.sign(idp.assertion_xml(rid, "admin@corp.test.evil.test"))
    a = a.replace("admin@corp.test.evil.test", "admin@corp.test<!---->.evil.test")
    try:
        ident = await client.finish(idp.b64(idp.response_xml(rid, a)), binding)
    except SSOError:
        return  # refusing is also safe
    assert ident.subject == "admin@corp.test.evil.test"


# ------------------------------------------------------------------ XXE (T-51)


@pytest.mark.asyncio
async def test_saml_xxe_refused(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    good = idp.sign(idp.assertion_xml(rid, "bob@corp.test"))
    xml = idp.response_xml(rid, good)
    xxe = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           + xml.replace("bob@corp.test", "&x;"))
    assert await _reason(client.finish(idp.b64(xxe), binding)) == "saml_dtd_forbidden"
    bomb = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>' + xml
    rid2, binding2, _ = await _start(client)
    assert await _reason(client.finish(idp.b64(bomb), binding2)) == "saml_dtd_forbidden"


@pytest.mark.asyncio
async def test_saml_malformed_and_oversized(env):
    client, idp, _ = env
    _, binding, _ = await _start(client)
    assert await _reason(client.finish("not base64 !!", binding)) == "saml_malformed"
    assert await _reason(client.finish(base64.b64encode(b"<a>").decode(), binding)) == "saml_malformed"
    assert await _reason(client.finish("A" * 300000, binding)) == "saml_response_missing"
    assert await _reason(client.finish(None, binding)) == "saml_response_missing"


# ------------------------------------------------------------------ replay and request binding (T-52, T-53)


@pytest.mark.asyncio
async def test_saml_replay(env):
    client, idp, pending = env
    rid, binding, _ = await _start(client)
    resp = idp.response(rid)
    saved = await pending.list()
    await client.finish(resp, binding)
    assert await _reason(client.finish(resp, binding)) == "saml_unknown_request"  # pending request is single use
    for d in saved:  # even if the pending request came back, the assertion ID cache refuses the second use
        await pending.put(d)
    assert await _reason(client.finish(resp, binding)) == "saml_replay"


@pytest.mark.asyncio
async def test_saml_unknown_in_response_to(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    assert await _reason(client.finish(idp.response("_never_sent"), binding)) == "saml_unknown_request"


@pytest.mark.asyncio
async def test_saml_unsolicited_refused(env):
    client, idp, _ = env
    _, binding, _ = await _start(client)
    a = idp.sign(idp.assertion_xml(None, scd_in_response_to=OMIT))
    resp = idp.response_xml(None, a, in_response_to=OMIT)
    assert await _reason(client.finish(idp.b64(resp), binding)) == "saml_unsolicited"


@pytest.mark.asyncio
async def test_saml_assertion_in_response_to_must_match(env):
    """The unsigned message-level InResponseTo names our request, the signed assertion names another one."""
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    a = idp.sign(idp.assertion_xml(rid, scd_in_response_to="_other_request"))
    assert await _reason(client.finish(idp.b64(idp.response_xml(rid, a)), binding)) in (
        "saml_in_response_to", "saml_subject_confirmation")
    rid, binding, _ = await _start(client)
    a = idp.sign(idp.assertion_xml(rid, scd_in_response_to=OMIT))
    assert await _reason(client.finish(idp.b64(idp.response_xml(rid, a)), binding)) == "saml_in_response_to"


@pytest.mark.asyncio
async def test_saml_wrong_browser(env):
    client, idp, _ = env
    rid, _, _ = await _start(client)
    assert await _reason(client.finish(idp.response(rid), "other-browser")) == "saml_wrong_browser"
    rid, _, _ = await _start(client)
    assert await _reason(client.finish(idp.response(rid), None)) == "saml_wrong_browser"


# ------------------------------------------------------------------ audience, recipient, destination, issuer (T-54)


@pytest.mark.asyncio
async def test_saml_wrong_audience(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    assert await _reason(client.finish(idp.response(rid, audience="https://other-sp.test"), binding)) == \
        "saml_wrong_audience"
    rid, binding, _ = await _start(client)
    assert await _reason(client.finish(idp.response(rid, audience=OMIT), binding)) == "saml_no_audience"


@pytest.mark.asyncio
async def test_saml_wrong_recipient(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    other = "https://other-sp.test/acs"
    assert await _reason(client.finish(idp.response(rid, recipient=other), binding)) in (
        "saml_wrong_recipient", "saml_subject_confirmation")
    rid, binding, _ = await _start(client)
    assert await _reason(client.finish(idp.response(rid, recipient=OMIT), binding)) == "saml_wrong_recipient"
    rid, binding, _ = await _start(client)
    assert await _reason(client.finish(idp.response(rid, recipient=ACS + "/extra"), binding)) == \
        "saml_wrong_recipient"


@pytest.mark.asyncio
async def test_saml_wrong_destination_and_issuer(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    a = idp.sign(idp.assertion_xml(rid))
    resp = idp.response_xml(rid, a, destination="https://other-sp.test/acs")
    assert await _reason(client.finish(idp.b64(resp), binding)) == "saml_wrong_destination"
    rid, binding, _ = await _start(client)
    assert await _reason(client.finish(idp.response(rid, issuer="https://evil-idp.test"), binding)) == \
        "saml_wrong_issuer"


# ------------------------------------------------------------------ time


@pytest.mark.asyncio
async def test_saml_expired(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    resp = idp.response(rid, scd_not_on_or_after=iso(-600), cond_not_on_or_after=iso(-600), not_before=iso(-1200))
    assert await _reason(client.finish(resp, binding)) in ("saml_expired", "saml_subject_confirmation")
    rid, binding, _ = await _start(client)
    resp = idp.response(rid, not_before=iso(3600), cond_not_on_or_after=iso(7200))
    assert await _reason(client.finish(resp, binding)) == "saml_not_yet_valid"
    rid, binding, _ = await _start(client)
    assert await _reason(client.finish(idp.response(rid, scd_not_on_or_after=OMIT), binding)) in (
        "saml_no_not_on_or_after", "saml_subject_confirmation")


@pytest.mark.asyncio
async def test_saml_pending_request_expires(tmp_path):
    t = [1_800_000_000.0]
    idp = FakeSAMLIdP(sp_entity_id=SP, acs_url=ACS)
    cfg = merge_config({}, {"saml": idp.config()})["saml"]
    client = SAMLClient(cfg, ACS, FileDocs(tmp_path / "p.json"), FileDocs(tmp_path / "r.json"), clock=lambda: t[0])
    rid, binding, _ = await _start(client)
    t[0] += 601
    assert await _reason(client.finish(idp.response(rid), binding)) == "saml_request_expired"


@pytest.mark.asyncio
async def test_saml_transient_nameid_refused(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    resp = idp.response(rid, nameid_format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient")
    assert await _reason(client.finish(resp, binding)) == "saml_transient_nameid"


@pytest.mark.asyncio
async def test_saml_idp_error_status(env):
    client, idp, _ = env
    rid, binding, _ = await _start(client)
    a = idp.sign(idp.assertion_xml(rid))
    resp = idp.response_xml(rid, a, status="urn:oasis:names:tc:SAML:2.0:status:Responder")
    assert await _reason(client.finish(idp.b64(resp), binding)) == "saml_idp_status"


# ------------------------------------------------------------------ admin config


def test_saml_config_certificate_checked():
    key, cert = make_key_and_cert()
    base = {"enabled": False, "idp_entity_id": "https://idp.test", "idp_sso_url": "https://idp.test/sso",
            "sp_entity_id": SP}
    assert merge_config({}, {"saml": {**base, "idp_x509_cert": cert}})["saml"]["idp_x509_cert"].startswith(
        "-----BEGIN CERTIFICATE-----")
    for bad in (key, "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----", cert + "\n" + cert,
                "hello"):
        with pytest.raises(SSOConfigError):
            merge_config({}, {"saml": {**base, "idp_x509_cert": bad}})
    with pytest.raises(SSOConfigError):
        merge_config({}, {"saml": {**base, "enabled": True}})  # no certificate yet
    with pytest.raises(SSOConfigError):
        merge_config({}, {"saml": {**base, "idp_sso_url": "http://idp.test/sso"}})
