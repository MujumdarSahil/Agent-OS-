"""6.2 Part B (MOCK, synthetic PII only): redact node + sink auto_redact, the redaction label rule, storage
tokenization, forged-token defang, zero-width evasion, the reveal API, PII terms in company rules, and the log /
audit / span scrubbers."""

from __future__ import annotations

import json
import logging
import os
import random

import pytest

from agentos.engine.flows.labels import Label
from agentos.security.pii.corpus import gen_aadhaar
from agentos.security.pii.policy import default_policy

CARD = "4539148803436467"  # synthetic, passes Luhn
CARD_SPACED = "4539 1488 0343 6467"
EMAIL = "jane.roe.62@customer-mail.example"  # synthetic
AADHAAR = gen_aadhaar(random.Random(62)).replace(" ", "")


def _digits(s: str) -> str:
    return "".join(ch for ch in s if ch.isdigit())


def _has_card(s: str) -> bool:
    return CARD in _digits(s)


async def _storage(tmp_path):
    from agentos.storage import open_storage

    project = tmp_path / "project"
    project.mkdir()
    (project / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return await open_storage(str(project), backend="file", vault_path=str(tmp_path / "vault.json"))


def _flow(fid: str, middle: dict | None, sink_config: dict | None = None):
    from agentos.engine.flows.models import FlowDefinition

    send = {"id": "send", "type": "send_email", "pinned_args": {"to": "ops@corp.local", "subject": "t"}}
    if sink_config:
        send["config"] = sink_config
    nodes = {"trig": {"id": "trig", "type": "manual_trigger"}, "send": send}
    if middle:
        nodes["red"] = {"id": "red", "type": "redact", "config": middle}
        edges = [{"source": "trig", "target": "red", "arg_mapping": {"text": "payload"}},
                 {"source": "red", "target": "send", "arg_mapping": {"body": "text"}}]
    else:
        edges = [{"source": "trig", "target": "send", "arg_mapping": {"body": "payload"}}]
    return FlowDefinition(id=fid, entrypoint="trig", nodes=nodes, edges=edges)


def _engine(flow, storage, outbox, rules=None):
    from agentos.engine.flows.company_rules import parse_rules_yaml
    from agentos.engine.flows.engine import FlowEngine
    from agentos.engine.flows.policy import SecurityPolicy

    pol = SecurityPolicy(internal_domains={"corp.local"},
                         company_rules=parse_rules_yaml(rules) if rules else None)
    return FlowEngine(flow, storage, policy=pol, transport_registry={"send_email": outbox})


# --- contract ---------------------------------------------------------------------------------------------------

def test_redact_node_contract():
    from agentos.engine.flows.specs import _PII_TYPE_NAMES, BUILTIN_NODE_SPECS, SideEffectClass
    from agentos.security.pii.detectors import PII_TYPES

    spec = BUILTIN_NODE_SPECS["redact"]
    assert spec.side_effect == SideEffectClass.NONE
    assert _PII_TYPE_NAMES == list(PII_TYPES), "the redact config schema must list exactly the detector types"
    sinks = [s for s in BUILTIN_NODE_SPECS.values() if s.side_effect in
             (SideEffectClass.EXTERNAL_SEND, SideEffectClass.WRITE, SideEffectClass.DESTRUCTIVE) and s.config_schema]
    assert sinks and all("auto_redact" in s.config_schema["properties"] for s in sinks)


def test_redact_config_validation():
    from agentos.security.pii.redact import RedactConfig, RedactConfigError

    cfg = RedactConfig.from_config(None)
    assert cfg.mode == "mask" and "card" in cfg.types
    cfg = RedactConfig.from_config({"types": ["card"], "mode": "hash", "modes": {"card": "tokenize"}})
    assert cfg.types == frozenset({"card"}) and cfg.mode_for("card") == "tokenize"
    for bad in ({"types": ["creditcard"]}, {"mode": "encrypt"}, {"modes": {"nope": "mask"}}, {"types": "card"}):
        with pytest.raises(RedactConfigError):
            RedactConfig.from_config(bad)


# --- label rule -------------------------------------------------------------------------------------------------

def test_redaction_label_rule():
    from agentos.security.pii.redact import redacted_label

    pol = default_policy()
    inbound = Label.untrusted(sources={"trig"}).join(pol.label_for({"card", "email"}))
    assert inbound.confidentiality == "secret" and inbound.base == "internal"
    # only the email is redacted: the card is still in the value, so the label stays secret with pii:card
    lbl = redacted_label(inbound, ["email"], f"card {CARD_SPACED} and [pii:email]", pol, "red")
    assert lbl.confidentiality == "secret" and lbl.tags == frozenset({"pii:card"})
    # both redacted: back to the base, integrity unchanged, provenance records the node
    lbl = redacted_label(inbound, ["card", "email"], "card [pii:card *6467] and [pii:email]", pol, "red")
    assert lbl.confidentiality == "internal" and lbl.integrity == "untrusted" and not lbl.tags
    assert {"trig", "red"} <= set(lbl.sources)
    # never below the base: data that was confidential BEFORE detection stays confidential
    conf = Label.untrusted(confidentiality="confidential").join(pol.label_for({"email"}))
    assert redacted_label(conf, ["email"], "[pii:email]", pol, "red").confidentiality == "confidential"
    # trusted data stays trusted (redaction does not change integrity in either direction)
    tr = Label.trusted().join(pol.label_for({"email"}))
    assert redacted_label(tr, ["email"], "[pii:email]", pol, "red").integrity == "trusted"


def test_base_confidentiality_join_and_roundtrip():
    a = Label.untrusted().join(default_policy().label_for({"card"}))
    b = Label.untrusted(confidentiality="confidential")
    j = a.join(b)
    assert j.confidentiality == "secret" and j.base == "confidential" and "pii:card" in j.tags
    assert Label.from_dict(j.to_dict()) == j
    assert Label.untrusted().base_confidentiality is None  # normalized: base == confidentiality


# --- engine: redact node, auto_redact, tokenized storage ---------------------------------------------------------

@pytest.mark.asyncio
async def test_redact_node_tokenize_and_mask(tmp_path):
    from agentos.engine.flows.proxy import MockTransport
    from agentos.security.pii.tokens import REDACTION_TOKEN_RE, pii_vault_for

    storage = await _storage(tmp_path)
    try:
        outbox = MockTransport()
        flow = _flow("f_red", {"types": ["card", "email"], "modes": {"card": "tokenize", "email": "mask"}})
        st = await _engine(flow, storage, outbox).run(run_id="r1", inputs={"text": f"card {CARD_SPACED} {EMAIL}"})
        assert st.status.value == "succeeded"
        body = json.dumps(outbox.sent_calls)
        assert not _has_card(body) and EMAIL not in body and "[pii:email *@customer-mail.example]" in body
        tok = REDACTION_TOKEN_RE.search(body)
        assert tok and await pii_vault_for(storage).reveal(tok.group(0)) == ("card", CARD_SPACED)
        # the stored events and run record (read from the storage itself, not the engine's PII view) hold no PII
        raw = json.dumps([e.model_dump(mode="json") for e in await storage.events.list("r1", after_seq=0)])
        raw += (await storage.runs.get("r1")).model_dump_json()
        assert not _has_card(raw) and EMAIL not in raw and "[[pii:card:" in raw
        decl = [e for e in await storage.events.list("r1", after_seq=0) if e.type == "declassified"]
        assert decl and decl[0].data["kind"] == "redact" and decl[0].data["removed"]
        red_out = [e for e in await storage.events.list("r1", after_seq=0)
                   if e.type == "node_succeeded" and e.data.get("node_id") == "red"][0]
        assert red_out.data["output_labels"]["text"]["confidentiality"] == "internal"
        assert not red_out.data["output_labels"]["text"].get("tags")
    finally:
        await storage.close()


@pytest.mark.asyncio
async def test_without_redaction_the_card_is_refused(tmp_path):
    from agentos.engine.flows.proxy import MockTransport

    storage = await _storage(tmp_path)
    try:
        outbox = MockTransport()
        st = await _engine(_flow("f_raw", None), storage, outbox).run(run_id="r2", inputs={"text": f"card {CARD}"})
        assert st.status.value == "failed" and outbox.sent_calls == []
        assert not _has_card(str(st.error or "")) and not _has_card((await storage.runs.get("r2")).model_dump_json())
    finally:
        await storage.close()


@pytest.mark.asyncio
async def test_sink_auto_redact_hash(tmp_path):
    from agentos.engine.flows.proxy import MockTransport

    storage = await _storage(tmp_path)
    try:
        outbox = MockTransport()
        flow = _flow("f_auto", None, sink_config={"auto_redact": {"types": ["*"], "mode": "hash"}})
        st = await _engine(flow, storage, outbox).run(run_id="r3", inputs={"text": f"card {CARD} mail {EMAIL}"})
        assert st.status.value == "succeeded", st.error
        body = json.dumps(outbox.sent_calls)
        assert not _has_card(body) and EMAIL not in body and "[pii:card#" in body
        assert "support" not in body and "ops@corp.local" in body  # the pinned recipient is not redacted
        decl = [e for e in await storage.events.list("r3", after_seq=0) if e.type == "declassified"]
        assert decl and decl[0].data["kind"] == "auto_redact"
    finally:
        await storage.close()


@pytest.mark.asyncio
async def test_company_rule_pii_forbid_and_redaction(tmp_path):
    from agentos.engine.flows.proxy import MockTransport

    rules = "rules:\n  - id: no-email\n    kind: forbid\n    match: {pii: [email], sinks: [send_email]}\n"
    storage = await _storage(tmp_path)
    try:
        outbox = MockTransport()
        st = await _engine(_flow("f_rule", None), storage, outbox, rules).run(run_id="r4", inputs={"text": EMAIL})
        assert st.status.value == "failed" and outbox.sent_calls == []
        ev = await storage.events.list("r4", after_seq=0)
        assert any(e.type == "company_rule_blocked" for e in ev)
        flow = _flow("f_rule2", {"types": ["email"]})
        st = await _engine(flow, storage, outbox, rules).run(run_id="r5", inputs={"text": EMAIL})
        assert st.status.value == "succeeded" and len(outbox.sent_calls) == 1
    finally:
        await storage.close()


def test_company_rule_pii_parsing_and_models():
    from agentos.engine.flows.company_rules import RulesDocumentError, allowed_model_providers, parse_rules_yaml

    with pytest.raises(RulesDocumentError):
        parse_rules_yaml("rules:\n  - id: x\n    kind: forbid\n    match: {pii: [creditcard]}\n")
    with pytest.raises(RulesDocumentError):  # restrict_models needs a condition (min_confidentiality or pii)
        parse_rules_yaml("rules:\n  - id: x\n    kind: restrict_models\n    providers: [local]\n")
    rules = parse_rules_yaml("rules:\n  - id: pii-local\n    kind: restrict_models\n    pii: [email]\n"
                             "    providers: [local]\n")
    tagged = Label.untrusted().join(default_policy().label_for({"email"}))
    assert allowed_model_providers(rules, tagged.confidentiality, tagged) == frozenset({"local"})
    plain = Label.untrusted(confidentiality="confidential")
    assert allowed_model_providers(rules, plain.confidentiality, plain) is None


# --- tokens -------------------------------------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_storage_token_roundtrip_and_forged_token_defang(tmp_path):
    from agentos.security.pii.events import FORGED_TOKEN_PREFIX, detokenize_value, tokenize_value
    from agentos.security.pii.tokens import pii_vault_for

    storage = await _storage(tmp_path)
    try:
        vault, pol = pii_vault_for(storage), default_policy()
        # an integer card number is stored as a token too, and read back as the same int
        stored = await tokenize_value({"a": f"pay {CARD}", "n": int(CARD), "label": {"x": CARD}}, pol, vault)
        assert not _has_card(stored["a"]) and isinstance(stored["n"], str) and stored["label"] == {"x": CARD}
        back = await detokenize_value(stored, vault)
        assert back["a"] == f"pay {CARD}" and back["n"] == int(CARD)
        # a storage token that ARRIVES in data (copied from another run's API view) is defanged on write
        tok = await vault.storage_token("card", CARD)
        forged = await tokenize_value(f"see {tok}", pol, vault)
        assert FORGED_TOKEN_PREFIX in forged and not _has_card(await detokenize_value(forged, vault))
        assert "pii" in repr(vault).lower() and CARD not in repr(vault)
    finally:
        await storage.close()


@pytest.mark.asyncio
async def test_token_unreadable_with_another_key(tmp_path):
    from agentos.integrations.notify.store import FileDocs
    from agentos.security.pii.tokens import PiiTokenVault

    docs = FileDocs(tmp_path / "t.json")
    a = PiiTokenVault(docs, os.urandom(32))
    tok = await a.redaction_token("card", CARD)
    assert await a.reveal(tok) == ("card", CARD)
    assert await PiiTokenVault(docs, os.urandom(32)).reveal(tok) is None
    assert CARD not in (tmp_path / "t.json").read_text(encoding="utf-8")


def test_zero_width_and_invisible_characters_are_detected():
    pol = default_policy()
    for text in ("card " + "​".join(CARD), "card " + "⁠".join(CARD_SPACED), f"mail {EMAIL[:5]}‍{EMAIL[5:]}"):
        found = pol.detect(text)
        assert found, text.encode("unicode_escape")
        f = found[0]
        assert text[f.start:f.end].replace("​", "").replace("⁠", "").replace("‍", "") in (
            CARD, CARD_SPACED, EMAIL)


# --- scrubbers ----------------------------------------------------------------------------------------------------

def test_log_scrubber():
    from agentos.security.pii.scrub import install_log_filter, scrub_text

    assert scrub_text(f"card {CARD} mail {EMAIL}") == "card [pii:card] mail [pii:email]"
    install_log_filter()
    rec = logging.getLogger("agentos.test.pii").makeRecord("agentos.test.pii", logging.INFO, __file__, 1,
                                                           "charge %s for %s", (CARD, EMAIL), None)
    assert not _has_card(rec.getMessage()) and EMAIL not in rec.getMessage()
    try:
        raise ValueError(f"bad card {CARD}")
    except ValueError:
        import sys

        rec = logging.getLogger("x").makeRecord("x", logging.ERROR, __file__, 1, "boom", None, sys.exc_info())
    assert not _has_card(rec.exc_text or "")
    # uvicorn's access formatter unpacks record.args: scrubbing keeps the tuple shape when the arguments hold the PII
    rec = logging.getLogger("uvicorn.access").makeRecord(
        "uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
        ("203.0.113.7:5100", "GET", f"/x?mail={EMAIL}", "1.1", 200), None)
    assert isinstance(rec.args, tuple) and len(rec.args) == 5 and rec.args[4] == 200
    assert EMAIL not in rec.getMessage() and "203.0.113.7" not in rec.getMessage()
    # PII in a non-string argument: the message is collapsed into one scrubbed string
    rec = logging.getLogger("x").makeRecord("x", logging.INFO, __file__, 1, "charge %d", (int(CARD),), None)
    assert rec.args is None and not _has_card(rec.getMessage())


def test_loopback_and_unspecified_ips_are_not_pii():
    pol = default_policy()
    for text in ("client 127.0.0.1:8765", "bind 0.0.0.0", "host ::1 up", "listen on :: now",
                 "metadata at 169.254.169.254", "iface fe80::1 up"):
        assert [f.type for f in pol.detect(text)] == [], text
    assert [f.type for f in pol.detect("client 203.0.113.7 logged in")] == ["ip"]
    assert [f.type for f in pol.detect("from 10.20.0.5")] == ["ip"]
    # a Message-ID on the reserved .invalid TLD is not a mailbox
    assert pol.detect("Message-ID: <fb5dcb46247fb84039258c5601aa40ec08b2ab51@agentos.invalid>") == []


def test_audit_details_scrubbed():
    from agentos.governance.audit.chain import build_entry

    e = build_entry(os.urandom(32), None, ts="2026-12-05T00:00:00Z", actor="ada", source="api", action="x.y",
                    target_type="flow", target_id="f", outcome="ok", details={"note": f"refund {CARD}"})
    assert not _has_card(json.dumps(e)) and "[pii:card]" in json.dumps(e)


def test_span_attribute_scrubbed():
    from agentos.governance import telemetry

    _, _, exp, _ = telemetry.setup_in_memory_telemetry()
    if exp is None:
        pytest.skip("OpenTelemetry SDK not installed")
    try:
        with telemetry.RunSpan(run_id="r", flow_id="f", trigger="manual") as run_span:
            with run_span.tool_span("t", "n") as span:
                span.set_attribute("agentos.note", f"card {CARD}")
        attrs = [dict(s.attributes or {}) for s in exp.get_finished_spans()]
        assert attrs and not _has_card(json.dumps(attrs, default=str))
    finally:
        telemetry.reset_telemetry()
