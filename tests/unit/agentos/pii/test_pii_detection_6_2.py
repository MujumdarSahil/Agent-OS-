"""6.2 Part A: PII detection + labels. All MOCK: synthetic PII generated here (valid checksums, fake values),
FileStorage in tmp, MockTransport, no network, no model download."""

from __future__ import annotations

import importlib.util
import random
from pathlib import Path

import pytest
import pytest_asyncio

from agentos.engine.flows.engine import FlowEngine
from agentos.engine.flows.labels import Label
from agentos.engine.flows.models import FlowDefinition
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.proxy import MockTransport
from agentos.security.pii.corpus import (
    BUSINESS_FP_TARGET, TARGETS, build_corpus, gen_aadhaar, gen_card, gen_gstin, gen_iban, measure,
)
from agentos.security.pii.detectors import detect, gstin_check_char, iban_ok, luhn_ok, verhoeff_check_digit, verhoeff_ok
from agentos.security.pii.events import pii_storage, tag_output_labels
from agentos.security.pii.policy import PiiPolicy, pii_types_of
from agentos.storage import open_storage

R = random.Random(620)
CARD = gen_card(R).replace(" ", "")
IBAN = gen_iban(R).replace(" ", "")
AADHAAR = gen_aadhaar(R)
GSTIN = gen_gstin(R)
INTERNAL = SecurityPolicy(internal_domains={"corp.local"})


def types(text: str) -> list[str]:
    return [f.type for f in detect(text)]


# ------------------------------------------------------------------------------------------------ detectors

@pytest.mark.parametrize("text,expected", [
    ("write to asha.sample7@example.com today", ["email"]),
    ("call +91 98765 43210", ["phone"]),
    ("mobile: 9876543210", ["phone"]),
    ("+44 20 7946 0123 is the office", ["phone"]),
    (f"card {CARD}", ["card"]),
    (f"IBAN {IBAN}", ["iban"]),
    (f"IBAN {IBAN.lower()}", ["iban"]),
    (f"Aadhaar {AADHAAR}", ["aadhaar"]),
    ("PAN ABCPE1234F", ["pan"]),
    (f"GSTIN {GSTIN}", ["gstin"]),
    ("SSN 123-45-6789", ["ssn"]),
    ("passport no. K1234567", ["passport"]),
    ("from 203.0.113.9 and 2001:db8::7", ["ip", "ip"]),
    ("DOB: 12/03/1990", ["dob"]),
    ("ship to 221 Baker Street, Springfield", ["address"]),
])
def test_each_detector_finds_its_type(text, expected):
    assert types(text) == expected


@pytest.mark.parametrize("text", [
    "Order #9876543210 shipped",                 # 10 digits after "order"
    f"SKU {CARD} restocked",                     # Luhn-valid number after "SKU"
    "release v1.2.3.4 is live",                  # version, not an IP
    "standup at 10:30:45",                       # time, not IPv6
    "meeting on 12/03/2026",                     # a date without birth context
    "K1234567 is the locker code",               # passport shape without "passport"
    "Ref 9876543210 and invoice INV-2026-00042",
    "commit 3f9a1c2b7d4e5f60a1b2c3d4e5f60718293a4b5c",
])
def test_business_text_hard_negatives_are_not_pii(text):
    assert types(text) == []


def test_checksums_reject_one_digit_off():
    bad_card = CARD[:-1] + str((int(CARD[-1]) + 1) % 10)
    assert luhn_ok(CARD) and not luhn_ok(bad_card)
    assert types(f"card {bad_card}") == []
    assert iban_ok(IBAN) and not iban_ok(IBAN[:-1] + str((int(IBAN[-1]) + 1) % 10))
    a = AADHAAR.replace(" ", "")
    assert verhoeff_ok(a) and not verhoeff_ok(a[:-1] + str((int(a[-1]) + 1) % 10))
    assert verhoeff_check_digit(a[:-1]) == a[-1]
    wrong = GSTIN[:14] + ("A" if GSTIN[14] != "A" else "B")
    assert gstin_check_char(GSTIN[:14]) == GSTIN[14]
    assert "gstin" not in types(f"GSTIN {wrong}")


def test_finding_repr_never_contains_the_value():
    f = detect("asha.sample7@example.com")[0]
    assert "asha" not in repr(f) and "asha" not in str(f)


def test_gstin_wins_over_its_embedded_pan():
    assert types(f"GSTIN {GSTIN}") == ["gstin"]


# ------------------------------------------------------------------------------------------------ corpus metrics

def test_standard_corpus_meets_the_targets():
    m = measure(build_corpus(tier="standard"))
    per = m["per_type"]
    for t, (p_min, r_min) in TARGETS.items():
        assert per[t]["precision"] >= p_min, (t, per[t])
        assert per[t]["recall"] >= r_min, (t, per[t])
    assert m["business_fp_rate"] <= BUSINESS_FP_TARGET


def test_hard_corpus_is_measured_and_stays_deterministic():
    """The hard tier is REPORTED, not gated (see evidence): it must be reproducible run to run."""
    a = measure(build_corpus(tier="hard", per_type=50, negatives=100))
    b = measure(build_corpus(tier="hard", per_type=50, negatives=100))
    assert a == b
    assert a["per_type"]["card"]["recall"] >= 0.99  # checksum types keep full recall without context words


# ------------------------------------------------------------------------------------------------ labels + policy

def test_label_tags_join_is_union_and_serialization_is_backward_compatible():
    a = Label(tags=frozenset({"pii:email"}))
    b = Label.trusted(confidentiality="secret").join(Label(tags=frozenset({"pii:card"})))
    j = a.join(b)
    assert j.tags == {"pii:email", "pii:card"}
    assert "tags" not in Label.trusted().to_dict()  # pre-6.2 shape when there are no tags
    assert Label.from_dict(j.to_dict()) == j
    assert Label.from_dict({"integrity": "trusted", "confidentiality": "public", "sources": []}).tags == frozenset()


def test_policy_levels_and_monotonicity():
    pol = PiiPolicy()
    assert pol.level_for({"card"}) == "secret" and pol.level_for({"email"}) == "confidential"
    assert pol.level_for({"email", "aadhaar"}) == "secret"
    secret = Label.untrusted(confidentiality="secret")
    tagged = pol.tag_label(secret, {"x": "asha.sample7@example.com"})
    assert tagged.confidentiality == "secret" and tagged.integrity == "untrusted"  # never lowered
    assert pii_types_of(tagged) == {"email"}
    trusted_public = Label.trusted(confidentiality="public")
    t2 = pol.tag_label(trusted_public, f"card {CARD}")
    assert t2.integrity == "trusted" and t2.confidentiality == "secret" and "pii:card" in t2.tags
    assert pol.tag_label(trusted_public, "no pii here") == trusted_public


def test_policy_cannot_set_a_level_below_confidential():
    with pytest.raises(ValueError):
        PiiPolicy(levels={"email": "internal"})
    assert PiiPolicy(levels={"email": "secret"}).level_for({"email"}) == "secret"


def test_policy_from_env(monkeypatch):
    monkeypatch.setenv("AGENTOS_PII_POLICY", '{"levels": {"phone": "secret"}, "enabled": ["phone", "email"]}')
    pol = PiiPolicy.from_env()
    assert pol.level_for({"phone"}) == "secret"
    assert pol.types_in(f"card {CARD} call +91 98765 43210") == {"phone"}


def test_tag_output_labels_per_key_and_star():
    outs = {"a": "asha.sample7@example.com", "b": "nothing", "n": int(CARD)}
    lbls = {"*": Label.untrusted().to_dict(), "b": Label.untrusted().to_dict()}
    new = tag_output_labels(outs, lbls, PiiPolicy())
    assert new["a"]["tags"] == ["pii:email"] and new["a"]["confidentiality"] == "confidential"
    assert "tags" not in new["b"]
    assert new["n"]["tags"] == ["pii:card"] and new["n"]["confidentiality"] == "secret"
    assert new["*"]["tags"] == ["pii:card", "pii:email"] and new["*"]["confidentiality"] == "secret"


def test_pii_storage_wraps_once():
    class S:
        events = object()

    s = S()
    w = pii_storage(s)
    assert pii_storage(w) is w and w.unwrapped is s


# ------------------------------------------------------------------------------------------------ engine

@pytest_asyncio.fixture
async def storage(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    s = await open_storage(str(project), backend="file", vault_path=str(tmp_path / "vault.json"))
    yield s
    await s.close()


def email_flow(to: str) -> FlowDefinition:
    return FlowDefinition(id="pii", entrypoint="trig", nodes={
        "trig": {"id": "trig", "type": "manual_trigger"},
        "send": {"id": "send", "type": "send_email", "pinned_args": {"to": to, "subject": "s"}}},
        edges=[{"source": "trig", "target": "send", "arg_mapping": {"body": "payload"}}])


@pytest.mark.asyncio
async def test_ingestion_tags_trigger_output_and_raises_confidentiality(storage):
    out = MockTransport()
    eng = FlowEngine(email_flow("ops@corp.local"), storage, policy=INTERNAL, transport_registry={"send_email": out})
    st = await eng.run(inputs={"note": "customer asha.sample7@example.com paid", "ok": "x"})
    evs = await storage.events.list(st.run_id)
    trig = next(e for e in evs if e.type == "node_succeeded" and e.data["node_id"] == "trig")
    lbl = Label.model_validate(trig.data["output_labels"]["payload"])
    assert "pii:email" in lbl.tags and lbl.confidentiality == "confidential" and lbl.integrity == "untrusted"
    started = next(e for e in evs if e.type == "run_started")
    assert started.data["input_pii"] == {"note": ["email"]}


@pytest.mark.asyncio
async def test_card_in_payload_makes_it_secret_and_external_send_is_refused(storage):
    """Card -> secret; secret to an external email sink is the existing sink violation (rule unchanged)."""
    out = MockTransport()
    eng = FlowEngine(email_flow("ops@corp.local"), storage, policy=INTERNAL, transport_registry={"send_email": out})
    st = await eng.run(inputs={"body": f"card {CARD}"})
    assert out.sent_calls == []
    evs = await storage.events.list(st.run_id)
    assert not any(e.type == "sink_committed" for e in evs)
    assert "secret" in " ".join(str(e.data) for e in evs if e.type in ("node_failed", "sink_rule_violated")).lower()


@pytest.mark.asyncio
async def test_same_flow_without_pii_still_sends(storage):
    """Control: the refusal above comes from the PII label, not from the flow."""
    out = MockTransport()
    eng = FlowEngine(email_flow("ops@corp.local"), storage, policy=INTERNAL, transport_registry={"send_email": out})
    await eng.run(inputs={"body": "quarterly numbers attached"})
    assert len(out.sent_calls) == 1


# ------------------------------------------------------------------------------------------------ NER (optional)

@pytest.mark.skipif(importlib.util.find_spec("spacy") is None, reason="optional extra pii-ner (spaCy) not installed")
def test_optional_ner_finds_names():
    from agentos.security.pii.ner import NerUnavailable, load_ner

    try:
        ner = load_ner()
    except NerUnavailable as exc:
        pytest.skip(str(exc))
    assert "name" in [f.type for f in detect("Please call Asha Sample tomorrow.", ner=ner)]
