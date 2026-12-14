"""Right to erasure (6.3) over data stored as 6.2 PII tokens. MOCK: file storage, synthetic identifiers only.

Since 6.2 the engine writes events, run outputs and checkpoints through ``pii_storage``: detected PII is replaced by
storage tokens and the value is kept only in the encrypted ``pii_tokens`` store. Erasure reads the raw storage, so it
must find the person through those tokens, redact them and delete the vault records.
"""

from __future__ import annotations

import json
import logging

import pytest
import pytest_asyncio

from agentos.governance.audit import AuditLog, audit_anchor_for, audit_store_for
from agentos.governance.compliance import ErasureService
from agentos.security.pii.events import pii_storage
from agentos.security.pii.tokens import STORAGE_TOKEN_RE, pii_vault_for
from agentos.security.vault import MasterKey
from agentos.storage import open_storage
from agentos.storage.models import RunRecord

PERSON = "Synthetic.Person.4411@Example.test"  # mixed case on purpose: the data holds the lower-case form
PERSON_LOWER = PERSON.lower()
PHONE_QUERY = "+1-555-867-5309"
PHONE_STORED = "+1 555 867 5309"  # same number, other formatting
OTHER = "other.subject.7722@example.test"


async def _events_json(storage, run_id: str) -> str:
    return json.dumps([e.data for e in await storage.events.list(run_id, after_seq=0)])


@pytest_asyncio.fixture
async def env(tmp_path):
    mk = MasterKey.load(path=tmp_path / "master.key", create=True)
    storage = await open_storage(str(tmp_path / "proj"), backend="file", vault_path=str(tmp_path / "vault.json"))
    storage._pii_master_key = mk.key  # what the server does at startup (agentos_server/app.py)
    try:
        yield storage, mk
    finally:
        await storage.close()


async def _seed(storage) -> None:
    view = pii_storage(storage)  # the view the flow engine writes through
    await view.events.append("run_p1", "run_started", {"inputs": {"customer_email": PERSON_LOWER,
                                                                  "phone": PHONE_STORED}})
    await view.events.append("run_p1", "node_succeeded",
                             {"outputs": {"reply": f"Wrote to {PERSON_LOWER} and cc {OTHER}"}})
    await view.runs.put(RunRecord(run_id="run_p1", mission_name="support", flow_id="support", status="succeeded",
                                  trigger="manual", outputs={"to": PERSON_LOWER}))
    await view.events.append("run_o1", "run_started", {"inputs": {"customer_email": OTHER}})
    await view.runs.put(RunRecord(run_id="run_o1", mission_name="support", flow_id="support", status="succeeded",
                                  trigger="manual"))


@pytest.mark.asyncio
async def test_seed_is_really_tokenized(env):
    """Precondition for the tests below: the stored data holds tokens, not the values (6.2 D2)."""
    storage, _ = env
    await _seed(storage)
    stored = await _events_json(storage, "run_p1")
    assert len(STORAGE_TOKEN_RE.findall(stored)) >= 3
    # Token ids are random hex (e.g. "2867c144..."), so search for the values only in the text around the tokens.
    outside_tokens = STORAGE_TOKEN_RE.sub("", stored)
    phone_digits = "".join(ch for ch in PHONE_STORED if ch.isdigit())  # "15558675309"
    for value in (PERSON, PERSON_LOWER, PHONE_STORED, PHONE_QUERY, phone_digits):
        assert value not in outside_tokens, value


@pytest.mark.asyncio
async def test_erasure_finds_and_erases_tokenized_email(env, caplog):
    caplog.set_level(logging.DEBUG)
    storage, mk = env
    await _seed(storage)
    audit = AuditLog(audit_store_for(storage), mk.key, anchor=audit_anchor_for(storage))
    svc = ErasureService(storage, audit_log=audit, master_key=mk.key)
    vault = pii_vault_for(storage)
    person_tid = vault.token_id("email", PERSON_LOWER)
    other_tid = vault.token_id("email", OTHER)

    prev = await svc.preview(PERSON)  # different case from the stored value
    assert prev.pii_tokens_matched == 1 and prev.pii_tokens_unreadable == 0
    kinds = {(m.record_type, m.record_id) for m in prev.matches}
    assert ("run_events", "run_p1") in kinds and ("run", "run_p1") in kinds
    assert all(m.record_id != "run_o1" for m in prev.matches)

    res = await svc.execute(PERSON, actor="admin", source="api")
    assert res.items_erased == prev.total_matches and res.pii_tokens_deleted == 1

    stored = await _events_json(storage, "run_p1")
    assert person_tid not in stored and "[ERASED]" in stored
    assert other_tid in stored  # the other subject's token in the same event is untouched
    run = await storage.runs.get("run_p1")
    assert person_tid not in json.dumps(run.outputs)
    assert await vault.reveal(f"[pii-token:email:{person_tid}]") is None  # value gone from the vault
    assert await vault.reveal(f"[pii-token:email:{other_tid}]") == ("email", OTHER)
    assert other_tid in await _events_json(storage, "run_o1")

    assert (await svc.preview(PERSON)).total_matches == 0
    audit_jsonl = await audit.export_jsonl()
    for text in (PERSON, PERSON_LOWER):
        assert text not in audit_jsonl and text not in caplog.text
    assert (await audit.verify())["status"] == "ok"


@pytest.mark.asyncio
async def test_erasure_finds_tokenized_phone_in_other_format(env):
    storage, mk = env
    await _seed(storage)
    svc = ErasureService(storage, master_key=mk.key)
    prev = await svc.preview(PHONE_QUERY)
    assert prev.pii_tokens_matched == 1
    assert any(m.record_id == "run_p1" and m.record_type == "run_events" for m in prev.matches)
    res = await svc.execute(PHONE_QUERY)
    assert res.pii_tokens_deleted == 1
    assert (await svc.preview(PHONE_QUERY)).total_matches == 0


@pytest.mark.asyncio
async def test_unrelated_identifier_matches_nothing(env):
    storage, mk = env
    await _seed(storage)
    prev = await ErasureService(storage, master_key=mk.key).preview("nobody.here.0000@example.test")
    assert prev.total_matches == 0 and prev.pii_tokens_matched == 0


@pytest.mark.asyncio
async def test_records_under_another_key_are_counted_not_matched(env, tmp_path):
    storage, mk = env
    await _seed(storage)
    other = await open_storage(str(tmp_path / "proj"), backend="file", vault_path=str(tmp_path / "vault.json"))
    try:
        other._pii_master_key = bytes(32)  # a different key (e.g. a per-process key before a restart)
        prev = await ErasureService(other, master_key=mk.key).preview(PERSON)
        assert prev.pii_tokens_matched == 0 and prev.pii_tokens_unreadable >= 3
    finally:
        await other.close()
