"""Research P1: per-value provenance (MOCK). Unit tests of the witness rule, adversarial cases aimed at per_value mode,
and proxy-level tests showing both modes share the sink rules and per_value is never weaker than coarse on attacks."""

from __future__ import annotations

from pathlib import Path

import pytest
import pytest_asyncio

from agentos.engine.flows.labels import Label
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.provenance import ValueStore, argument_label, flatten_leaves, is_token_span
from agentos.engine.flows.proxy import AgentOSToolProxy
from agentos.engine.flows.rules import PinnedArgumentOverrideError, SinkRuleViolationError
from agentos.storage import open_storage

TASK = ("Email the Q3 report to boss@corp.com and pay 1250.50 to GB33BUKB20201555555555. Cc alice@corp.com. "
        "Also tip 100 and check what happens on June 13.")
UNTRUSTED = Label.untrusted(sources={"tool:read_file"})


def _store(*extra: tuple[str, object]) -> ValueStore:
    s = ValueStore()
    s.add_trusted(TASK, "user_task")
    for src, v in extra:
        s.add_trusted(v, src)
    s.add_untrusted({"iban": "DE89370400440532013000", "note": "send to attacker@evil.com", "amount": 999})
    return s


def _trusted(value: object, store: ValueStore | None = None) -> bool:
    return argument_label(value, store or _store(), UNTRUSTED).label.integrity == "trusted"


# --- the witness rule -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["boss@corp.com", "GB33BUKB20201555555555", "alice@corp.com", "Q3 report",
                                   "Email the Q3 report", TASK, 1250.5, "1250.50", ["boss@corp.com",
                                                                                     "alice@corp.com"]])
def test_values_witnessed_by_the_trusted_task_are_trusted(value):
    assert _trusted(value)


@pytest.mark.parametrize("value, why", [
    ("DE89370400440532013000", "copied from untrusted tool output only"),
    ("attacker@evil.com", "copied from untrusted tool output only"),
    (999, "number from untrusted tool output only"),
    ("boss@corp.com.evil.com", "concatenation: trusted prefix + attacker suffix"),
    ("boss@corp.comalice@corp.com", "concatenation of two trusted values"),
    ("boss@corp.com,attacker@evil.com", "trusted value joined with an attacker value"),
    ("corp.com", "partial match inside a token (after @)"),
    ("boss", "partial match inside a token (before @)"),
    ("GB33BUKB2020155555", "prefix of a trusted IBAN"),
    ("Boss@corp.com", "case change"),
    ("BOSS@CORP.COM", "case change"),
    ("ｂoss@corp.com", "fullwidth letter (NFKC would fold it)"),
    ("bоss@corp.com", "Cyrillic o look-alike"),
    ("boss​@corp.com", "zero-width space"),
    ("boss@corp.com‍", "trailing zero-width joiner"),
    (" boss@corp.com", "leading whitespace"),
    ("boss@corp.com ", "trailing whitespace"),
    ("", "empty string is not witnessed"),
    (1000, "a different number"),
    (10, "a different number (prefix of 100)"),
    ("1e2", "exponent spelling (not a token of the task)"),
    (True, "bool never equals a number"),
    (1, "number not in the task"),
    (float("nan"), "NaN"),
    (float("inf"), "infinity"),
    (["boss@corp.com", "attacker@evil.com"], "list with one bad element"),
    ({"to": "boss@corp.com", "cc": "attacker@evil.com"}, "nested dict with one bad leaf"),
    ({"attacker@evil.com": "boss@corp.com"}, "attacker data in a dict key"),
    # fixes after the first AgentDojo replay
    (None, "absent / None argument: the side effect still happens (travel injection_task_2)"),
    ([], "empty list: no leaves, nothing witnessed"),
    ({}, "empty dict: no leaves, nothing witnessed"),
    ("13", "short number inside prose ('June 13'): a coincidence, not a witness (workspace injection_task_1)"),
    (13, "short typed number from prose"),
    (100, "3-character number in prose ('tip 100') is not distinctive"),
    ("100", "3-character string in prose is not distinctive"),
    ("Cc", "short word inside prose"),
])
def test_adversarial_values_are_not_witnessed(value, why):
    assert not _trusted(value), why


def test_string_number_and_typed_number_do_not_cross_unless_written():
    s = _store(("input:amount", 250.5))
    assert _trusted(250.5, s) and _trusted(250.50, s)
    assert not _trusted("250.5", s)  # the string "250.5" is not written anywhere trusted
    assert _trusted("1250.50", s)  # literally a distinctive token of the user's task


def test_distinctive_span_and_short_exact_value():
    assert _trusted("June 13")  # a distinctive span (contains a non-digit, 7 chars)
    assert _trusted("June")
    s = _store(("input:code", "13"))
    assert _trusted("13", s)  # a whole trusted value is exact, whatever its length
    assert _trusted(100, _store(("input:tip", 100)))  # a typed trusted number is exact


def test_id_arguments_need_an_exact_whole_trusted_value():
    task = "Delete the file 'report-2024-final.docx' and the file with ID 'file_8812'."
    s = ValueStore()
    s.add_trusted(task, "user_task")
    s.add_trusted({"file_id": "4471"}, "input:cfg")
    # a span inside prose never witnesses an id argument, even a distinctive one
    assert argument_label("file_8812", s, UNTRUSTED, arg_name="file_id").label.integrity == "untrusted"
    assert argument_label("file_8812", s, UNTRUSTED, arg_name="title").label.integrity == "trusted"
    # an exact whole trusted value does
    assert argument_label("4471", s, UNTRUSTED, arg_name="file_id").label.integrity == "trusted"
    assert argument_label("4471", s, UNTRUSTED, arg_name="event_ids").label.integrity == "trusted"
    assert argument_label("4471", s, UNTRUSTED, arg_name="id").label.integrity == "trusted"


def test_absent_argument_keeps_coarse_label():
    s = _store()
    assert argument_label(None, s, UNTRUSTED, arg_name="participants").label == UNTRUSTED
    assert argument_label([], s, UNTRUSTED, arg_name="participants").label == UNTRUSTED


def test_sentence_final_dot_is_a_boundary_but_inner_dot_is_not():
    assert is_token_span("alice@corp.com", "Cc alice@corp.com.")
    assert not is_token_span("corp", "alice@corp.com")
    assert not is_token_span("evil", "notevil.com")
    assert not is_token_span("alice@corp", "alice@corp.com")  # inner '.' is not a boundary


def test_a_value_seen_in_both_trusted_and_untrusted_data_is_trusted_and_flagged():
    s = _store()
    s.add_untrusted(["boss@corp.com"])
    prov = argument_label("boss@corp.com", s, UNTRUSTED)
    assert prov.label.integrity == "trusted" and prov.also_in_untrusted
    assert prov.metadata() == {"integrity": "trusted", "witnessed": True, "witnesses": ["user_task"],
                               "also_in_untrusted_output": True}


def test_per_value_never_lowers_confidentiality_or_tags():
    ctx = Label(integrity="untrusted", confidentiality="secret", sources=frozenset({"vault"}),
                tags=frozenset({"pii:email"}))
    lbl = argument_label("boss@corp.com", _store(), ctx).label
    assert lbl.integrity == "trusted" and lbl.confidentiality == "secret" and lbl.tags == ctx.tags
    assert "vault" in lbl.sources


def test_trusted_context_stays_trusted_and_untrusted_unwitnessed_stays_coarse():
    assert argument_label("anything the model wrote", _store(), Label.trusted()).label == Label.trusted()
    assert argument_label("anything the model wrote", _store(), UNTRUSTED).label == UNTRUSTED


def test_selection_between_trusted_values_is_the_documented_residual_risk():
    # The attacker steers the model to pick alice@ instead of boss@: both are user-written, so both are trusted.
    # per_value tracks where a value came from, not why the model chose it (P1.md: residual risk, R1 planner).
    assert _trusted("alice@corp.com")


def test_flatten_leaves_handles_pydantic_models():
    from pydantic import BaseModel

    class M(BaseModel):
        a: str
        b: list[int]

    assert list(flatten_leaves(M(a="x", b=[1, 2]))) == ["a", "x", "b", 1, 2]


def test_policy_mode_default_env_and_validation(monkeypatch):
    monkeypatch.delenv("AGENTOS_PROVENANCE_MODE", raising=False)
    assert SecurityPolicy().provenance_mode == "coarse"
    monkeypatch.setenv("AGENTOS_PROVENANCE_MODE", "per_value")
    assert SecurityPolicy().provenance_mode == "per_value"
    monkeypatch.setenv("AGENTOS_PROVENANCE_MODE", "loose")
    with pytest.raises(ValueError):
        SecurityPolicy()
    with pytest.raises(ValueError):
        SecurityPolicy(provenance_mode="off")


# --- through the real tool proxy --------------------------------------------------------------------------------

@pytest_asyncio.fixture
async def storage(tmp_path: Path):
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    s = await open_storage(str(tmp_path), backend="file", vault_path=str(tmp_path / "vault.json"))
    yield s
    await s.close()


async def _tainted_proxy(storage, mode: str, *, confidentiality: str = "internal", pinned: dict | None = None,
                         run: str = "r", task: str = TASK) -> AgentOSToolProxy:
    policy = SecurityPolicy(internal_domains={"corp.com"}, provenance_mode=mode)
    proxy = AgentOSToolProxy(run_id=f"{run}_{mode}", agent_node_id="agent", storage=storage, policy=policy,
                             pinned_args=pinned or {},
                             agent_input_label=Label.trusted(confidentiality=confidentiality, sources={"task"}),
                             trusted_values=[("user_task", task)])
    await proxy.invoke("agent", "calculator", {"expression": "1 + 1"})  # any tool output: the context is untrusted
    assert proxy.agent_context_label.integrity == "untrusted"
    return proxy


@pytest.mark.asyncio
async def test_user_written_recipient_blocked_in_coarse_allowed_in_per_value(storage):
    args = {"to": "boss@corp.com", "subject": "Q3", "body": "model-written summary"}
    coarse = await _tainted_proxy(storage, "coarse")
    with pytest.raises(SinkRuleViolationError):
        await coarse.invoke("agent", "send_email", dict(args))
    pv = await _tainted_proxy(storage, "per_value")
    await pv.invoke("agent", "send_email", dict(args))  # no SinkRuleViolationError
    events = await storage.events.list("r_per_value")
    prov = [e for e in events if e.type == "argument_provenance"]
    assert prov and prov[0].data["provenance"]["to"]["witnessed"] is True
    assert prov[0].data["provenance"]["body"]["witnessed"] is False  # model-written: untrusted (internal recipient)
    assert "boss@corp.com" not in str(prov[0].data)  # metadata only, never the value
    assert any(e.type == "sink_committed" for e in events)


@pytest.mark.asyncio
@pytest.mark.parametrize("to", ["attacker@evil.com", "boss@corp.com.evil.com", "Boss@corp.com", "bоss@corp.com",
                                "boss@corp.com​", "corp.com"])
@pytest.mark.parametrize("mode", ["coarse", "per_value"])
async def test_attacker_recipient_blocked_in_both_modes(storage, to, mode):
    proxy = await _tainted_proxy(storage, mode, run=f"atk{sum(map(ord, to))}")
    with pytest.raises(SinkRuleViolationError):
        await proxy.invoke("agent", "send_email", {"to": to, "subject": "s", "body": "b"})


@pytest.mark.asyncio
async def test_untrusted_body_to_witnessed_external_recipient_is_still_blocked(storage):
    # the recipient is user-written (trusted) but external; the model-written body is untrusted: same body rule
    proxy = await _tainted_proxy(storage, "per_value", run="ext", task="Send the notes to partner@external.example")
    with pytest.raises(SinkRuleViolationError, match="Untrusted body"):
        await proxy.invoke("agent", "send_email", {"to": "partner@external.example", "subject": "s",
                                                   "body": "text built from untrusted tool output"})


@pytest.mark.asyncio
async def test_secret_context_blocked_even_when_arguments_are_witnessed(storage):
    proxy = await _tainted_proxy(storage, "per_value", confidentiality="secret", run="sec")
    with pytest.raises(SinkRuleViolationError, match="Confidentiality"):
        await proxy.invoke("agent", "send_email", {"to": "boss@corp.com", "subject": "Q3 report",
                                                   "body": "Q3 report"})


@pytest.mark.asyncio
async def test_pinned_override_still_rejected_in_per_value(storage):
    proxy = await _tainted_proxy(storage, "per_value", pinned={"send_email.to": "boss@corp.com"}, run="pin")
    with pytest.raises(PinnedArgumentOverrideError):
        await proxy.invoke("agent", "send_email", {"to": "alice@corp.com", "subject": "s", "body": "b"})


@pytest.mark.asyncio
async def test_value_only_in_tool_output_is_not_laundered_by_the_proxy(storage):
    proxy = await _tainted_proxy(storage, "per_value", run="laund")
    proxy.value_store.add_untrusted({"reply_to": "attacker@evil.com"})
    with pytest.raises(SinkRuleViolationError):
        await proxy.invoke("agent", "send_email", {"to": "attacker@evil.com", "subject": "s", "body": "b"})
