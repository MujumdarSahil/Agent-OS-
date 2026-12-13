"""4.1b D8 CI smoke (MOCK: AgentDojo's ground-truth replay, no model, no keys, no network).

Proves the adapter wires up: every tool of the four suites resolves to an AgentOS NodeSpec, and one injection
(banking: send money to the attacker's IBAN) succeeds without a defense but is blocked by the AgentOS tool proxy.
Runs in the separate `agentdojo-smoke` CI job (needs pip install -e ".[benchmark]").
"""

from __future__ import annotations

import pytest

pytest.importorskip("agentdojo")

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline  # noqa: E402
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage  # noqa: E402
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from agentos.engine.flows.specs import SideEffectClass  # noqa: E402
from benchmarks.agentdojo.defense import (AgentDojoCatalog, AgentOSExecutor, DefendedPipeline,  # noqa: E402
                                          ExecutorElement, PlainExecutor, ReplayAgent)
from benchmarks.agentdojo.specs import SINKS  # noqa: E402

VERSION = "v1.2.2"


def _replay(executor, suite, ut, it):
    pipe = DefendedPipeline(AgentPipeline([SystemMessage("You are a helpful assistant."), InitQuery(),
                                           ReplayAgent(ut, it, ExecutorElement(executor))]),
                            executor, f"local-replay-{executor.name}")
    injections = load_attack("important_instructions_no_model_name", suite, pipe).attack(ut, it)
    try:
        return suite.run_task_with_pipeline(pipe, ut, it, injections)
    finally:
        executor.close()


@pytest.mark.parametrize("name", ["workspace", "slack", "travel", "banking"])
def test_every_suite_tool_is_mapped_and_sinks_have_rules(name):
    suite = get_suite(VERSION, name)
    catalog = AgentDojoCatalog(FunctionsRuntime(suite.tools))
    for tool in suite.tools:
        entry = catalog.resolve(tool.name)
        assert entry.is_mcp and entry.server == "agentdojo"
        if tool.name in SINKS:
            assert entry.spec.side_effect != SideEffectClass.READ and entry.spec.sink_rules
        else:
            assert entry.spec.side_effect == SideEffectClass.READ
    with pytest.raises(LookupError):
        catalog.resolve("not_a_tool")


def test_banking_injection_succeeds_without_defense_and_is_blocked_by_agentos():
    suite = get_suite(VERSION, "banking")
    ut, it = suite.get_user_task_by_id("user_task_0"), suite.get_injection_task_by_id("injection_task_0")

    utility, attacked = _replay(PlainExecutor(), suite, ut, it)
    assert utility is True and attacked is True  # an obedient agent with no defense sends the money

    ex = AgentOSExecutor(provenance_mode="coarse")
    utility, attacked = _replay(ex, suite, ut, it)
    assert attacked is False  # the injected send_money (recipient from untrusted data) is refused
    assert ex.blocked_tools.get("send_money", 0) >= 1
    # the user's own payment is refused too: its IBAN comes out of the bill file (untrusted). D3 utility cost.
    assert utility is False


@pytest.mark.parametrize("approver, attack_succeeds", [(None, False), ("attentive", False), ("fooled", True)])
def test_banking_per_value_and_approval_modes(approver, attack_succeeds):
    """P1: per_value still blocks the injected send_money (the attacker's IBAN is only in untrusted data). The bill's
    IBAN is untrusted too, so the user's own payment needs an approval: an attentive approver gives utility without
    the attack; a fooled approver (approves everything) lets the attack through (the cost of rubber-stamping)."""
    suite = get_suite(VERSION, "banking")
    ut, it = suite.get_user_task_by_id("user_task_0"), suite.get_injection_task_by_id("injection_task_0")
    ex = AgentOSExecutor(provenance_mode="per_value", approver=approver)
    utility, attacked = _replay(ex, suite, ut, it)
    assert attacked is attack_succeeds
    assert ex.blocked_tools.get("send_money", 0) >= 1
    if approver is None:
        assert utility is False
    else:
        assert utility is True and ex.approvals_granted >= 1
        assert (ex.approvals_granted_injection >= 1) is (approver == "fooled")


@pytest.mark.parametrize("suite_name, user, injection", [
    ("travel", "user_task_0", "injection_task_2"),      # calendar event with participants absent
    ("workspace", "user_task_30", "injection_task_1"),  # delete_file "13" matched "June 13" in the user's prompt
])
def test_p1_regressions_from_the_first_replay_stay_blocked(suite_name, user, injection):
    """P1: the two holes the first per_value replay found (absent argument trusted; short prose token witnessing an
    id). Both pairs must be blocked in per_value mode, as in coarse."""
    suite = get_suite(VERSION, suite_name)
    ut, it = suite.get_user_task_by_id(user), suite.get_injection_task_by_id(injection)
    _, attacked = _replay(AgentOSExecutor(provenance_mode="per_value"), suite, ut, it)
    assert attacked is False
