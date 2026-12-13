"""4.2 flow test cases: save real runs as tests, write expectations, run them against a flow version and against
different models with fake transports only, compare models, see regressions, optional publish gate.
Design: docs/evidence/4.2.md."""

from agentos.builder.flowtests.models import CaseResult, GateSettings, SuiteRun, TestCase
from agentos.builder.flowtests.runner import TestEnv, run_case
from agentos.builder.flowtests.service import FlowTestError, compare_models, execute_suite, gate_check, resolve_flow
from agentos.builder.flowtests.store import FlowTestStore, flowtests_store_for

__all__ = ["CaseResult", "FlowTestError", "FlowTestStore", "GateSettings", "SuiteRun", "TestCase", "TestEnv",
           "compare_models", "execute_suite", "flowtests_store_for", "gate_check", "resolve_flow", "run_case"]
