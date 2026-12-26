"""CrewAI trace collection is off by default behind the agent node, and an operator's explicit choice is kept.

Tracing is a separate CrewAI switch from telemetry (CREWAI_DISABLE_TELEMETRY). AgentOS makes no outbound connection
the operator did not configure, so the engine defaults CREWAI_TRACING_ENABLED to false. Each check runs in a fresh
interpreter because the default is applied at import time.
"""

import os
import subprocess
import sys

CODE = "import os, agentos.engine.flows.engine; print(os.environ.get('CREWAI_TRACING_ENABLED'))"


def _run(extra_env: dict[str, str]) -> str:
    env = {k: v for k, v in os.environ.items() if k != "CREWAI_TRACING_ENABLED"}
    env.update({"AGENTOS_FORBID_REAL_HOME": "1", **extra_env})
    out = subprocess.run([sys.executable, "-c", CODE], capture_output=True, text=True, env=env, timeout=120)
    assert out.returncode == 0, out.stderr
    return out.stdout.strip().splitlines()[-1]


def test_tracing_is_off_by_default():
    assert _run({}) == "false"


def test_operator_choice_is_kept():
    assert _run({"CREWAI_TRACING_ENABLED": "true"}) == "true"
