"""CI test for Use Case 34 (6.6b): Helm chart renders a hardened AgentOS deployment and refuses unsafe settings
(MOCK: `helm template`, no cluster; the LIVE kind run is deploy/helm/ci/kind_smoke.py in the helm-kind CI job).
Needs the `helm` binary: CI installs it in the python-ci job."""

import asyncio
import importlib.util
import os
import shutil
from pathlib import Path

import pytest

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "34-kubernetes"


def test_usecase_34_kubernetes():
    if not shutil.which("helm"):
        pytest.skip("helm binary not on PATH (CI installs it; see docs/KUBERNETES.md)")
    spec = importlib.util.spec_from_file_location("usecase_34_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
