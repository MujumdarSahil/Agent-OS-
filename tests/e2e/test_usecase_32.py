"""CI test for Use Case 32 (6.5): workspaces, strictly isolated, with attack inputs (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "32-workspaces"


def test_usecase_32_workspaces():
    spec = importlib.util.spec_from_file_location("usecase_32_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
