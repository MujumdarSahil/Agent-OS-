"""CI test for Use Case 39: admin password sign-in and self sign-up with admin approval, with attack inputs (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "39-sign-up-approval"


def test_usecase_39_sign_up_approval():
    spec = importlib.util.spec_from_file_location("usecase_39_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
