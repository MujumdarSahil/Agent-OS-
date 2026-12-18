"""CI test for Use Case 23 (5.4): kb-assistant official pack (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "23-pack-kb-assistant"


def test_usecase_23_pack_kb_assistant():
    spec = importlib.util.spec_from_file_location("usecase_23_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
