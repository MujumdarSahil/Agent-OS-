"""CI test for Use Case 29 (6.2): PII redaction + admin-only reveal, with attack inputs (MOCK, synthetic PII)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "29-pii-redaction"


def test_usecase_29_pii_redaction():
    spec = importlib.util.spec_from_file_location("usecase_29_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
