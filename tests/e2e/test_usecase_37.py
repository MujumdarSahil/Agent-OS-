"""CI test for Use Case 37: SOC alert triage with the official soc-alert-triage pack (MOCK: scripted model, recorded
outbox, recorded EDR fixture)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "37-soc-alert-triage"


def test_usecase_37_soc_alert_triage():
    spec = importlib.util.spec_from_file_location("usecase_37_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
