"""CI test for Use Case 20 (5.2): ticket reply approved from Slack through the shared decide path; spoofing ticket
text renders inert, a forged unsigned click and an unlinked Slack user are refused (MOCK, LOCAL fake provider)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "20-remote-approvals"


def test_usecase_20_remote_approvals():
    spec = importlib.util.spec_from_file_location("usecase_20_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
