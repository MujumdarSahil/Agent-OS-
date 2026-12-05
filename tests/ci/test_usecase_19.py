"""CI test for Use Case 19 (5.1 Part B): GitHub issue sink with look-alike repositories refused, Outlook send through a
Microsoft 365 connection, and a generic OAuth2 API whose token never reaches events and is dropped on a cross-host
redirect, all against a LOCAL fake provider (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "19-github-outlook-generic"


def test_usecase_19_github_outlook_generic():
    spec = importlib.util.spec_from_file_location("usecase_19_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
