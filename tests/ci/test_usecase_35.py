"""CI test for Use Case 35 (6.6-pre): server mode behind a reverse proxy (MOCK, in-process, temp home)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "35-server-mode"


def test_usecase_35_server_mode():
    spec = importlib.util.spec_from_file_location("usecase_35_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
