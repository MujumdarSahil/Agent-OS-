"""CI test for Use Case 25 (5.4): meeting-notes-to-tasks official pack (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = (
    Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "25-pack-meeting-notes-to-tasks"
)


def test_usecase_25_pack_meeting_notes_to_tasks():
    spec = importlib.util.spec_from_file_location("usecase_25_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
