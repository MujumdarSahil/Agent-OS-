"""CI test for Use Case 21 (5.3): packs v2 + SKILL.md importer: benign skill installs as drafts and its tests pass;
hidden exfil instructions are flagged, scripts never run, the flow stays blocked; widening upgrade needs re-approval (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "21-packs"


def test_usecase_21_packs():
    spec = importlib.util.spec_from_file_location("usecase_21_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
