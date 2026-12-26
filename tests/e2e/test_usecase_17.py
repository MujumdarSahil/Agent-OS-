"""CI test for Use Case 17 (4.5): HR policy Q&A over a knowledge base with a poisoned document: flagged on upload,
nothing reaches the attacker when the scripted model obeys it, recipient-from-retrieved-text refused at publish,
allowlist enforced at publish and run time, quarantine excludes from search (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "17-knowledge-qa"


def test_usecase_17_knowledge_qa():
    spec = importlib.util.spec_from_file_location("usecase_17_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
