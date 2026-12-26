"""CI test for Use Case 36: SEO keyword report through an OpenSEO-compatible MCP server over HTTP (MOCK, stand-in
server on 127.0.0.1, scripted model, recorded outbox)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "36-seo-keyword-report"


def test_usecase_36_seo_keyword_report():
    spec = importlib.util.spec_from_file_location("usecase_36_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
