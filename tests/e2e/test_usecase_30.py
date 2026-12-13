"""CI test for Use Case 30 (6.4): OIDC SSO + local MFA, with attack inputs (MOCK, fake IdP, throwaway keys)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "30-sso"


def test_usecase_30_sso():
    spec = importlib.util.spec_from_file_location("usecase_30_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
