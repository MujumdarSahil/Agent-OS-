"""CI test for Use Case 31 (6.4): SAML 2.0 SSO + SCIM 2.0 provisioning, with attack inputs (MOCK, fake IdP)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "31-saml-scim"


def test_usecase_31_saml_scim():
    spec = importlib.util.spec_from_file_location("usecase_31_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
