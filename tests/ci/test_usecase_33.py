"""CI test for Use Case 33 (6.6a): master key in an external key manager, with attack inputs (MOCK; AWS KMS emulated
by moto, a dev dependency installed in CI)."""

import asyncio
import importlib.util
import os
from pathlib import Path

import pytest

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "33-kms"


def test_usecase_33_kms():
    pytest.importorskip("moto", reason="moto[kms] is a dev dependency (CI installs it)")
    pytest.importorskip("boto3")
    spec = importlib.util.spec_from_file_location("usecase_33_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
