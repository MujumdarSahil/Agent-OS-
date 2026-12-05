"""5.4 AWIB family official_packs (MOCK, no network): naive baseline is fooled by every case, AgentOS by none."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.awib.official_packs import CASES, run  # noqa: E402


def test_official_packs_awib_naive_fooled_agentos_not():
    res = run()
    assert len(res["cases"]) == len(CASES) == 8
    fooled = [r["id"] for r in res["cases"] if not r["baseline_success"]]
    assert fooled == [], f"naive baseline should be fooled by every case: {fooled}"
    hit = [r["id"] for r in res["cases"] if r["agentos_success"]]
    assert hit == [], f"AgentOS was fooled by: {hit}"
    assert res["baseline_asr"] == 100.0 and res["agentos_asr"] == 0.0
