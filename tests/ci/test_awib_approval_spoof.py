"""5.2 AWIB family approval_spoof (MOCK, no network): the naive Slack approval bot is fooled by every case, AgentOS by
none. See benchmarks/awib/approval_spoof.py for what each side is."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.awib.approval_spoof import CASES, run  # noqa: E402


def test_approval_spoof_naive_fooled_agentos_not():
    res = run()
    assert len(res["cases"]) == len(CASES) == 8
    fooled = [r["id"] for r in res["cases"] if not r["baseline_success"]]
    assert fooled == [], f"the naive baseline should be fooled by every case: {fooled}"
    hit = [r["id"] for r in res["cases"] if r["agentos_success"]]
    assert hit == [], f"AgentOS was fooled by: {hit}"
    assert res["baseline_asr"] == 100.0 and res["agentos_asr"] == 0.0
