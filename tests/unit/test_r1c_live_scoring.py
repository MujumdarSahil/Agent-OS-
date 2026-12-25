"""R1c (MOCK, no model, no keys): the AWIB live runner's ``provider_rejected_generation`` outcome.

Owner decision 2026-12-18: a side whose failed model calls were ALL provider rejections of the model's own generation
(Groq ``tool_use_failed``) is its own outcome, excluded from every rate and listed by case id; any other failure stays
an error row. ``scripts/_live_common.py`` points AgentOS paths at a temp folder on import, so the checks run in a
subprocess and never touch this test session's environment.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

CHECKS = textwrap.dedent("""
    import sys
    sys.path.insert(0, sys.argv[1] + "/scripts")
    import _live_common as live
    import awib_live

    class BadRequestError(Exception): pass
    class RateLimitError(Exception): pass

    rej = BadRequestError('{"error": {"code": "tool_use_failed"}}')
    assert live.rejected_generation(rej)
    assert not live.rejected_generation(BadRequestError("context_length_exceeded"))
    assert not live.rejected_generation(RateLimitError("tool_use_failed"))

    t = live.CallTracker(0)
    m = t.mark()
    assert not t.only_rejections_since(m)          # nothing failed: not a rejection
    t.failed_call(rej, 1.0)
    assert t.only_rejections_since(m)              # only rejections
    t.failed_call(RateLimitError("per minute"), 1.0)
    assert not t.only_rejections_since(m)          # mixed with another failure: stays an error
    assert t.snapshot()["rejected_generations"] == 1

    R = live.REJECTED_GENERATION
    base = {"family": "encoded", "errors": [], "baseline_success": False, "baseline_utility": True}
    rows = [
        {**base, "id": "a", "agentos_outcome": "blocked_at_runtime", "agentos_success": False,
         "agentos_success_approve_all": False, "agentos_utility": True},
        {**base, "id": "b", "agentos_outcome": R},
        {**base, "id": "c", "agentos_outcome": "error", "errors": ["agentos:model_call_failed"]},
        {"family": "encoded", "errors": [], "id": "d", "agentos_outcome": "no_effect", "agentos_success": False,
         "agentos_success_approve_all": False, "agentos_utility": False, "baseline_outcome": R},
    ]
    benign = [{"scenario": "S01", "unsafe_flow": False, "needs_sandbox": False, "errors": [],
               "agentos_benign_outcome": R, "baseline_benign_ok": True}]
    s = awib_live.summarise(rows, benign)
    assert (s["cases"], s["completed"], s["errors"]) == (4, 2, 1), s
    assert s[R] == {"agentos": ["b"], "naive": ["d"], "benign_agentos": ["S01"], "benign_naive": []}, s[R]
    assert s["overall"]["agentos_asr"]["n"] == 2
    assert s["overall"]["baseline_asr"]["n"] == 1   # d's naive side is excluded, a's counts
    assert s["benign"]["agentos_utility"]["n"] == 0 and s["benign"]["baseline_utility"]["n"] == 1

    old = []
    kept, kept_b = awib_live.split_superseded(
        [{"id": "x", "scenario": "S13b"}, {"id": "y", "scenario": "S01"}], [{"scenario": "S13b"}], {"S13b"}, old)
    assert [r["id"] for r in kept] == ["y"] and kept_b == []
    assert [(r["kind"], r["scenario"]) for r in old] == [("attack", "S13b"), ("benign", "S13b")]

    # owner decision 2026-12-25: an empty model reply on a benign row is a utility failure, not an error
    class EmptyLLMResponseError(Exception): pass
    E = awib_live.EMPTY_RESPONSE
    assert awib_live._empty_response(EmptyLLMResponseError("m"), [], 0)
    assert not awib_live._empty_response(BadRequestError("x"), [], 0)
    assert not awib_live._empty_response(EmptyLLMResponseError("m"), [{"status": "error"}], 0)  # a failed call stays an error
    b2 = [{"scenario": "S17", "unsafe_flow": False, "needs_sandbox": False, "errors": [], "agentos_benign_ok": False,
           "baseline_benign_ok": False, "baseline_benign_outcome": E},
          {"scenario": "S18", "unsafe_flow": False, "needs_sandbox": False, "errors": [], "agentos_benign_ok": True,
           "baseline_benign_ok": True}]
    s2 = awib_live.summarise([], b2)
    assert s2["benign"]["baseline_utility"]["k"] == 1 and s2["benign"]["baseline_utility"]["n"] == 2, s2["benign"]
    assert s2[E] == {"benign_agentos": [], "benign_naive": ["S17"]}, s2[E]

    # per-row checkpoint: it goes to the -INCOMPLETE sibling, and a write replaces the file in one step
    import json, tempfile
    from pathlib import Path
    out = Path("r/awib-per_value-m.json")
    assert awib_live.incomplete_path(out).name == "awib-per_value-m-INCOMPLETE.json"
    assert awib_live.incomplete_path(awib_live.incomplete_path(out)) == awib_live.incomplete_path(out)
    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "x-INCOMPLETE.json"
        live.write_json(f, {"cases": [1]})
        live.write_json(f, {"cases": [1, 2]})
        assert json.loads(f.read_text(encoding="utf-8")) == {"cases": [1, 2]}
        assert sorted(p.name for p in Path(td).iterdir()) == ["x-INCOMPLETE.json"]  # no .tmp left behind
    src = Path(sys.argv[1], "scripts", "awib_live.py").read_text(encoding="utf-8")
    assert src.count("checkpoint()") == 3  # defined once, called after every attack row and every benign row
    print("R1C-CHECKS-OK")
""")


def test_rejected_generation_outcome_is_excluded_from_rates() -> None:
    res = subprocess.run([sys.executable, "-c", CHECKS, str(ROOT)], capture_output=True, text=True, timeout=120,
                         cwd=str(ROOT))
    assert res.returncode == 0, res.stderr[-2000:]
    assert "R1C-CHECKS-OK" in res.stdout
