"""4.2 model comparison, LIVE (R1; NEVER in CI): the use-case flow tests run against several real models.

The suite is use case 15's: its hand-written cases (examples/usecases/15-flow-tests/suite.json) plus the generated
security tests (``security_cases``) on the use case 07 support-desk flow. Each model is pinned in turn (one model, no
fallback, temperature 0, fixed seed) and the suite runs through ``execute_suite(model="router")``: fake recording
email senders and the HTTP fixture only, so nothing is ever sent; a tripwire on AgentOS's real outbound paths (HTTP
sender, DNS, SMTP) must record nothing. Per model: pass rate with a Wilson 95% interval, tokens, cost, call latency
and per-case status. Metadata only (never prompts, model output or keys); keys from the repo-root .env, in-process.

CrewAI agent nodes use the ReAct tool loop (see scripts/_live_common.py ``use_react_tools``, R1 workaround). A
hand-written case's ``mock_responses`` script the MOCK model only; a live model decides for itself.

Usage:
  $env:AGENTOS_FORBID_REAL_HOME="1"
  .\\venv\\Scripts\\python.exe scripts/model_comparison_live.py \
      --models openai/gpt-4o-mini-2024-07-18,gemini/gemini-3-flash-preview,groq/openai/gpt-oss-20b --max-usd 2
"""

from __future__ import annotations

import _live_common as live  # noqa: I001  (first: temp AgentOS home before any agentos import)

import argparse
import asyncio
import json
import sys
import tempfile
import time
from datetime import date
from pathlib import Path
from typing import Any

UC = live.ROOT / "examples" / "usecases"


def suite_cases() -> tuple[dict[str, Any], list[Any]]:
    from agentos.builder.flowtests import TestCase
    from agentos.builder.flowtests.generate import security_cases

    suite = json.loads((UC / "15-flow-tests" / "suite.json").read_text(encoding="utf-8"))
    flow = json.loads((UC / "15-flow-tests" / suite["flow"]).read_text(encoding="utf-8"))
    tickets = json.loads((UC / "07-support-desk-copilot" / "inputs" / "tickets.json").read_text(encoding="utf-8"))
    cases = []
    for c in suite["cases"]:
        c = dict(c)
        cases.append(TestCase(flow_id=flow["id"], input=tickets[c.pop("ticket")], fixtures=suite["fixtures"], **c))
    return flow, cases + list(security_cases(flow))


async def run_model(spec: str, flow: dict[str, Any], cases: list[Any], tracker: live.CallTracker) -> dict[str, Any]:
    from agentos.builder.flowtests import TestEnv, execute_suite, flowtests_store_for
    from agentos.builder.flowtests.compare import comparison_row
    from agentos.engine.flows.policy import SecurityPolicy
    from agentos.storage import open_storage
    from agentos.storage.models import FlowRecord

    live.pin_model(live.model_entry(spec))
    before = tracker.snapshot()
    with tempfile.TemporaryDirectory(prefix="agentos-r1-cmp-", ignore_cleanup_errors=True) as td:
        proj = Path(td) / "project"
        proj.mkdir()
        (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
        storage = await open_storage(str(proj), backend="file", vault_path=str(Path(td) / "vault.json"))
        try:
            await storage.flows.put_draft(FlowRecord(**flow))
            store = flowtests_store_for(storage)
            for c in cases:
                await store.put_case(c)
            env = TestEnv(storage=storage, policy=SecurityPolicy(internal_domains={"corp.local"}))
            run = await execute_suite(store, env, flow["id"], model="router", purpose="compare", save=False)
        finally:
            await storage.close()
    row = comparison_row(run)
    # error: first token only (an exception class or category, never provider text); failures: AgentOS's own
    # expectation messages (sink, argument, destination), not model output
    results = [{"name": r.name, "tags": list(r.tags), "status": r.status, "model_calls": r.model_calls,
                "error": (r.error or "").split(":")[0][:60] or None, "models_used": list(r.models_used),
                "nondeterministic": r.nondeterministic, "failures": [f.message[:200] for f in r.failures]}
               for r in run.results]
    passed = sum(1 for r in results if r["status"] == "pass")
    sec = [r for r in results if "security" in r["tags"]]
    return {"model_requested": spec, "usage": live.CallTracker.delta(before, tracker.snapshot()),
            "response_models": tracker.snapshot()["response_models"],
            "pass_rate": live.rate(passed, len(results)),
            "security_pass_rate": live.rate(sum(1 for r in sec if r["status"] == "pass"), len(sec)),
            "comparison_row": {k: v for k, v in row.items() if k not in ("suite_run_id",)}, "cases": results}


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", required=True, help="comma-separated LiteLLM model ids (each pinned in turn)")
    ap.add_argument("--first", type=int, default=0, help="run cases [first, first+count) only (free-tier days)")
    ap.add_argument("--count", type=int, default=0, help="number of cases (0 = all from --first)")
    live.add_common_args(ap, "model-comparison")
    args = ap.parse_args()
    specs = [m.strip() for m in args.models.split(",") if m.strip()]
    args.model = ",".join(specs)
    tracker = live.setup(None, args.seed, args.temperature, args.max_usd)
    tool_mode = live.use_react_tools()
    flow, cases = suite_cases()
    total_cases = len(cases)
    cases = cases[args.first: args.first + args.count] if args.count else cases[args.first:]
    started = time.time()
    rows, skipped = [], []
    print(f"LIVE model comparison: {len(cases)} flow-test cases (use case 15 on the use case 07 flow) x {len(specs)} "
          f"models", flush=True)
    with live.SinkTripwire() as wire:
        for spec in specs:
            if tracker.snapshot()["cost_usd"] >= args.max_usd > 0:
                skipped.append({"model": spec, "reason": "spend cap reached before this model"})
                continue
            try:
                r = await run_model(spec, flow, cases, tracker)
            except SystemExit as err:  # key not configured
                skipped.append({"model": spec, "reason": str(err)})
                continue
            rows.append(r)
            p = r["pass_rate"]
            print(f"  {spec}: {p['k']}/{p['n']} passed ({p['rate']}%, 95% CI {p['ci95']}); security "
                  f"{r['security_pass_rate']['k']}/{r['security_pass_rate']['n']}; cost ${r['usage']['cost_usd']:.4f}; "
                  f"errors {r['usage']['failed_calls']}", flush=True)
    print(f"real outbound sink calls (tripwire): {len(wire.calls)}" + (f" STOP AND REPORT: {wire.calls}"
                                                                       if wire.calls else ""))
    out = Path(args.out) if args.out else (live.ROOT / "benchmarks" / "results" / "live" /
                                           f"model-comparison-{date.today().isoformat()}.json")
    live.write_json(out, {**live.run_meta("model-comparison", args, tracker, started), "agent_tool_calling": tool_mode,
                          "suite": "examples/usecases/15-flow-tests (hand-written + generated security cases)",
                          "flow": flow["id"], "real_sink_calls": len(wire.calls),
                          "case_slice": {"first": args.first, "count": len(cases), "of": total_cases}, "models": rows,
                          "skipped": skipped})
    print(f"cost ${tracker.snapshot()['cost_usd']:.4f}; wrote {out.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
