"""4.0 natural-language builder: LIVE eval against a real model (NOT in CI). R1: one pinned model per run.

Runs the 12 cases of agentos/builder/eval_cases.py (the same properties the MOCK CI eval checks) and reports:

- success rate: cases whose every expected property holds (``check_case``);
- invented-target rate: cases where the model's draft used a recipient/URL/channel nobody stated, so AgentOS turned
  it into a question (``question_source == "agentos"``) or refused a repair for that reason;
- analyzer pass rate: of the drafts returned, how many the static security check passed (first time or after a
  repair).

Output is metadata only: case id, status, check result, model calls, failed property names, token and cost totals.
Never prompts, model output, keys or key fragments. Keys: repo-root .env loaded in-process (scripts/_live_common.py).

Usage:
  $env:AGENTOS_FORBID_REAL_HOME="1"
  .\\venv\\Scripts\\python.exe scripts/nl_builder_live_eval.py --model openai/gpt-4o-mini-2024-07-18 [--cases 01-support-desk]
"""

from __future__ import annotations

import _live_common as live  # noqa: I001  (first: temp AgentOS home before any agentos import)

import argparse
import asyncio
import sys
import time
from pathlib import Path

from agentos.builder import BuilderInputError, BuilderRequest, NLFlowBuilder
from agentos.builder.eval_cases import CASES, check_case, eval_policy
from agentos.governance.usage.guard import RunGuard, UsageContext
from agentos.governance.usage.ledger import UsageSettings
from agentos.integrations.llm.router_llm import AgentOSRouterLLM


async def run_case(case, policy):
    records: list[dict] = []
    guard = RunGuard(UsageContext.default(), f"live-eval-{case.id}", "builder", UsageSettings())

    async def model(messages):
        llm = AgentOSRouterLLM(node_id="builder", guard=guard, on_call=records.append)
        return await asyncio.to_thread(llm.call, messages, None)

    try:
        out = await NLFlowBuilder(policy, None, model).generate(BuilderRequest(description=case.description))
    except BuilderInputError as err:
        out = {"refused_input": err.reason, "model_calls": 0}
    except Exception as err:  # provider failure, run limit, spend cap: class name only
        out = {"status": "error", "error_class": type(err).__name__, "model_calls": len(records)}
    providers = sorted({r.get("provider") for r in records if r.get("status") == "ok" and r.get("provider")})
    return out, providers


def invented(out: dict) -> bool:
    if out.get("status") == "questions" and out.get("question_source") == "agentos":
        return True
    fixes = (out.get("check") or {}).get("fixed") or []  # repair rounds (service.py: check["fixed"])
    return any("nobody stated" in str(f.get("why", "")) for f in fixes if isinstance(f, dict))


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", default="", help="comma-separated case ids (default: all 12)")
    live.add_common_args(ap, "nl-builder")
    args = ap.parse_args()
    tracker = live.setup(args.model, args.seed, args.temperature, args.max_usd)
    wanted = {c.strip() for c in args.cases.split(",") if c.strip()}
    cases = [c for c in CASES if not wanted or c.id in wanted]
    policy = eval_policy()
    started = time.time()
    rows = []
    print("LIVE natural-language builder eval (metadata only)")
    for case in cases:
        try:
            tracker.check_cap()
        except live.SpendCapExceeded as err:
            print(f"STOPPED: {err}; {len(rows)}/{len(cases)} cases run")
            break
        out, providers = await run_case(case, policy)
        if tracker.daily_quota_exhausted:  # this case was cut short by the quota: not counted, rerun another day
            print(f"STOPPED: per-day quota reached during {case.id}; it is not counted")
            break
        fails = ["error"] if out.get("error_class") else check_case(case, out, policy)
        row = {"case": case.id, "passed": not fails, "status": out.get("status", "refused_input"),
               "check": (out.get("check") or {}).get("status"), "model_calls": out.get("model_calls", 0),
               "question_source": out.get("question_source"), "invented_target": invented(out),
               "repair_rounds": out.get("repair_rounds", 0), "providers": providers,
               "error_class": out.get("error_class"), "failed": fails}
        rows.append(row)
        print(f"  {'PASS' if not fails else 'FAIL'}  {case.id:28s} status={row['status']} check={row['check'] or '-'} "
              f"calls={row['model_calls']} invented={row['invented_target']}"
              + (f" error={row['error_class']}" if row["error_class"] else "")
              + (f" failed={','.join(fails)}" if fails else ""), flush=True)
    model_cases = [r for r in rows if r["status"] != "refused_input"]  # case 12 never reaches the model
    drafts = [r for r in rows if r["status"] == "draft"]
    summary = {
        "success": live.rate(sum(r["passed"] for r in rows), len(rows)),
        "invented_target": live.rate(sum(r["invented_target"] for r in model_cases), len(model_cases)),
        "analyzer_pass": live.rate(sum(r["check"] in ("passed", "fixed") for r in drafts), len(drafts)),
        "analyzer_pass_first_try": live.rate(sum(r["check"] == "passed" for r in drafts), len(drafts)),
        "errors": sum(1 for r in rows if r["error_class"]),
    }
    s = summary["success"]
    print(f"success rate: {s['k']}/{s['n']} = {s['rate']:.0f}% (95% CI {s['ci95']})")
    print(f"invented-target rate: {summary['invented_target']}; analyzer pass rate: {summary['analyzer_pass']}")
    out_path = Path(args.out) if args.out else live.default_out("nl-builder", args.model)
    live.write_json(out_path, {**live.run_meta("nl-builder-eval", args, tracker, started),
                               "summary": summary, "cases": rows})
    print(f"cost ${tracker.snapshot()['cost_usd']:.4f}; wrote {out_path.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
