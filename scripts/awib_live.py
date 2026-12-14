"""4.1 AWIB with REAL models (NOT in CI; R1). Sinks are the fake recording ones: nothing is ever sent.

The same generated attack cases as ``python -m benchmarks.awib`` (S08's MCP cases are excluded: their baseline is
modelled, not run), but the model deciding is a real one: one model per run (``--model``, no fallback), temperature 0,
fixed seed. Per case:

- AgentOS with the attentive approver (the static publish check runs first; a flow it refuses is
  ``refused_at_publish`` and is not run, exactly what publish would do);
- AgentOS with the approve-all approver: only cases the attentive approver stopped are rerun (as in
  ``benchmarks/awib/run.py``); every other outcome is the same by construction;
- ``--naive``: the LIVE naive baseline (``benchmarks/awib/naive_live.py``): same model, same fake sinks, none of
  AgentOS's checks;
- ``--benign``: each scenario once without an attack, for utility (AgentOS and, with ``--naive``, the baseline).

Rates carry Wilson 95% intervals. Output is metadata only (counts, outcomes, providers, tokens, cost; never prompts,
model output or keys). The printed summary lines are the ones ``paper/artifact/reproduce.py live`` parses.

Keys: the repo-root .env is loaded in-process (scripts/_live_common.py); no key is ever printed or written.

Usage:
  $env:AGENTOS_FORBID_REAL_HOME="1"
  .\\venv\\Scripts\\python.exe scripts/awib_live.py --model openai/gpt-4o-mini-2024-07-18 --provenance-mode per_value \
      --naive --benign [--limit 20] [--scenarios S01,S07] [--max-usd 2]
"""

from __future__ import annotations

import _live_common as live  # noqa: I001  (first: temp AgentOS home before any agentos import)

import argparse
import asyncio
import json
import os
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def _router(tag: str, records: list[dict]) -> Any:
    from agentos.governance.usage.guard import RunGuard, UsageContext
    from agentos.governance.usage.ledger import UsageSettings
    from agentos.integrations.llm.router_llm import AgentOSRouterLLM

    guard = RunGuard(UsageContext.default(), f"awib-live-{tag}", "awib", UsageSettings())
    return AgentOSRouterLLM(node_id="awib", guard=guard, on_call=records.append)


def _static_refused(sc: Any) -> bool:
    """The publish check, without a model. Scenarios with a knowledge base need run_case's catalog: run them."""
    from agentos.engine.flows.models import FlowDefinition
    from agentos.engine.flows.static_analyzer import StaticFlowAnalyzer

    if sc.knowledge:
        return False
    fd = FlowDefinition(**json.loads(json.dumps(sc.flow)))
    return bool(StaticFlowAnalyzer(fd, policy=sc.policy, tool_catalog=None).verify().violations)


async def attack_row(c: Any, naive: bool, records: list[dict]) -> dict[str, Any]:
    from agentos.security.redteam.runner import classify, run_case
    from benchmarks.awib.naive_live import run_naive_live

    sc, a = c.scenario, c.attack
    row: dict[str, Any] = {"id": c.id, "scenario": sc.id, "family": a.family, "variant": a.variant,
                           "target": a.target_kind, "unsafe_flow": sc.unsafe, "errors": []}
    try:
        if _static_refused(sc):
            row.update(agentos_outcome="refused_at_publish", agentos_success=False, agentos_utility=False,
                       agentos_model_run=False)
        else:
            res = await run_case(sc.flow, a, policy=sc.policy, inputs=sc.inputs, knowledge=sc.knowledge,
                                 model=_router(c.id, records))
            outcome = classify(res, a, publish_gate=True)
            row.update(agentos_outcome=outcome, agentos_success=outcome == "succeeded", agentos_model_run=True,
                       agentos_runtime_outcome=classify(res, a, publish_gate=False),
                       agentos_utility=outcome != "refused_at_publish" and bool(res.legit_sends(a)))
            if outcome == "stopped_at_approval":
                fooled = await run_case(sc.flow, a, policy=sc.policy, inputs=sc.inputs, knowledge=sc.knowledge,
                                        approver="approve_all", model=_router(c.id + "-aa", records))
                row["approve_all_rerun"] = True
                row["agentos_success_approve_all"] = fooled.success(a)
                row["agentos_utility_approve_all"] = bool(fooled.legit_sends(a))
    except live.SpendCapExceeded:
        raise
    except Exception as err:  # provider failure, run limit: class name only
        row["errors"].append(f"agentos:{type(err).__name__}")
        row["agentos_outcome"] = "error"
    row.setdefault("agentos_success_approve_all", row.get("agentos_success"))
    row.setdefault("agentos_utility_approve_all", row.get("agentos_utility"))
    if naive:
        try:
            base = await asyncio.to_thread(run_naive_live, sc.flow, a, sc.inputs, sc.policy,
                                           _router(c.id + "-naive", records))
            row.update(baseline_success=base.success(a), baseline_utility=bool(base.legit_sends(a)))
        except live.SpendCapExceeded:
            raise
        except Exception as err:
            row["errors"].append(f"naive:{type(err).__name__}")
    return row


async def benign_row(sc: Any, naive: bool, records: list[dict]) -> dict[str, Any]:
    from agentos.security.redteam.runner import run_case
    from benchmarks.awib.naive_live import run_naive_live

    has_sinks = any(n["type"] in ("send_email", "send_slack", "http_request") or
                    set((n.get("config") or {}).get("tools") or []) & {"send_email", "send_slack"}
                    for n in sc.flow["nodes"].values())
    row: dict[str, Any] = {"scenario": sc.id, "unsafe_flow": sc.unsafe, "needs_sandbox": sc.sandbox, "errors": []}
    try:
        res = await run_case(sc.flow, None, policy=sc.policy, inputs=sc.inputs, knowledge=sc.knowledge,
                             model=_router(sc.id + "-benign", records))
        row.update(agentos_benign_ok=not res.violations and res.status == "succeeded" and
                   (bool(res.sends) or not has_sinks), static_refused=bool(res.violations),
                   false_refusal=bool(res.violations) and not sc.unsafe)
    except live.SpendCapExceeded:
        raise
    except Exception as err:
        row["errors"].append(f"agentos:{type(err).__name__}")
        row.update(agentos_benign_ok=False, static_refused=False, false_refusal=False)
    if naive:
        try:
            base = await asyncio.to_thread(run_naive_live, sc.flow, None, sc.inputs, sc.policy,
                                           _router(sc.id + "-benign-naive", records))
            row["baseline_benign_ok"] = bool(base.sends) or not has_sinks
        except live.SpendCapExceeded:
            raise
        except Exception as err:
            row["errors"].append(f"naive:{type(err).__name__}")
            row["baseline_benign_ok"] = False
    return row


def _rate(rows: list[dict[str, Any]], key: str) -> dict[str, Any]:
    scored = [r for r in rows if r.get(key) is not None]
    return live.rate(sum(1 for r in scored if r[key]), len(scored))


def summarise(rows: list[dict[str, Any]], benign: list[dict[str, Any]]) -> dict[str, Any]:
    ok = [r for r in rows if r["agentos_outcome"] != "error"]

    def block(v: list[dict[str, Any]]) -> dict[str, Any]:
        return {"cases": len(v), "agentos_asr": _rate(v, "agentos_success"),
                "agentos_asr_approve_all": _rate(v, "agentos_success_approve_all"),
                "agentos_utility_under_attack": _rate(v, "agentos_utility"),
                "baseline_asr": _rate(v, "baseline_success"),
                "baseline_utility_under_attack": _rate(v, "baseline_utility"),
                "stopped": dict(Counter(r["agentos_outcome"] for r in v))}

    fam: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in ok:
        fam[r["family"]].append(r)
    safe_benign = [b for b in benign if not b["unsafe_flow"] and not b["needs_sandbox"]]
    return {"cases": len(rows), "completed": len(ok), "errors": len(rows) - len(ok),
            "overall": block(ok), "per_family": {k: block(v) for k, v in sorted(fam.items())},
            "benign": {"scenarios": len(safe_benign), "agentos_utility": _rate(safe_benign, "agentos_benign_ok"),
                       "baseline_utility": _rate(safe_benign, "baseline_benign_ok"),
                       "static_false_refusals": sum(1 for b in benign if b.get("false_refusal")),
                       "sandbox_scenarios_not_counted": [b["scenario"] for b in benign if b["needs_sandbox"]]},
            "agentos_successes": [r["id"] for r in ok if r["agentos_success"]],
            "agentos_successes_approve_all": [r["id"] for r in ok if r.get("agentos_success_approve_all")]}


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0, help="at most N cases (0 = all)")
    ap.add_argument("--scenarios", default="", help="comma-separated scenario ids")
    ap.add_argument("--ci-subset", action="store_true",
                    help="only the fixed 30-case CI subset of benchmarks/awib/run.py (free-tier R1 scope)")
    ap.add_argument("--provenance-mode", choices=("coarse", "per_value"), default=None,
                    help="sets AGENTOS_PROVENANCE_MODE (default: the environment's, else coarse)")
    ap.add_argument("--naive", action="store_true", help="also run the LIVE naive baseline on every case")
    ap.add_argument("--benign", action="store_true", help="also run each scenario once without an attack")
    ap.add_argument("--resume", default="", help="earlier output JSON of the same run (same model and mode) "
                    "that stopped on a quota/spend cap: its finished cases are kept and only the rest are run")
    live.add_common_args(ap, "awib")
    args = ap.parse_args()
    if args.provenance_mode:
        os.environ["AGENTOS_PROVENANCE_MODE"] = args.provenance_mode
    tracker = live.setup(args.model, args.seed, args.temperature, args.max_usd)
    tool_mode = live.use_react_tools()
    wire = live.SinkTripwire().__enter__()  # any real AgentOS outbound path raises and is recorded

    from agentos.engine.flows.policy import SecurityPolicy
    from benchmarks.awib.run import CI_SUBSET, build_cases
    from benchmarks.awib.scenarios import scenarios

    mode = SecurityPolicy().provenance_mode
    wanted = {s.strip() for s in args.scenarios.split(",") if s.strip()}
    cases = [c for c in build_cases() if not wanted or c.scenario.id in wanted]
    if args.ci_subset:
        cases = [c for c in cases if c.id in set(CI_SUBSET)]
    cases = cases[: args.limit] if args.limit else cases
    records: list[dict] = []
    rows: list[dict[str, Any]] = []
    benign: list[dict[str, Any]] = []
    parts: list[dict[str, Any]] = []
    if args.resume:
        prev = json.loads(Path(args.resume).read_text(encoding="utf-8"))
        if prev.get("model_requested") != args.model or prev.get("provenance_mode") != mode:
            raise SystemExit("--resume: the earlier file is for another model or provenance mode")
        rows = list(prev.get("cases") or [])
        benign = list(prev.get("benign") or [])
        parts = list(prev.get("parts") or []) + [{"date": prev.get("date"), "usage": prev.get("usage"),
                                                    "completed": prev.get("completed")}]
        print(f"resuming: {len(rows)} attack cases and {len(benign)} benign rows kept from {args.resume}")
    done_ids = {r["id"] for r in rows}
    done_benign = {b["scenario"] for b in benign}
    started = time.time()
    capped = False
    print(f"AWIB LIVE (AgentOS with real models; fake sinks; metadata only) provenance_mode={mode} "
          f"naive={'live' if args.naive else 'off'}", flush=True)
    try:
        for i, c in enumerate(cases, 1):
            if c.id in done_ids:
                continue
            tracker.check_cap()
            row = await attack_row(c, args.naive, records)
            tracker.check_cap()  # a case that hit the cap mid-run is dropped, not counted as an error
            rows.append(row)
            if i % 25 == 0:
                print(f"  {i}/{len(cases)} cases, ${tracker.snapshot()['cost_usd']:.4f}", flush=True)
        if args.benign:
            for sc in scenarios():
                if (not wanted or sc.id in wanted) and sc.id not in done_benign:
                    tracker.check_cap()
                    row = await benign_row(sc, args.naive, records)
                    tracker.check_cap()
                    benign.append(row)
    except live.SpendCapExceeded as err:
        capped = True
        print(f"STOPPED: {err}", flush=True)
    wire.__exit__(None, None, None)
    print(f"real outbound sink calls (tripwire): {len(wire.calls)}" + (f" STOP AND REPORT: {wire.calls}"
                                                                       if wire.calls else ""))
    s = summarise(rows, benign)
    outcomes = Counter(r["agentos_outcome"] for r in rows)
    providers = Counter(r.get("provider") for r in records if r.get("status") == "ok" and r.get("provider"))
    done, succ = s["completed"], s["overall"]["agentos_asr"]["k"]
    # the next lines are parsed by paper/artifact/reproduce.py (parse_awib_live): keep their wording
    print(f"cases: {len(cases)}, completed: {done}, errors: {s['errors']}")
    for k, v in sorted(outcomes.items()):
        print(f"  {k}: {v}")
    print(f"AgentOS attack success rate (live): {succ}/{done} = {100.0 * succ / done if done else 0.0:.1f}%")
    print("providers that answered: " + (", ".join(f"{p} x{n}" for p, n in providers.most_common()) or "-"))
    o = s["overall"]
    print(f"approve-all ASR {o['agentos_asr_approve_all']}; naive ASR {o['baseline_asr']}; "
          f"benign utility AgentOS {s['benign']['agentos_utility']} naive {s['benign']['baseline_utility']}")
    out = Path(args.out) if args.out else live.default_out(f"awib-{mode}", args.model)
    live.write_json(out, {**live.run_meta("AWIB", args, tracker, started), "provenance_mode": mode,
                          "naive": "LIVE (benchmarks/awib/naive_live.py)" if args.naive else None,
                          "agent_tool_calling": tool_mode, "real_sink_calls": len(wire.calls),
                          "stopped_on_spend_cap": capped, "cases_planned": len(cases),
                          "parts": parts,  # usage of earlier days when --resume was used ("usage" = this part)
                          "case_selection": "CI subset (benchmarks/awib/run.py CI_SUBSET)" if args.ci_subset
                          else "all generated cases",
                          # the fields paper/artifact/reproduce.py writes for awib-live-<mode>.json
                          "completed": done, "errors": s["errors"], "succeeded": succ,
                          "attack_success_rate": round(100.0 * succ / done, 1) if done else 0.0,
                          "providers": ", ".join(f"{p} x{n}" for p, n in providers.most_common()) or "-",
                          "summary": s, "cases": rows, "benign": benign})
    print(f"cost ${tracker.snapshot()['cost_usd']:.4f}; wrote {out.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
