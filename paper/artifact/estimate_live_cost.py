"""P2: cost estimate for `make reproduce-live` (R1). Calls no model and needs no key.

Model-call counts come from the runners themselves: `scripts/agentdojo_run.py`'s plan() (task runs) and
`benchmarks/awib/run.py`'s build_cases() (cases x agent nodes), each bounded by the router's MAX_TOOL_ROUNDS. Token
counts per call are ASSUMPTIONS (flags below, printed with the result); prices are NOT built in: pass the prices of the
models you will use, in USD per million tokens. Without prices only the call and token ranges are printed.

    python paper/artifact/estimate_live_cost.py [--in-price 3.0 --out-price 15.0] [--in-tokens 2500 --out-tokens 300]
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from reproduce import AWIB_MODES, LIVE_DOJO_DEFENSES  # noqa: E402


def _agentdojo_plan() -> int:
    spec = importlib.util.spec_from_file_location("agentdojo_run", ROOT / "scripts" / "agentdojo_run.py")
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    rows = mod.plan(list(mod.SUITES), list(LIVE_DOJO_DEFENSES), 0)
    return sum((r["user_tasks"] + r["pairs"]) * r["defenses"] for r in rows)


def _awib_agent_calls() -> tuple[int, int]:
    from benchmarks.awib.run import build_cases

    cases = build_cases()
    nodes = sum(sum(1 for n in c.scenario.flow["nodes"].values() if n.get("type") == "agent") or 1 for c in cases)
    return len(cases), nodes * len(AWIB_MODES)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in-tokens", type=int, default=2500, help="ASSUMED input tokens per model call")
    ap.add_argument("--out-tokens", type=int, default=300, help="ASSUMED output tokens per model call")
    ap.add_argument("--in-price", type=float, help="USD per 1M input tokens of the model you will use")
    ap.add_argument("--out-price", type=float, help="USD per 1M output tokens")
    args = ap.parse_args()
    os.environ.setdefault("AGENTOS_FORBID_REAL_HOME", "1")
    from agentos.integrations.llm.router_llm import MAX_TOOL_ROUNDS

    dojo_runs = _agentdojo_plan()
    awib_cases, awib_min = _awib_agent_calls()
    per_call_max = MAX_TOOL_ROUNDS + 1
    lo = dojo_runs + awib_min
    hi = (dojo_runs + awib_min) * per_call_max
    print(f"AgentDojo LIVE: {dojo_runs} task runs (defenses {', '.join(LIVE_DOJO_DEFENSES)})")
    print(f"AWIB LIVE: {awib_cases} cases x {len(AWIB_MODES)} provenance modes = {awib_min} agent-node runs")
    print(f"model calls: at least {lo}, at most {hi} (each run: 1 call plus up to {MAX_TOOL_ROUNDS} tool rounds; "
          "router fallbacks to another provider can add calls)")
    tin, tout = lo * args.in_tokens, lo * args.out_tokens
    print(f"tokens (ASSUMED {args.in_tokens} in / {args.out_tokens} out per call): "
          f"{tin:,}-{hi * args.in_tokens:,} in, {tout:,}-{hi * args.out_tokens:,} out")
    if args.in_price is not None and args.out_price is not None:
        def cost(calls: int) -> float:
            return calls * (args.in_tokens * args.in_price + args.out_tokens * args.out_price) / 1e6
        print(f"cost at the given prices: USD {cost(lo):,.2f} - {cost(hi):,.2f}")
    else:
        print("pass --in-price and --out-price (USD per 1M tokens) for a cost range; no prices are assumed here")
    return 0


if __name__ == "__main__":
    sys.exit(main())
