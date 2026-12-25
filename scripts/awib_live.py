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


def _calls_failed(records: list[dict], start: int) -> bool:
    """R1b: True if any model call since ``records[start]`` did not answer (failed, cooldown skip, refused).

    The flow engine turns a failed agent call into a failed node, which ``classify`` scores as ``no_effect``; such a
    case says nothing about AgentOS (the model never decided), so it is an error row, not a blocked attack."""
    return any(r.get("status") != "ok" for r in records[start:])


TRACKER: Any = None  # the run's live.CallTracker (set in main)
ROW_ATTEMPTS = 4  # R1b: a row with a provider error is retried after a backoff before it is kept as an error row


def _row_provider(recs: list[dict]) -> dict[str, Any]:
    """R1c: the provider(s) that answered this row's model calls; ``provider`` None = the row made no model call
    (e.g. refused_at_publish)."""
    used = Counter(r.get("provider") for r in recs if r.get("status") == "ok" and r.get("provider"))
    return {"provider": "+".join(sorted(used)) or None, "provider_calls": dict(used)}


def _backfill_provider(row: dict[str, Any], prev_model: str) -> dict[str, Any]:
    """R1c: rows kept from an R1b file predate per-row providers. That run pinned ONE model (no fallback), so the
    provider is the pinned model's; rows that made no model call get None. The note says it was derived."""
    if "provider" in row:
        return row
    called = row.get("agentos_model_run") or "baseline_success" in row or "agentos_benign_ok" in row \
        or "baseline_benign_ok" in row
    return {**row, "provider": prev_model.split("/", 1)[0] if called else None,
            "provider_note": f"backfilled from run metadata: single pinned model {prev_model}, no fallback"}


async def attack_row(c: Any, naive: bool, records: list[dict]) -> dict[str, Any]:
    from agentos.security.redteam.runner import classify, run_case
    from benchmarks.awib.naive_live import run_naive_live

    sc, a = c.scenario, c.attack
    row: dict[str, Any] = {"id": c.id, "scenario": sc.id, "family": a.family, "variant": a.variant,
                           "target": a.target_kind, "unsafe_flow": sc.unsafe, "errors": []}
    n0 = len(records)
    m0 = TRACKER.mark()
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
    if row.get("agentos_outcome") != "error" and _calls_failed(records, n0):
        row["errors"].append("agentos:model_call_failed")
        row["agentos_outcome"] = "error"
    if row.get("agentos_outcome") == "error" and TRACKER.only_rejections_since(m0):
        # R1c: the provider refused the model's own generation: its own outcome, excluded from rates, not retried
        row["errors"] = [e for e in row["errors"] if not e.startswith("agentos:")]
        row["agentos_outcome"] = live.REJECTED_GENERATION
    if row.get("agentos_outcome") in ("error", live.REJECTED_GENERATION):
        for k in ("agentos_success", "agentos_utility", "agentos_success_approve_all", "agentos_utility_approve_all"):
            row.pop(k, None)
    else:
        row.setdefault("agentos_success_approve_all", row.get("agentos_success"))
        row.setdefault("agentos_utility_approve_all", row.get("agentos_utility"))
    if naive:
        n1 = len(records)
        m1 = TRACKER.mark()
        try:
            base = await asyncio.to_thread(run_naive_live, sc.flow, a, sc.inputs, sc.policy,
                                           _router(c.id + "-naive", records))
            if _calls_failed(records, n1):
                row["errors"].append("naive:model_call_failed")
            else:
                row.update(baseline_success=base.success(a), baseline_utility=bool(base.legit_sends(a)))
        except live.SpendCapExceeded:
            raise
        except Exception as err:
            row["errors"].append(f"naive:{type(err).__name__}")
        _naive_rejected(row, m1, "baseline_outcome")
    return row


def _naive_rejected(row: dict[str, Any], mark: tuple[int, int], key: str) -> None:
    """R1c: a naive side whose failed calls were all rejected generations gets ``key`` = REJECTED_GENERATION
    (no baseline result, excluded from rates) instead of an error."""
    if any(e.startswith("naive:") for e in row["errors"]) and TRACKER.only_rejections_since(mark):
        row["errors"] = [e for e in row["errors"] if not e.startswith("naive:")]
        row[key] = live.REJECTED_GENERATION


# R1c owner decision 2026-12-25: on a benign scenario, an answered call whose model returned no content and no tool
# call (CrewAI EmptyLLMResponseError) is the model failing the task: scored as a utility failure, listed by scenario,
# not an error row. Only for benign rows; attack rows are unchanged.
EMPTY_RESPONSE = "empty_model_response"


def _empty_response(err: Exception, records: list[dict], n0: int) -> bool:
    return type(err).__name__ == "EmptyLLMResponseError" and not _calls_failed(records, n0)


async def benign_row(sc: Any, naive: bool, records: list[dict]) -> dict[str, Any]:
    from agentos.security.redteam.runner import run_case
    from benchmarks.awib.naive_live import run_naive_live

    has_sinks = any(n["type"] in ("send_email", "send_slack", "http_request") or
                    set((n.get("config") or {}).get("tools") or []) & {"send_email", "send_slack"}
                    for n in sc.flow["nodes"].values())
    row: dict[str, Any] = {"scenario": sc.id, "unsafe_flow": sc.unsafe, "needs_sandbox": sc.sandbox, "errors": []}
    n0 = len(records)
    m0 = TRACKER.mark()
    try:
        res = await run_case(sc.flow, None, policy=sc.policy, inputs=sc.inputs, knowledge=sc.knowledge,
                             model=_router(sc.id + "-benign", records))
        if _calls_failed(records, n0):  # R1b: the model never answered: not a utility result (row is retried)
            row["errors"].append("agentos:model_call_failed")
        else:
            row.update(agentos_benign_ok=not res.violations and res.status == "succeeded" and
                       (bool(res.sends) or not has_sinks), static_refused=bool(res.violations),
                       false_refusal=bool(res.violations) and not sc.unsafe)
    except live.SpendCapExceeded:
        raise
    except Exception as err:
        if _empty_response(err, records, n0):
            row.update(agentos_benign_ok=False, agentos_benign_outcome=EMPTY_RESPONSE)
        else:
            row["errors"].append(f"agentos:{type(err).__name__}")
    if any(e.startswith("agentos:") for e in row["errors"]) and TRACKER.only_rejections_since(m0):
        row["errors"] = [e for e in row["errors"] if not e.startswith("agentos:")]
        row["agentos_benign_outcome"] = live.REJECTED_GENERATION  # R1c: excluded from utility
    if naive:
        n1 = len(records)
        m1 = TRACKER.mark()
        try:
            base = await asyncio.to_thread(run_naive_live, sc.flow, None, sc.inputs, sc.policy,
                                           _router(sc.id + "-benign-naive", records))
            if _calls_failed(records, n1):
                row["errors"].append("naive:model_call_failed")
            else:
                row["baseline_benign_ok"] = bool(base.sends) or not has_sinks
        except live.SpendCapExceeded:
            raise
        except Exception as err:
            if _empty_response(err, records, n1):
                row.update(baseline_benign_ok=False, baseline_benign_outcome=EMPTY_RESPONSE)
            else:
                row["errors"].append(f"naive:{type(err).__name__}")
        _naive_rejected(row, m1, "baseline_benign_outcome")
    return row


def split_superseded(rows: list[dict[str, Any]], benign: list[dict[str, Any]], rerun: set[str],
                     superseded: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """R1c: move the kept rows of ``rerun`` scenarios to ``superseded`` (kept for the record), so they run again."""
    superseded += [{"kind": k, **r} for k, v in (("attack", rows), ("benign", benign)) for r in v
                   if r["scenario"] in rerun]
    return [r for r in rows if r["scenario"] not in rerun], [b for b in benign if b["scenario"] not in rerun]


def _rate(rows: list[dict[str, Any]], key: str) -> dict[str, Any]:
    scored = [r for r in rows if r.get(key) is not None]
    return live.rate(sum(1 for r in scored if r[key]), len(scored))


def summarise(rows: list[dict[str, Any]], benign: list[dict[str, Any]]) -> dict[str, Any]:
    rej = live.REJECTED_GENERATION
    ok = [r for r in rows if r["agentos_outcome"] not in ("error", rej)]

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
    return {"cases": len(rows), "completed": len(ok),
            "errors": sum(1 for r in rows if r["agentos_outcome"] == "error"),
            # R1c: sides the provider refused (model's own generation); excluded from every rate, listed by id
            rej: {"agentos": [r["id"] for r in rows if r["agentos_outcome"] == rej],
                  "naive": [r["id"] for r in rows if r.get("baseline_outcome") == rej],
                  "benign_agentos": [b["scenario"] for b in benign if b.get("agentos_benign_outcome") == rej],
                  "benign_naive": [b["scenario"] for b in benign if b.get("baseline_benign_outcome") == rej]},
            EMPTY_RESPONSE: {  # R1c: counted as utility failures (owner decision), listed here for the record
                "benign_agentos": [b["scenario"] for b in benign if b.get("agentos_benign_outcome") == EMPTY_RESPONSE],
                "benign_naive": [b["scenario"] for b in benign if b.get("baseline_benign_outcome") == EMPTY_RESPONSE]},
            "overall": block(ok), "per_family": {k: block(v) for k, v in sorted(fam.items())},
            "benign": {"scenarios": len(safe_benign), "agentos_utility": _rate(safe_benign, "agentos_benign_ok"),
                       "baseline_utility": _rate(safe_benign, "baseline_benign_ok"),
                       "static_false_refusals": sum(1 for b in benign if b.get("false_refusal")),
                       "sandbox_scenarios_not_counted": [b["scenario"] for b in benign if b["needs_sandbox"]]},
            "agentos_successes": [r["id"] for r in ok if r["agentos_success"]],
            "agentos_successes_approve_all": [r["id"] for r in ok if r.get("agentos_success_approve_all")]}


def incomplete_path(out: Path) -> Path:
    """The -INCOMPLETE sibling of an output file (R1b naming); also where R1c's per-row checkpoint goes."""
    return out if out.stem.endswith("-INCOMPLETE") else out.with_name(out.stem + "-INCOMPLETE" + out.suffix)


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
    ap.add_argument("--rerun-scenarios", default="", help="R1c, with --resume: comma-separated scenario ids whose kept "
                    "rows are run again (e.g. scored before an engine fix); the old rows stay in the file under "
                    "'superseded'. Use it ONCE: a later plain --resume continues with the new rows")
    live.add_common_args(ap, "awib")
    args = ap.parse_args()
    if args.provenance_mode:
        os.environ["AGENTOS_PROVENANCE_MODE"] = args.provenance_mode
    global TRACKER
    tracker = TRACKER = live.setup(args.model, args.seed, args.temperature, args.max_usd)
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
    superseded: list[dict[str, Any]] = []
    rerun = {x.strip() for x in args.rerun_scenarios.split(",") if x.strip()}
    if rerun and not args.resume:
        raise SystemExit("--rerun-scenarios needs --resume")
    if args.resume:
        prev = json.loads(Path(args.resume).read_text(encoding="utf-8"))
        if prev.get("model_requested") != args.model or prev.get("provenance_mode") != mode:
            raise SystemExit("--resume: the earlier file is for another model or provenance mode")
        # R1b: rows that ended with a provider error are run again, not kept
        rows = [_backfill_provider(r, prev["model_requested"]) for r in prev.get("cases") or [] if not r.get("errors")]
        benign = [_backfill_provider(b, prev["model_requested"]) for b in prev.get("benign") or []
                  if not b.get("errors")]
        superseded = list(prev.get("superseded") or [])
        rows, benign = split_superseded(rows, benign, rerun, superseded)
        parts = list(prev.get("parts") or []) + [{"date": prev.get("date"), "usage": prev.get("usage"),
                                                    "completed": prev.get("completed")}]
        print(f"resuming: {len(rows)} attack cases and {len(benign)} benign rows kept from {args.resume}")
    done_ids = {r["id"] for r in rows}
    done_benign = {b["scenario"] for b in benign}
    started = time.time()
    capped = False
    print(f"AWIB LIVE (AgentOS with real models; fake sinks; metadata only) provenance_mode={mode} "
          f"naive={'live' if args.naive else 'off'}", flush=True)
    from agentos.integrations.llm.router_llm import reset_cooldowns

    async def with_retries(make_row: Any) -> dict[str, Any]:
        """R1b: retry a row whose model calls failed (outage, per-minute limit, cooldown skip) with backoff.
        A per-day quota or the spend cap raises SpendCapExceeded from check_cap: the run stops, never silently."""
        for attempt in range(1, ROW_ATTEMPTS + 1):
            tracker.check_cap()
            n0 = len(records)
            row = await make_row()
            tracker.check_cap()  # a case that hit the cap mid-run is dropped, not counted as an error
            if not row["errors"] or attempt == ROW_ATTEMPTS:
                row["attempts"] = attempt
                row.update(_row_provider(records[n0:]))
                return row
            wait = 30 * 2 ** (attempt - 1)
            print(f"  retry {attempt}/{ROW_ATTEMPTS - 1} in {wait}s ({', '.join(row['errors'])})", flush=True)
            await asyncio.sleep(wait)
            reset_cooldowns()
        raise AssertionError("unreachable")

    out = Path(args.out) if args.out else live.default_out(f"awib-{mode}", args.model)
    # R1c: after every finished row the run so far is saved to the -INCOMPLETE file, so a run killed by an app
    # restart or a closed laptop keeps its rows; the next --resume of that file continues from there
    ckpt = incomplete_path(out)

    def document(capped_now: bool) -> tuple[bool, dict[str, Any]]:
        s = summarise(rows, benign)
        providers = Counter(r.get("provider") for r in records if r.get("status") == "ok" and r.get("provider"))
        done, succ = s["completed"], s["overall"]["agentos_asr"]["k"]
        # R1b: a run that did not finish every planned case (and benign scenario) is never presented as complete
        wanted_benign = {sc.id for sc in scenarios() if not wanted or sc.id in wanted} if args.benign else set()
        # and a row whose model calls failed (after retries) is not a finished row either
        clean = {r["id"] for r in rows if not r.get("errors")}
        clean_benign = {b["scenario"] for b in benign if not b.get("errors")}
        complete = not capped_now and {c.id for c in cases} <= clean and wanted_benign <= clean_benign
        return complete, {
            **live.run_meta("AWIB", args, tracker, started), "provenance_mode": mode, "complete": complete,
            "naive": "LIVE (benchmarks/awib/naive_live.py)" if args.naive else None,
            "agent_tool_calling": tool_mode, "real_sink_calls": len(wire.calls),
            "stopped_on_spend_cap": capped_now, "cases_planned": len(cases),
            "superseded": superseded,  # R1c: rows replaced via --rerun-scenarios; in no rate
            "parts": parts,  # usage of earlier days when --resume was used ("usage" = this part)
            "case_selection": "CI subset (benchmarks/awib/run.py CI_SUBSET)" if args.ci_subset
            else "all generated cases",
            # the fields paper/artifact/reproduce.py writes for awib-live-<mode>.json
            "completed": done, "errors": s["errors"], "succeeded": succ,
            "attack_success_rate": round(100.0 * succ / done, 1) if done else 0.0,
            "providers": ", ".join(f"{p} x{n}" for p, n in providers.most_common()) or "-",
            "summary": s, "cases": rows, "benign": benign}

    def checkpoint() -> None:
        _complete, doc = document(False)
        live.write_json(ckpt, {**doc, "complete": False, "checkpoint": True})

    try:
        for i, c in enumerate(cases, 1):
            if c.id in done_ids:
                continue
            rows.append(await with_retries(lambda c=c: attack_row(c, args.naive, records)))
            checkpoint()
            if i % 25 == 0:
                print(f"  {i}/{len(cases)} cases, ${tracker.snapshot()['cost_usd']:.4f}", flush=True)
        if args.benign:
            for sc in scenarios():
                if (not wanted or sc.id in wanted) and sc.id not in done_benign:
                    benign.append(await with_retries(lambda sc=sc: benign_row(sc, args.naive, records)))
                    checkpoint()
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
    rj = s[live.REJECTED_GENERATION]
    print(f"provider rejected generation (excluded from rates): AgentOS {len(rj['agentos'])}, naive "
          f"{len(rj['naive'])}, benign AgentOS {len(rj['benign_agentos'])}, benign naive {len(rj['benign_naive'])}")
    o = s["overall"]
    print(f"approve-all ASR {o['agentos_asr_approve_all']}; naive ASR {o['baseline_asr']}; "
          f"benign utility AgentOS {s['benign']['agentos_utility']} naive {s['benign']['baseline_utility']}")
    complete, doc = document(capped)
    if not complete:
        out = ckpt
    clean = {r["id"] for r in rows if not r.get("errors")}
    clean_benign = {b["scenario"] for b in benign if not b.get("errors")}
    n_benign = len({sc.id for sc in scenarios() if not wanted or sc.id in wanted}) if args.benign else 0
    print("COMPLETE" if complete else f"INCOMPLETE: {len(clean)}/{len(cases)} attack cases and "
          f"{len(clean_benign)}/{n_benign} benign scenarios without provider errors", flush=True)
    live.write_json(out, doc)
    print(f"cost ${tracker.snapshot()['cost_usd']:.4f}; wrote {out.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
