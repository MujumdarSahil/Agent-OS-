"""
6.6b load test: N concurrent use case 07 flow runs against AgentOS on kind (LIVE Kubernetes, MOCK LLM).

Needs a running cluster from `python deploy/helm/ci/kind_smoke.py --keep`. The driver is asyncio + httpx
(no extra dependency); each virtual user sends one signed webhook through one of the API pods (kubectl
port-forward, round robin) and polls its run until it finishes. Reports:
  - throughput (finished runs / wall time from first request to last finish)
  - enqueue latency (webhook 202) p50 / p95, end-to-end latency (202 -> run succeeded) p50 / p95
  - exactly-once: per run, every node succeeded once and the sink committed once (fencing tokens);
    runs that were resumed under a new lease are counted separately.

    python deploy/helm/loadtest/run_loadtest.py --runs 100 --workers 3

Numbers come from kind on one machine with a MOCK LLM: they show behaviour under concurrency, not capacity.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
import kind_smoke as ks  # noqa: E402


def pct(values: list[float], p: float) -> float:
    if not values:
        return float("nan")
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round(p / 100.0 * len(s) + 0.5)) - 1))
    return s[k]


async def one_run(i: int, base: str, path: str, key: str, token: str, flow_id: str, out: dict) -> None:
    body = json.dumps(ks.ticket("normal", 5000 + i))
    async with httpx.AsyncClient(timeout=60) as c:
        t0 = time.perf_counter()
        r = await c.post(f"{base}/hooks/{path}", content=body, headers=ks.sign(key, body))
        t_enq = time.perf_counter()
        if r.status_code != 202:
            out["errors"].append(f"run {i}: webhook HTTP {r.status_code}")
            return
        rid = r.json()["run_id"]
        out["run_ids"].append(rid)
        out["enqueue_ms"].append((t_enq - t0) * 1000)
        hdr = {"Authorization": f"Bearer {token}"}
        deadline = time.perf_counter() + 900
        while time.perf_counter() < deadline:
            await asyncio.sleep(0.5)
            try:
                s = await c.get(f"{base}/api/v2/flows/{flow_id}/runs/{rid}", headers=hdr)
            except httpx.HTTPError:
                continue
            st = s.json().get("status") if s.status_code == 200 else None
            if st in ks.TERMINAL:
                out["e2e_ms"].append((time.perf_counter() - t0) * 1000)
                out["status"][rid] = st
                out["t_last"] = max(out["t_last"], time.perf_counter())
                return
        out["errors"].append(f"run {rid}: not finished in 900 s")


async def main_async(a: argparse.Namespace) -> int:
    token = ks.token_from_cluster()
    ks.kubectl("-n", ks.NS, "scale", f"deployment/{ks.FULL}-worker", f"--replicas={a.workers}", quiet=True)
    ks.kubectl("-n", ks.NS, "rollout", "status", f"deployment/{ks.FULL}-worker", "--timeout=300s", quiet=True)
    with ks.forwards() as pfs:
        api = ks.Api(pfs[0].url, token)
        flow = ks.uc07_flow()
        path, key = ks.publish_with_webhook(api, flow)
        out: dict = {"run_ids": [], "enqueue_ms": [], "e2e_ms": [], "status": {}, "errors": [], "t_last": 0.0}
        print(f"load test: {a.runs} concurrent runs, {len(pfs)} API pods, {a.workers} workers (LIVE kind, MOCK LLM)",
              flush=True)
        t_start = time.perf_counter()
        await asyncio.gather(*(one_run(i, pfs[i % len(pfs)].url, path, key, token, flow["id"], out)
                               for i in range(a.runs)))
        wall = (out["t_last"] or time.perf_counter()) - t_start
        # exactly-once check from the event log
        dup_nodes, dup_sinks, resumed, sink_missing = [], [], 0, []
        for rid in out["run_ids"]:
            c = ks.execution_counts(ks.events(api, flow["id"], rid))
            dup_nodes += [f"{rid}:{n}" for n, k in c["succeeded"].items() if k > 1]
            dup_sinks += [f"{rid}:{n}" for n, k in c["committed"].items() if k > 1]
            if c["committed"].get("queue_note", 0) != 1:
                sink_missing.append(rid)
            resumed += len(c["leases"]) > 1
        n_api = len(pfs)
    ok = sum(1 for s in out["status"].values() if s in ("succeeded", "completed"))
    summary = {
        "runs_requested": a.runs, "runs_enqueued": len(out["run_ids"]), "runs_succeeded": ok,
        "distinct_run_ids": len(set(out["run_ids"])), "api_pods": n_api, "workers": a.workers,
        "wall_s": round(wall, 2), "throughput_runs_per_s": round(ok / wall, 3) if wall > 0 else None,
        "enqueue_ms_p50": round(pct(out["enqueue_ms"], 50), 1), "enqueue_ms_p95": round(pct(out["enqueue_ms"], 95), 1),
        "e2e_ms_p50": round(pct(out["e2e_ms"], 50), 1), "e2e_ms_p95": round(pct(out["e2e_ms"], 95), 1),
        "e2e_ms_max": round(max(out["e2e_ms"]), 1) if out["e2e_ms"] else None,
        "e2e_ms_mean": round(statistics.mean(out["e2e_ms"]), 1) if out["e2e_ms"] else None,
        "nodes_executed_twice": len(dup_nodes), "sinks_committed_twice": len(dup_sinks),
        "runs_without_exactly_one_email": len(sink_missing), "runs_resumed_under_new_lease": resumed,
        "errors": out["errors"][:10],
    }
    print(json.dumps(summary, indent=2), flush=True)
    passed = (ok == a.runs and not dup_nodes and not dup_sinks and not sink_missing and not out["errors"]
              and len(set(out["run_ids"])) == a.runs)
    print(f"RESULT: {'PASS' if passed else 'FAIL'} (no run executed twice: {not dup_nodes and not dup_sinks})")
    ks.kubectl("-n", ks.NS, "scale", f"deployment/{ks.FULL}-worker", "--replicas=1", quiet=True)
    return 0 if passed else 1


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--runs", type=int, default=100)
    p.add_argument("--workers", type=int, default=3)
    return asyncio.run(main_async(p.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
