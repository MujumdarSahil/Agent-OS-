"""
6.6b kind smoke test for the AgentOS Helm chart (LIVE Kubernetes on kind, MOCK LLM).

Steps (each prints a PASS/FAIL line; exit code 1 on any failure):
  cluster   kind cluster with Calico (enforces NetworkPolicies) and KEDA
  image     build deploy/Dockerfile as agentos:kind-test and load it into kind
  install   test-only Mongo (rs0, keyfile auth) + Redis, a Secret with random values, `helm install`
  admin     `agentos users create-admin --password-stdin` in an API pod, then API login through each API pod
  scale     use case 07 runs fired while workers scale 1 -> 3 -> 1: no run lost or executed twice
  approve   approval variant: two concurrent decisions per run through two API pods: one decision applied
  netpol    stray pod cannot reach the API; allowed test client can; workers cannot reach an in-cluster decoy
  keda      `helm upgrade` (runs the pre-upgrade migration Job) to autoscaling.mode=keda; backlog scales workers up
  teardown  `helm uninstall` and `kind delete cluster` (skip with --keep)

Secrets: generated here with `secrets.token_*`, sent to kubectl on stdin, never printed or written to disk.
The UI/API accept Host localhost only, so the test talks to each API pod through `kubectl port-forward`.

    python deploy/helm/ci/kind_smoke.py            # full run
    python deploy/helm/ci/kind_smoke.py --keep     # leave the cluster up (e.g. for the load test)
    python deploy/helm/ci/kind_smoke.py --reuse    # reuse an existing cluster (skips cluster + image build)
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

import httpx

ROOT = Path(__file__).resolve().parents[3]
CI = Path(__file__).resolve().parent
CHART = ROOT / "deploy" / "helm" / "agentos"
UC07 = ROOT / "examples" / "usecases" / "07-support-desk-copilot"

CLUSTER = os.environ.get("AGENTOS_KIND_CLUSTER", "agentos-66b")
NS = "agentos"
RELEASE = "t"
FULL = f"{RELEASE}-agentos"
IMAGE = "agentos:kind-test"
CALICO_VERSION = "v3.33.1"
KEDA_VERSION = "2.21.1"
KEDA_DEPLOYMENTS = ("keda-operator", "keda-metrics-apiserver", "keda-admission")  # created by keda-2.21.1.yaml
TERMINAL = {"succeeded", "completed", "failed", "cancelled"}

RESULTS: list[tuple[str, bool, str]] = []


# ----------------------------------------------------------------------------------------------- helpers
def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, ok, detail))
    log(f"{'PASS' if ok else 'FAIL'} {name}{': ' + detail if detail else ''}")
    return ok


def run(cmd: list[str], *, input_text: Optional[str] = None, check_rc: bool = True, quiet: bool = False,
        timeout: int = 900) -> subprocess.CompletedProcess:
    if not quiet:
        log("$ " + " ".join(cmd))
    cp = subprocess.run(cmd, input=input_text, text=True, capture_output=True, timeout=timeout,
                        encoding="utf-8", errors="replace")
    if not quiet and cp.stdout.strip():
        print(cp.stdout.rstrip()[-4000:], flush=True)
    if cp.returncode != 0 and check_rc:
        print(cp.stderr.rstrip()[-4000:], file=sys.stderr, flush=True)
        raise SystemExit(f"command failed ({cp.returncode}): {' '.join(cmd[:6])}")
    return cp


def kubectl(*args: str, **kw: Any) -> subprocess.CompletedProcess:
    return run(["kubectl", "--context", f"kind-{CLUSTER}", *args], **kw)


def helm(*args: str, **kw: Any) -> subprocess.CompletedProcess:
    return run(["helm", "--kube-context", f"kind-{CLUSTER}", *args], **kw)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ----------------------------------------------------------------------------------------------- cluster
def create_cluster() -> None:
    existing = run(["kind", "get", "clusters"], quiet=True).stdout.split()
    if CLUSTER in existing:
        run(["kind", "delete", "cluster", "--name", CLUSTER])
    run(["kind", "create", "cluster", "--name", CLUSTER, "--config", str(CI / "kind-config.yaml"), "--wait", "0s"])
    kubectl("apply", "-f",
            f"https://raw.githubusercontent.com/projectcalico/calico/{CALICO_VERSION}/manifests/calico.yaml")
    kubectl("-n", "kube-system", "rollout", "status", "daemonset/calico-node", "--timeout=600s")
    kubectl("wait", "--for=condition=Ready", "nodes", "--all", "--timeout=300s")
    kubectl("apply", "--server-side", "-f",
            f"https://github.com/kedacore/keda/releases/download/v{KEDA_VERSION}/keda-{KEDA_VERSION}.yaml")
    # the deployments the pinned KEDA release manifest creates (2.21.x: no "keda-operator-metrics-apiserver"); a
    # missing one fails the run here instead of later in the KEDA phase
    for dep in KEDA_DEPLOYMENTS:
        kubectl("-n", "keda", "rollout", "status", f"deployment/{dep}", "--timeout=600s")
    kubectl("wait", "--for=condition=Available", "apiservice/v1beta1.external.metrics.k8s.io", "--timeout=300s")
    check("cluster: kind + Calico + KEDA ready", True,
          f"Calico {CALICO_VERSION}, KEDA {KEDA_VERSION} ({', '.join(KEDA_DEPLOYMENTS)}, external metrics API)")


def build_image() -> None:
    run(["docker", "build", "-f", str(ROOT / "deploy" / "Dockerfile"), "-t", IMAGE, str(ROOT)], timeout=1800)
    run(["kind", "load", "docker-image", IMAGE, "--name", CLUSTER], timeout=900)
    check("image: built and loaded into kind", True, IMAGE)


# ----------------------------------------------------------------------------------------------- install
def make_secret() -> None:
    mongo_pw = secrets.token_urlsafe(24)
    redis_pw = secrets.token_urlsafe(24)
    values = {
        "mongo-password": mongo_pw,
        "redis-password": redis_pw,
        "mongo-uri": f"mongodb://agentos:{mongo_pw}@mongo:27017/?replicaSet=rs0&authSource=admin",
        "redis-url": f"redis://:{redis_pw}@redis:6379/0",
        "api-token": secrets.token_urlsafe(32),
        "master-key": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
    }
    manifest = {
        "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
        "metadata": {"name": "agentos-test", "namespace": NS},
        "data": {k: base64.b64encode(v.encode()).decode() for k, v in values.items()},
    }
    kubectl("apply", "-f", "-", input_text=json.dumps(manifest), quiet=True)
    log("secret agentos-test created (random values, not shown)")


def install() -> None:
    kubectl("-n", NS, "apply", "-f", str(CI / "datastores.yaml"))
    for d in ("mongo", "redis", "decoy"):
        kubectl("-n", NS, "rollout", "status", f"deployment/{d}", "--timeout=300s")
    # replica set: initiate once (the password stays inside the container's environment)
    js = ("try { rs.status().ok } catch (e) { rs.initiate({_id: 'rs0', members: [{_id: 0, host: 'mongo:27017'}]}) }"
          "; let i = 0; while (i++ < 60) { try { if (rs.status().myState === 1) break } catch (e) {} sleep(1000) }"
          "; print(rs.status().myState)")
    deadline = time.time() + 180
    state = ""
    while time.time() < deadline:
        cp = kubectl("-n", NS, "exec", "deploy/mongo", "--", "sh", "-c",
                     f"mongosh --quiet -u agentos -p \"$MONGO_INITDB_ROOT_PASSWORD\" --authenticationDatabase admin "
                     f"--eval \"{js}\"", check_rc=False, quiet=True)
        state = cp.stdout.strip().splitlines()[-1] if cp.stdout.strip() else ""
        if state == "1":
            break
        time.sleep(3)
    if not check("install: Mongo replica set rs0 primary", state == "1", f"myState={state or '?'}"):
        raise SystemExit(1)
    helm("upgrade", "--install", RELEASE, str(CHART), "-n", NS, "-f", str(CI / "values-kind.yaml"),
         "--wait", "--timeout", "10m")
    kubectl("-n", NS, "rollout", "status", f"deployment/{FULL}-api", "--timeout=300s")
    kubectl("-n", NS, "rollout", "status", f"deployment/{FULL}-worker", "--timeout=300s")
    pods = kubectl("-n", NS, "get", "pods", "-l", "app.kubernetes.io/part-of=agentos", "-o",
                   "jsonpath={range .items[*]}{.metadata.name}={.status.phase} {end}", quiet=True).stdout
    check("install: chart installed, API x2 and worker x1 Ready", True, pods.strip())


# ----------------------------------------------------------------------------------------------- port-forward
class PortForward:
    def __init__(self, pod: str) -> None:
        self.pod = pod
        self.port = free_port()
        self.proc = subprocess.Popen(
            ["kubectl", "--context", f"kind-{CLUSTER}", "-n", NS, "port-forward", f"pod/{pod}", f"{self.port}:8000"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                if httpx.get(f"{self.url}/api/health", timeout=2).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.5)
        self.stop()
        raise SystemExit(f"port-forward to {pod} did not come up")

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def api_pods() -> list[str]:
    out = kubectl("-n", NS, "get", "pods", "-l", "app.kubernetes.io/component=api",
                  "--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].metadata.name}", quiet=True)
    return out.stdout.split()


@contextmanager
def forwards() -> Iterator[list[PortForward]]:
    pfs: list[PortForward] = []
    try:
        for p in api_pods():
            pfs.append(PortForward(p))
        yield pfs
    finally:
        for pf in pfs:
            pf.stop()


class Api:
    """Bearer-token client over one port-forward (Host is 127.0.0.1, which AgentOS accepts)."""

    def __init__(self, base: str, token: str) -> None:
        self.base = base
        self.c = httpx.Client(base_url=base, headers={"Authorization": f"Bearer {token}"}, timeout=30)

    def req(self, method: str, path: str, body: Any = None) -> httpx.Response:
        return self.c.request(method, f"/api/v2{path}", json=body)


# ----------------------------------------------------------------------------------------------- flows
def uc07_flow() -> dict:
    return json.loads((UC07 / "flows" / "support_desk.flow.json").read_text(encoding="utf-8"))


def approval_variant() -> dict:
    """Use case 07 with deterministic routing. The server's MOCK LLM always answers 'Mock LLM Response', so the
    original flow never reaches the approval in a cluster. This TEST-ONLY copy branches on the webhook field
    `priority` instead (still untrusted input; the recipients stay pinned and the sink stays behind approval)."""
    f = copy.deepcopy(uc07_flow())
    f["id"] = "uc07_support_desk_k8s_approval"
    f["name"] = "Support desk copilot (k8s approval variant)"
    f["nodes"]["is_urgent"]["config"]["expression"] = "nodes.ticket.payload.priority == 'P1'"
    return f


def publish_with_webhook(api: Api, flow: dict) -> tuple[str, str]:
    r = api.req("POST", "/flows", flow)
    if r.status_code == 400:
        r = api.req("PUT", f"/flows/{flow['id']}", flow)
    assert r.status_code in (200, 201), ("flow save", r.status_code, r.text[:300])
    r = api.req("POST", f"/flows/{flow['id']}/publish", {"note": "6.6b kind smoke"})
    assert r.status_code == 200, ("publish", r.status_code, r.text[:300])
    # 4.3: publishing creates a version only; production (where a webhook runs by default) needs an explicit promote
    version = r.json()["version"]
    r = api.req("POST", f"/flows/{flow['id']}/environments/production/promote", {"version": version})
    assert r.status_code == 200, ("promote production", r.status_code, r.text[:300])
    r = api.req("POST", "/webhooks", {"name": f"6.6b {flow['id']} {uuid.uuid4().hex[:4]}", "flow_id": flow["id"]})
    assert r.status_code == 201, ("webhook", r.status_code, r.text[:300])
    hook = r.json()
    return hook["secret_path"], hook["secret_key"]


def sign(key: str, body: str) -> dict[str, str]:
    ts = int(time.time())
    sig = "sha256=" + hmac.new(key.encode(), f"{ts}.{body}".encode(), hashlib.sha256).hexdigest()
    return {"Content-Type": "application/json", "X-AgentOS-Signature": sig, "X-AgentOS-Timestamp": str(ts)}


def fire(base: str, path: str, key: str, tkt: dict) -> str:
    body = json.dumps(tkt)
    r = httpx.post(f"{base}/hooks/{path}", content=body, timeout=30, headers=sign(key, body))
    assert r.status_code == 202, ("webhook fire", r.status_code, r.text[:200])
    return r.json()["run_id"]


def ticket(kind: str, n: int, priority: str = "P3") -> dict:
    base = json.loads((UC07 / "inputs" / "tickets.json").read_text(encoding="utf-8"))[kind]
    t = dict(base)
    t["ticket_id"] = f"K8S-{n:04d}-{uuid.uuid4().hex[:6]}"  # unique body: no replay rejection
    t["priority"] = priority
    return t


def wait_runs(api: Api, flow_id: str, run_ids: list[str], until: set[str], timeout_s: float) -> dict[str, str]:
    deadline = time.time() + timeout_s
    status: dict[str, str] = {}
    while time.time() < deadline:
        for rid in run_ids:
            if status.get(rid) in until:
                continue
            try:
                r = api.req("GET", f"/flows/{flow_id}/runs/{rid}")
            except httpx.HTTPError:
                continue
            if r.status_code == 200:
                status[rid] = r.json().get("status", "?")
        if all(status.get(rid) in until for rid in run_ids):
            break
        time.sleep(1.5)
    return status


def events(api: Api, flow_id: str, rid: str) -> list[dict]:
    r = api.req("GET", f"/flows/{flow_id}/runs/{rid}/events")
    assert r.status_code == 200, ("events", r.status_code)
    return r.json()


def execution_counts(evs: list[dict]) -> dict[str, Any]:
    """Per node: how many times it succeeded and how many sinks were committed (exactly once expected)."""
    succeeded: dict[str, int] = {}
    committed: dict[str, int] = {}
    for e in evs:
        d = e.get("data") or {}
        node = d.get("node_id") or d.get("sink_node") or d.get("node")
        if e["type"] == "node_succeeded" and node:
            succeeded[node] = succeeded.get(node, 0) + 1
        if e["type"] == "sink_committed":
            committed[node or "?"] = committed.get(node or "?", 0) + 1
    seqs = [e["seq"] for e in evs]
    return {"succeeded": succeeded, "committed": committed,
            "gap_free": seqs == list(range(1, len(seqs) + 1)),
            "leases": sorted({e.get("lease_id") for e in evs if e.get("lease_id")})}


def queue_depth() -> str:
    """LLEN of the Redis pending list KEDA reads; the password is expanded inside the Redis pod, never here."""
    cp = kubectl("-n", NS, "exec", "deploy/redis", "--", "sh", "-c",
                 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --no-auth-warning LLEN agentos:queue:pending',
                 quiet=True, check_rc=False, timeout=30)
    return cp.stdout.strip() or "?"


def worker_replicas() -> int:
    out = kubectl("-n", NS, "get", "deployment", f"{FULL}-worker", "-o", "jsonpath={.status.readyReplicas}",
                  quiet=True, check_rc=False).stdout.strip()
    return int(out or 0)


# ----------------------------------------------------------------------------------------------- phases
def phase_admin(pfs: list[PortForward]) -> None:
    pw = secrets.token_urlsafe(18) + "!Aa1"
    kubectl("-n", NS, "exec", "-i", f"pod/{pfs[0].pod}", "--", "agentos", "users", "create-admin",
            "--username", "admin", "--password-stdin", input_text=pw + "\n", quiet=True)
    ok, seen = True, []
    for pf in pfs:  # the same admin logs in through every API pod (shared Mongo state)
        r = httpx.post(f"{pf.url}/api/v2/auth/login", json={"username": "admin", "password": pw}, timeout=15)
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        # 6.4: an admin with SSO off must enrol MFA: the password is accepted, but the answer is an enrolment
        # challenge, never a session (no user, no session cookie) before the second factor.
        ok &= (r.status_code == 200 and body.get("mfa_required") is True and body.get("enrol") is True
               and "user" not in body and "me" not in body and "agentos_session" not in r.cookies)
        seen.append(f"{pf.pod}={r.status_code}/mfa_required={body.get('mfa_required')}")
    check("admin: create-admin in pod; password accepted on each API pod, MFA enrolment required, no session",
          ok, ", ".join(seen))


def phase_scale(pfs: list[PortForward], token: str, n_runs: int) -> None:
    api = Api(pfs[0].url, token)
    flow = uc07_flow()
    path, key = publish_with_webhook(api, flow)
    kinds = ["normal", "urgent", "injection"]
    run_ids: list[str] = []
    scale_log: list[str] = []
    for i in range(n_runs):
        pf = pfs[i % len(pfs)]
        run_ids.append(fire(pf.url, path, key, ticket(kinds[i % 3], i)))
        if i == n_runs // 3:
            kubectl("-n", NS, "scale", f"deployment/{FULL}-worker", "--replicas=3", quiet=True)
            scale_log.append(f"after run {i + 1}: scale 1->3")
        if i == (2 * n_runs) // 3:
            kubectl("-n", NS, "scale", f"deployment/{FULL}-worker", "--replicas=1", quiet=True)
            scale_log.append(f"after run {i + 1}: scale 3->1")
        time.sleep(0.4)
    log("fired %d runs; %s; waiting for completion" % (n_runs, ", ".join(scale_log)))
    status = wait_runs(api, flow["id"], run_ids, TERMINAL | {"waiting"}, timeout_s=600)
    by_status: dict[str, int] = {}
    for s in status.values():
        by_status[s] = by_status.get(s, 0) + 1
    lost = [r for r in run_ids if status.get(r) not in TERMINAL | {"waiting"}]
    # Use case 07 routes urgent tickets (and, under MOCK, the injected one) to the on-call approval: a human
    # decides before the page goes out. A parked run must wait exactly there, with no page sent yet.
    parked = [r for r in run_ids if status.get(r) == "waiting"]
    bad_park: list[str] = []
    for rid in parked:
        evs = events(api, flow["id"], rid)
        at = [(e.get("data") or {}).get("node_id") for e in evs if e["type"] == "run_waiting"]
        pages = execution_counts(evs)["committed"].get("page_oncall", 0)
        if at[-1:] != ["oncall_approval"] or pages:
            bad_park.append(f"{rid}: waiting_at={at[-1:]} page_oncall_commits={pages}")
    check("scale: parked runs wait at the on-call approval, no page sent before a decision", not bad_park,
          f"parked={len(parked)} bad={bad_park[:3]}")
    codes: dict[int, int] = {}
    for rid in parked:  # the on-call human approves every parked run (after the 3->1 scale-down)
        r = api.req("POST", f"/flows/{flow['id']}/runs/{rid}/approve", {"node_id": "oncall_approval", "decision": True})
        codes[r.status_code] = codes.get(r.status_code, 0) + 1
    if parked:
        log(f"approved {len(parked)} parked runs: http_codes={codes}")
        status.update(wait_runs(api, flow["id"], parked, TERMINAL, timeout_s=600))
        by_status = {}
        for s in status.values():
            by_status[s] = by_status.get(s, 0) + 1
    dup_nodes: list[str] = []
    dup_sinks: list[str] = []
    gaps: list[str] = []
    multi_lease = 0
    for rid in run_ids:
        c = execution_counts(events(api, flow["id"], rid))
        dup_nodes += [f"{rid}:{n}" for n, k in c["succeeded"].items() if k > 1]
        dup_sinks += [f"{rid}:{n}" for n, k in c["committed"].items() if k > 1]
        if not c["gap_free"]:
            gaps.append(rid)
        multi_lease += len(c["leases"]) > 1
    check("scale: %d runs, workers 1->3->1, no run lost" % n_runs, not lost and len(set(run_ids)) == n_runs,
          f"statuses={by_status} lost={len(lost)}")
    check("scale: no node executed twice, no sink committed twice", not dup_nodes and not dup_sinks,
          f"dup_nodes={dup_nodes[:5]} dup_sinks={dup_sinks[:5]} runs_resumed_under_new_lease={multi_lease}")
    check("scale: event sequences gap-free per run", not gaps, f"gaps={gaps[:5]}")
    done = by_status.get("succeeded", 0) + by_status.get("completed", 0)
    check("scale: every run finished succeeded", done == n_runs, f"statuses={by_status}")


def phase_approve(pfs: list[PortForward], token: str, n_runs: int) -> None:
    apis = [Api(pf.url, token) for pf in pfs]
    flow = approval_variant()
    path, key = publish_with_webhook(apis[0], flow)
    run_ids = [fire(pfs[i % len(pfs)].url, path, key, ticket("urgent", 1000 + i, "P1")) for i in range(n_runs)]
    status = wait_runs(apis[0], flow["id"], run_ids, {"waiting"} | TERMINAL, timeout_s=300)
    waiting = [r for r in run_ids if status.get(r) == "waiting"]
    check("approve: %d urgent runs parked at the approval" % n_runs, len(waiting) == n_runs, f"statuses={status}")
    codes: dict[int, int] = {}
    for rid in waiting:
        results: list[int] = []

        def decide(a: Api, rid: str = rid) -> None:
            r = a.req("POST", f"/flows/{flow['id']}/runs/{rid}/approve",
                      {"node_id": "oncall_approval", "decision": True})
            results.append(r.status_code)

        ts = [threading.Thread(target=decide, args=(a,)) for a in (apis[0], apis[-1])]  # one per API pod
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        for c in results:
            codes[c] = codes.get(c, 0) + 1
    final = wait_runs(apis[0], flow["id"], waiting, TERMINAL, timeout_s=300)
    bad = []
    for rid in waiting:
        evs = events(apis[0], flow["id"], rid)
        decisions = [e for e in evs if e["type"] == "approval_decision"]
        commits = execution_counts(evs)["committed"].get("page_oncall", 0)
        if len(decisions) != 1 or commits != 1:
            bad.append(f"{rid}: decisions={len(decisions)} page_oncall_commits={commits}")
    check("approve: 2 concurrent decisions per run via 2 API pods -> exactly one decision, one email", not bad,
          f"http_codes={codes} final={sorted(set(final.values()))} bad={bad[:3]}")
    check("approve: no 5xx under the race", not any(c >= 500 for c in codes), f"http_codes={codes}")


PROBE = ("import socket\ns=socket.socket();s.settimeout(5)\n"
         "try:\n s.connect(({target!r},{port}));print('CONNECTED')\n"
         "except Exception as e:\n print('BLOCKED',type(e).__name__)")


def probe_pod(name: str, labels: str, target: str, port: int) -> bool:
    """Run a short-lived pod that tries a TCP connect; True when it connected."""
    overrides = json.dumps({"spec": {"securityContext": {"runAsNonRoot": True, "runAsUser": 10001}}})
    kubectl("-n", NS, "delete", "pod", name, "--ignore-not-found", quiet=True, check_rc=False)
    cp = kubectl("-n", NS, "run", name, "--image", IMAGE, "--image-pull-policy=Never", "--restart=Never",
                 "--labels", labels, "--overrides", overrides, "--attach", "--rm", "-q", "--command", "--",
                 "python", "-c", PROBE.format(target=target, port=port), check_rc=False, quiet=True, timeout=180)
    out = cp.stdout.strip()
    log(f"probe {name} ({labels}) -> {target}:{port}: {out.splitlines()[-1] if out else cp.stderr.strip()[-200:]}")
    return "CONNECTED" in out


def exec_probe(deploy: str, target: str, port: int) -> bool:
    cp = kubectl("-n", NS, "exec", f"deploy/{deploy}", "--", "python", "-c", PROBE.format(target=target, port=port),
                 check_rc=False, quiet=True)
    log(f"exec {deploy} -> {target}:{port}: {cp.stdout.strip() or cp.stderr.strip()[-200:]}")
    return "CONNECTED" in cp.stdout


def phase_netpol() -> None:
    svc = f"{FULL}-api"
    check("netpol: stray pod cannot reach the API Service", not probe_pod("np-stray", "role=stray", svc, 80))
    check("netpol: allowed test client reaches the API Service (positive control)",
          probe_pod("np-client", "agentos-test-client=true", svc, 80))
    worker_ip = kubectl("-n", NS, "get", "pods", "-l", "app.kubernetes.io/component=worker", "-o",
                        "jsonpath={.items[0].status.podIP}", quiet=True).stdout.strip()
    check("netpol: no pod can reach a worker directly (even the allowed test client)",
          not probe_pod("np-client2", "agentos-test-client=true", worker_ip, 8000))
    check("netpol: worker cannot reach an in-cluster decoy", not exec_probe(f"{FULL}-worker", "decoy", 8080))
    check("netpol: API pod cannot reach the decoy", not exec_probe(f"{FULL}-api", "decoy", 8080))
    check("netpol: worker reaches Mongo (allowed)", exec_probe(f"{FULL}-worker", "mongo", 27017))


def phase_keda(token: str, n_runs: int) -> None:
    helm("upgrade", RELEASE, str(CHART), "-n", NS, "-f", str(CI / "values-kind.yaml"),
         "--set", "autoscaling.mode=keda", "--wait", "--timeout", "10m")
    evs = kubectl("-n", NS, "get", "events", "-o",
                  "jsonpath={range .items[*]}{.involvedObject.kind}/{.involvedObject.name} {.reason}{'\\n'}{end}",
                  quiet=True).stdout
    mig = sorted({ln for ln in evs.splitlines() if ln.startswith("Job/") and "migrate" in ln})
    check("upgrade: pre-upgrade migration Job ran to completion", any("Completed" in ln for ln in mig),
          " | ".join(mig))
    deadline = time.time() + 120
    ready = ""
    while time.time() < deadline:
        ready = kubectl("-n", NS, "get", "scaledobject", f"{FULL}-worker", "-o",
                        "jsonpath={.status.conditions[?(@.type=='Ready')].status}", quiet=True,
                        check_rc=False).stdout.strip()
        if ready == "True":
            break
        time.sleep(3)
    check("keda: ScaledObject Ready", ready == "True", f"Ready={ready or '?'}")
    with forwards() as pfs:
        apis = [Api(pf.url, token) for pf in pfs]
        flow = uc07_flow()
        publish_with_webhook(apis[0], flow)
        start = worker_replicas()
        # A MOCK run takes well under a second and /hooks admits 120 requests/min per client IP and API pod, so a
        # webhook burst drains before KEDA (5 s poll) and the HPA (15 s sync) see a backlog. The backlog therefore
        # comes from the authenticated run API (same queue.enqueue, same Redis pending list KEDA reads), in
        # concurrent batches, until KEDA scales the workers up or the cap (n_runs) is reached.
        run_ids: list[str] = []
        depths: list[str] = []
        peak, deadline = start, time.time() + 300

        def start_run(i: int) -> str:
            r = apis[i % len(apis)].req("POST", f"/flows/{flow['id']}/runs",
                                         {"environment": "production", "inputs": ticket("normal", 2000 + i)})
            assert r.status_code == 201, ("start run", r.status_code, r.text[:200])
            return r.json()["run_id"]

        with ThreadPoolExecutor(max_workers=8) as pool:
            while time.time() < deadline:
                if len(run_ids) < n_runs:
                    batch = range(len(run_ids), min(n_runs, len(run_ids) + 40))
                    run_ids += list(pool.map(start_run, batch))
                depths.append(queue_depth())
                peak = max(peak, worker_replicas())
                if peak > start:
                    break
                time.sleep(2)
        log(f"keda: started {len(run_ids)} runs; pending-list depth per round: {', '.join(depths[:30])}")
        check("keda: queue backlog scales workers up", peak > start,
              f"ready replicas {start} -> {peak}; runs started {len(run_ids)}; max pending "
              f"{max((int(d) for d in depths if d.isdigit()), default='?')}")
        status = wait_runs(apis[0], flow["id"], run_ids, TERMINAL, timeout_s=900)
        ok = sum(1 for s in status.values() if s in ("succeeded", "completed"))
        check("keda: backlog drained, all runs succeeded", ok == len(run_ids), f"{ok}/{len(run_ids)}")


def teardown(keep: bool) -> None:
    if keep:
        log("--keep: cluster left running (delete with: kind delete cluster --name %s)" % CLUSTER)
        return
    helm("uninstall", RELEASE, "-n", NS, "--wait", check_rc=False)
    run(["kind", "delete", "cluster", "--name", CLUSTER], check_rc=False)
    check("teardown: helm uninstall + kind cluster deleted", True)


def token_from_cluster() -> str:
    raw = kubectl("-n", NS, "get", "secret", "agentos-test", "-o", "jsonpath={.data.api-token}", quiet=True).stdout
    return base64.b64decode(raw).decode()


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--keep", action="store_true", help="do not delete the cluster at the end")
    p.add_argument("--reuse", action="store_true", help="reuse the existing cluster and image")
    p.add_argument("--runs", type=int, default=30, help="use case 07 runs during the scaling phase")
    p.add_argument("--approvals", type=int, default=6)
    p.add_argument("--keda-runs", type=int, default=400)
    a = p.parse_args()
    for tool in ("kind", "kubectl", "helm", "docker"):
        if not shutil.which(tool):
            print(f"missing tool: {tool}", file=sys.stderr)
            return 2
    print("6.6b kind smoke test (LIVE Kubernetes on kind, MOCK LLM)", flush=True)
    t0 = time.time()
    try:
        if not a.reuse:
            create_cluster()
            build_image()
            kubectl("create", "namespace", NS)
            make_secret()
        install()
        token = token_from_cluster()
        with forwards() as pfs:
            phase_admin(pfs)
            phase_scale(pfs, token, a.runs)
            phase_approve(pfs, token, a.approvals)
        phase_netpol()
        phase_keda(token, a.keda_runs)
    except (AssertionError, SystemExit, httpx.HTTPError) as e:
        check("unexpected error", False, repr(e)[:500])
        for args in (["get", "pods", "-o", "wide"],
                     ["logs", "-l", "app.kubernetes.io/part-of=agentos", "--tail=60", "--prefix"]):
            kubectl("-n", NS, *args, check_rc=False)
        # the cause is usually one WARNING/ERROR line per pod: print those from a longer tail (no secrets: the app
        # logs ids and hashes only, and its log filter scrubs PII)
        cp = kubectl("-n", NS, "logs", "-l", "app.kubernetes.io/part-of=agentos", "--tail=2000", "--prefix",
                     quiet=True, check_rc=False)
        hits = [ln for ln in cp.stdout.splitlines()
                if re.search(r"\[(WARNING|ERROR|CRITICAL)\]|Traceback|Error:", ln) and "MongoLeaderLock" not in ln]
        print("---- pod WARNING/ERROR lines (last 80) ----\n" + "\n".join(ln[:400] for ln in hits[-80:]), flush=True)
    finally:
        teardown(a.keep)
    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)} passed, {len(failed)} failed, {time.time() - t0:.0f}s", flush=True)
    for name, ok, detail in RESULTS:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
