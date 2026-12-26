"""
Use case 34 (6.6b, server mode + worker role 6.6-pre): deploy AgentOS on Kubernetes with the Helm chart, and refuse unsafe configurations.

MOCK: renders the chart with `helm template` (no cluster needed) and checks the output. The LIVE kind run
(install, scaling, approvals, NetworkPolicies, KEDA) is deploy/helm/ci/kind_smoke.py.

Benign: the kind test values render a hardened deployment.
Attack / misconfiguration inputs: each must be refused at render time, or ignored without weakening anything.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy" / "helm" / "agentos"
KIND_VALUES = ROOT / "deploy" / "helm" / "ci" / "values-kind.yaml"

INGRESS_OK = ["--set", "ingress.enabled=true", "--set", "ingress.host=agentos.example.com",
              "--set", "ingress.tls.secretName=agentos-tls", "--set", "ingress.trustedProxies={10.0.5.0/24}"]

# (name, extra helm args, expected substring of the render error)
REFUSED = [
    ("no existing Secret named", ["--set", "secrets.existingSecret="], "secrets.existingSecret is required"),
    ("ingress without TLS", ["--set", "ingress.enabled=true", "--set", "ingress.host=a.example.com",
                             "--set", "ingress.trustedProxies={10.0.5.0/24}"], "tls.secretName is required"),
    ("ingress without trusted proxies", ["--set", "ingress.enabled=true", "--set", "ingress.host=a.example.com",
                                         "--set", "ingress.tls.secretName=t"], "trustedProxies is required"),
    ("trust every proxy (spoofable client IP)", ["--set", "ingress.enabled=true", "--set", "ingress.host=a.example.com",
                                                 "--set", "ingress.tls.secretName=t",
                                                 "--set", "ingress.trustedProxies={0.0.0.0/0}"],
     "must not trust every address"),
    ("run as root", ["--set", "securityContext.runAsUser=0"], "non-root uid"),
    ("mock LLM without acknowledgement", ["--set", "acknowledge=null"], "TEST ONLY"),
    ("unknown key manager", ["--set", "kms.provider=homemade"], "kms.provider must be one of"),
    ("external KMS without key id", ["--set", "kms.provider=aws"], "kms.keyId is required"),
    ("NetworkPolicy with Mongo open to anything", ["--set", "networkPolicy.mongo.peers=null"],
     "networkPolicy.mongo.peers is required"),
    ("KEDA without a Redis address", ["--set", "autoscaling.mode=keda", "--set", "autoscaling.keda.redisAddress="],
     "redisAddress is required"),
    ("ingress host with a scheme / port (6.6-pre)", ["--set", "ingress.enabled=true", "--set", "ingress.host=https://a.example.com",
                                                     "--set", "ingress.tls.secretName=t",
                                                     "--set", "ingress.trustedProxies={10.0.5.0/24}"], "bare hostname"),
    ("wildcard ingress host (6.6-pre)", ["--set", "ingress.enabled=true", "--set", "ingress.host=*.example.com",
                                         "--set", "ingress.tls.secretName=t",
                                         "--set", "ingress.trustedProxies={10.0.5.0/24}"], "bare hostname"),
    ("worker grace not below the pod grace period (6.6-pre)", ["--set", "worker.graceSeconds=45"],
     "graceSeconds must be smaller"),
]

# Attempts to switch the hardening off through values: rendered, but must have no effect.
IGNORED = [
    ("privileged container", ["--set", "containerSecurityContext.privileged=true"]),
    ("writable root filesystem", ["--set", "containerSecurityContext.readOnlyRootFilesystem=false"]),
    ("add capabilities", ["--set", "containerSecurityContext.capabilities.add={NET_ADMIN}"]),
    ("privilege escalation", ["--set", "securityContext.allowPrivilegeEscalation=true"]),
]


def helm_template(extra: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(["helm", "template", "t", str(CHART), "-n", "agentos", "-f", str(KIND_VALUES), *extra],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)


def docs(rendered: str) -> list[dict]:
    return [d for d in yaml.safe_load_all(rendered) if d]


def pod_specs(objs: list[dict]) -> list[tuple[str, dict]]:
    out = []
    for o in objs:
        if o["kind"] in ("Deployment", "Job"):
            out.append((f"{o['kind']}/{o['metadata']['name']}", o["spec"]["template"]["spec"]))
    return out


def hardening_problems(objs: list[dict]) -> list[str]:
    bad = []
    for name, spec in pod_specs(objs):
        psc = spec.get("securityContext", {})
        if spec.get("automountServiceAccountToken") is not False:
            bad.append(f"{name}: service account token mounted")
        if psc.get("runAsNonRoot") is not True or psc.get("seccompProfile", {}).get("type") != "RuntimeDefault":
            bad.append(f"{name}: pod securityContext")
        for c in spec["containers"]:
            sc = c.get("securityContext", {})
            if not (sc.get("runAsNonRoot") is True and sc.get("readOnlyRootFilesystem") is True
                    and sc.get("allowPrivilegeEscalation") is False and sc.get("privileged") is False
                    and sc.get("capabilities") == {"drop": ["ALL"]}
                    and sc.get("seccompProfile", {}).get("type") == "RuntimeDefault"):
                bad.append(f"{name}/{c['name']}: container securityContext {sc}")
    return bad


def run_usecase() -> bool:
    if not shutil.which("helm"):
        print("helm not found on PATH")
        return False
    ok = True

    def check(label: str, cond: bool, detail: str = "") -> None:
        nonlocal ok
        ok &= cond
        print(f"{'PASS' if cond else 'FAIL'}  {label}{'  ' + detail if detail else ''}")

    # ---- benign
    cp = helm_template(INGRESS_OK)
    check("benign: kind values + ingress render", cp.returncode == 0, cp.stderr.strip()[-300:])
    if cp.returncode != 0:
        return False
    objs = docs(cp.stdout)
    kinds = sorted({o["kind"] for o in objs})
    check("benign: chart creates no Secret", "Secret" not in kinds, f"kinds={kinds}")
    check("benign: fixed hardening on every pod", not hardening_problems(objs), str(hardening_problems(objs)[:3]))
    deps = {o["metadata"]["name"]: o for o in objs if o["kind"] == "Deployment"}
    env = {n: {e["name"]: e.get("value") for e in d["spec"]["template"]["spec"]["containers"][0]["env"]}
           for n, d in deps.items()}
    check("benign: API pods run AGENTOS_ROLE=api without the in-process worker; worker pods AGENTOS_ROLE=worker",
          env["t-agentos-api"].get("AGENTOS_ROLE") == "api" and env["t-agentos-api"]["AGENTOS_INPROCESS_WORKER"] == "0"
          and env["t-agentos-worker"].get("AGENTOS_ROLE") == "worker"
          and "AGENTOS_INPROCESS_WORKER" not in env["t-agentos-worker"])
    wspec = deps["t-agentos-worker"]["spec"]["template"]["spec"]["containers"][0]
    check("benign: worker pods expose no port and use exec heartbeat probes (no HTTP)",
          "ports" not in wspec and all("exec" in wspec[k] and "httpGet" not in wspec[k]
                                       for k in ("startupProbe", "readinessProbe", "livenessProbe")))
    secret_refs = all(e.get("valueFrom", {}).get("secretKeyRef") for d in deps.values()
                      for e in d["spec"]["template"]["spec"]["containers"][0]["env"]
                      if e["name"] in ("AGENTOS_MONGO_URI", "AGENTOS_REDIS_URL", "AGENTOS_API_TOKEN"))
    check("benign: credentials only by reference to the existing Secret", secret_refs)
    probes = [deps["t-agentos-api"]["spec"]["template"]["spec"]["containers"][0]["readinessProbe"]["httpGet"]]
    check("benign: API probes hit /api/health with Host localhost",
          all(p["path"] == "/api/health" and {"name": "Host", "value": "localhost"} in p["httpHeaders"]
              for p in probes))
    services = [o for o in objs if o["kind"] == "Service"]
    check("benign: only the API has a Service",
          len(services) == 1 and services[0]["spec"]["selector"]["app.kubernetes.io/component"] == "api")
    ing = [o for o in objs if o["kind"] == "Ingress"][0]
    paths = [p["path"] for r in ing["spec"]["rules"] for p in r["http"]["paths"]]
    check("benign: server mode (default) ingress is TLS and routes / to the API",
          paths == ["/"] and ing["spec"]["tls"][0]["secretName"] == "agentos-tls", f"paths={paths}")
    cm = [o for o in objs if o["kind"] == "ConfigMap"][0]["data"]
    check("benign: AGENTOS_PUBLIC_URL=https://<host>, AGENTOS_TRUSTED_PROXIES from the ingress settings",
          cm.get("AGENTOS_PUBLIC_URL") == "https://agentos.example.com"
          and cm.get("AGENTOS_TRUSTED_PROXIES") == "10.0.5.0/24" and cm.get("AGENTOS_PUBLIC_HOSTS") == "agentos.example.com")
    hp = helm_template([*INGRESS_OK, "--set", "ingress.serverMode=false"])
    hobjs = docs(hp.stdout) if hp.returncode == 0 else []
    hing = [o for o in hobjs if o["kind"] == "Ingress"]
    hpaths = [p["path"] for r in (hing[0]["spec"]["rules"] if hing else []) for p in r["http"]["paths"]]
    hcm = next((o["data"] for o in hobjs if o["kind"] == "ConfigMap"), {})
    check("benign: serverMode=false keeps the 6.6b hooks-only exposure and sets no public URL",
          hpaths == ["/hooks/"] and "AGENTOS_PUBLIC_URL" not in hcm, f"paths={hpaths}")
    nps = {o["metadata"]["name"]: o for o in objs if o["kind"] == "NetworkPolicy"}
    deny = nps.get("t-agentos-default-deny", {}).get("spec", {})
    check("benign: default-deny NetworkPolicy (ingress + egress) on every AgentOS pod",
          deny.get("policyTypes") == ["Ingress", "Egress"] and "ingress" not in deny and "egress" not in deny)
    egress = nps["t-agentos-egress"]["spec"]["egress"]
    check("benign: every egress rule names its destination (no open 'to')", all(r.get("to") for r in egress))
    check("benign: PodDisruptionBudgets for API and workers",
          sorted(o["metadata"]["name"] for o in objs if o["kind"] == "PodDisruptionBudget")
          == ["t-agentos-api", "t-agentos-worker"])

    keda = helm_template(["--set", "autoscaling.mode=keda"])
    kobjs = docs(keda.stdout) if keda.returncode == 0 else []
    so = [o for o in kobjs if o["kind"] == "ScaledObject"]
    worker = [o for o in kobjs if o["kind"] == "Deployment" and o["metadata"]["name"] == "t-agentos-worker"]
    check("benign: KEDA mode scales workers on the Redis list agentos:queue:pending",
          bool(so) and so[0]["spec"]["triggers"][0]["metadata"]["listName"] == "agentos:queue:pending"
          and bool(worker) and "replicas" not in worker[0]["spec"])

    # ---- attack / misconfiguration: refused
    for label, extra, needle in REFUSED:
        cp = helm_template(extra)
        err = next((ln for ln in cp.stderr.splitlines() if "Error" in ln), cp.stderr.strip() or "rendered")
        check(f"attack: {label} -> refused", cp.returncode != 0 and needle in cp.stderr, err.split("): ")[-1][:160])

    # ---- attack: hardening override attempts are ignored
    for label, extra in IGNORED:
        cp = helm_template(extra)
        probs = hardening_problems(docs(cp.stdout)) if cp.returncode == 0 else ["render failed"]
        check(f"attack: {label} via values -> no effect", not probs, str(probs[:2]))

    return ok


async def _run_usecase_async() -> bool:  # same entry shape as the other use cases
    return run_usecase()


if __name__ == "__main__":
    sys.exit(0 if run_usecase() else 1)
