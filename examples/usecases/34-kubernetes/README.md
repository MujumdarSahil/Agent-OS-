# Use case 34: AgentOS on Kubernetes (Helm)

An operator deploys AgentOS with the Helm chart in `deploy/helm/agentos`: two API pods, flow workers that scale
on queue depth, an external MongoDB replica set and Redis, and an ingress for signed webhooks. The chart must
produce a hardened deployment and refuse configurations that would weaken it.

## Run it

```powershell
python examples/usecases/34-kubernetes/run.py        # MOCK: helm template, no cluster
python deploy/helm/ci/kind_smoke.py                 # LIVE kind cluster (see docs/KUBERNETES.md)
```

CI runs the MOCK part in `tests/e2e/test_usecase_34.py` and the LIVE kind run in the `helm-kind` job.

## Benign input

`deploy/helm/ci/values-kind.yaml` plus an ingress host, TLS Secret and trusted proxy range. Checked:

- the chart renders no Secret; credentials are only `secretKeyRef`s to the existing Secret;
- every pod: non-root, read-only root filesystem, no privilege escalation, capabilities dropped, seccomp
  RuntimeDefault, no service account token;
- API pods run with `AGENTOS_INPROCESS_WORKER=0`, worker pods with `1`; only the API has a Service;
- probes call `/api/health` with `Host: localhost`;
- the ingress is TLS-only and routes `/hooks/` only (the UI and the rest of `/api` stay localhost-only, by the
  existing DNS-rebinding defense); `AGENTOS_TRUSTED_PROXIES` and `AGENTOS_PUBLIC_HOSTS` come from the ingress settings;
- default-deny NetworkPolicy, and every egress rule names its destination;
- PodDisruptionBudgets for API and workers; KEDA mode scales on the Redis list `agentos:queue:pending`.

## Attack and misconfiguration inputs

| Input | Result |
|---|---|
| no existing Secret named | render refused |
| ingress without TLS / without trusted proxies | render refused |
| `trustedProxies: [0.0.0.0/0]` (anyone could spoof the client IP) | render refused |
| `runAsUser: 0` | render refused |
| `config.mockLlm: true` without `acknowledge: [mock-llm-test-only]` | render refused |
| unknown KMS provider, or external KMS without key id | render refused |
| NetworkPolicy on but Mongo / Redis peers empty (an open egress rule) | render refused |
| KEDA without a Redis address | render refused |
| `privileged`, writable root filesystem, added capabilities, privilege escalation through values | ignored: the hardening is fixed in the chart |
