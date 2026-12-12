# AgentOS on Kubernetes (Helm)

Status (6.6b, server mode and worker role 6.6-pre): the chart in `deploy/helm/agentos` is tested on **kind** (LIVE Kubernetes, MOCK LLM) by
`deploy/helm/ci/kind_smoke.py`, in CI (`helm-kind` job) and locally. It has **not yet been verified on a managed
cluster** (EKS, GKE, AKS). Evidence: `docs/evidence/6.6b.md`.

## What gets deployed

| Object | Purpose |
|---|---|
| Deployment `<release>-agentos-api` | HTTP API, UI and the scheduler (default 2 replicas). `AGENTOS_ROLE=api`, `AGENTOS_INPROCESS_WORKER=0`. |
| Deployment `<release>-agentos-worker` | Flow workers: the same image with `AGENTOS_ROLE=worker` (`agentos worker`). No port, no Service, no inbound traffic; exec probes on a heartbeat file. |
| Service `<release>-agentos-api` | ClusterIP for the API pods. |
| ConfigMap | Non-secret settings (paths, KMS, OTel, proxies). |
| PodDisruptionBudgets | API: `minAvailable: 1`. Workers: `maxUnavailable: 1`. |
| ScaledObject or HPA | Worker autoscaling (`autoscaling.mode`: `keda`, `cpu` or `none`). |
| NetworkPolicies | Default deny, plus explicit allows (section 9). |
| Ingress (optional) | TLS. `ingress.serverMode=true` (default): `/`, with `AGENTOS_PUBLIC_URL=https://<host>`. `serverMode=false`: `/hooks/` (and `/api/v2/scim/` when `ingress.scim=true`) only. |
| Job `<release>-agentos-migrate-<rev>` | `pre-upgrade` hook running `agentos migrate`. |

MongoDB (replica set) and Redis are **external**: managed services or your own operators. The chart does not
install them.

Every AgentOS pod runs as uid 10001 with a read-only root filesystem, no privilege escalation, all capabilities
dropped, seccomp `RuntimeDefault` and no service account token. These settings are fixed in the chart; only the
uid, gid and fsGroup are values. Writable paths are per-pod `emptyDir` volumes at `/data/agentos` and `/tmp`.

## Prerequisites

- Kubernetes 1.27+ and Helm 3.12+ or 4.x.
- A CNI that enforces NetworkPolicies (Calico, Cilium, or your cloud's policy engine). Without one the policies are
  accepted but do nothing.
- MongoDB as a replica set (the default name is `rs0`), with auth.
- Redis 7+ with a password (TLS recommended for managed Redis).
- For queue-depth autoscaling: [KEDA](https://keda.sh) 2.x.
- The AgentOS image, built from `deploy/Dockerfile` and pushed to your registry (`image.repository`, `image.tag`
  or `image.digest`).

## 1. Create the Secret (the chart never creates secret values)

One Secret in the release namespace, with these keys (key names are configurable in `secrets.keys`):

| Key | Content | Needed |
|---|---|---|
| `mongo-uri` | `mongodb://user:pass@host:27017/?replicaSet=rs0&authSource=admin` | always |
| `redis-url` | `redis://:pass@host:6379/0` (or `rediss://` for TLS) | always |
| `api-token` | instance API token, the same for every pod | always |
| `master-key` | base64 of 32 random bytes | `kms.provider=local`, or KMS with `fallbackLocal` |
| `redis-password` | the Redis password alone | `autoscaling.mode=keda` |
| `kms-vault-token` | Vault token | `kms.provider=vault` |

Generate a master key on a trusted machine:

```powershell
$k = [byte[]]::new(32); [Security.Cryptography.RandomNumberGenerator]::Fill($k); [Convert]::ToBase64String($k)
```

Create the Secret with `kubectl create secret generic agentos --from-file=...` (from files you delete afterwards),
with Sealed Secrets, or with the External Secrets Operator. Example `ExternalSecret`:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: { name: agentos, namespace: agentos }
spec:
  secretStoreRef: { name: my-store, kind: ClusterSecretStore }
  target: { name: agentos }
  data:
    - { secretKey: mongo-uri, remoteRef: { key: agentos/mongo-uri } }
    - { secretKey: redis-url, remoteRef: { key: agentos/redis-url } }
    - { secretKey: api-token, remoteRef: { key: agentos/api-token } }
    - { secretKey: master-key, remoteRef: { key: agentos/master-key } }
```

The master key must be the **same** for every pod and must only change through `agentos kms` (6.6a). Losing it
loses every vault secret, so keep a copy offline.

## 2. Install

```powershell
helm install agentos deploy/helm/agentos -n agentos --create-namespace -f my-values.yaml
```

Minimal `my-values.yaml`:

```yaml
image: { repository: registry.example.com/agentos, tag: "2.0.0a1" }
secrets: { existingSecret: agentos }
config: { internalDomains: "corp.example" }
networkPolicy:
  mongo: { peers: [ { ipBlock: { cidr: 10.20.0.0/24 } } ] }   # where Mongo is
  redis: { peers: [ { ipBlock: { cidr: 10.20.1.0/24 } } ] }   # where Redis is
  extraEgress:                                                 # LLM providers, KMS, webhooks you call
    - to: [ { ipBlock: { cidr: 0.0.0.0/0, except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16] } } ]
      ports: [ { port: 443, protocol: TCP } ]
```

The chart refuses to render unsafe or incomplete settings: no Secret named, ingress without TLS or trusted proxies,
`trustedProxies: [0.0.0.0/0]`, uid 0, an unknown KMS provider or a KMS without key id, NetworkPolicies without
Mongo or Redis peers, KEDA without a Redis address, and the test-only MOCK LLM without an explicit
acknowledgement. Use case 34 (`examples/usecases/34-kubernetes`) checks each of these.

On a fresh database the API pods create the schema at start-up. Then create the first admin (the password is read
from stdin, never echoed or logged):

```powershell
kubectl -n agentos exec -i deploy/agentos-api -- agentos users create-admin --username admin --password-stdin
```

## 3. Reaching the UI and API

### Server mode (default with an ingress, 6.6-pre)

With `ingress.enabled=true` and `ingress.serverMode=true` (the default) the ingress routes `/` to the API pods and
the chart sets `AGENTOS_PUBLIC_URL=https://<ingress.host>`. AgentOS then accepts exactly that host (plus
`localhost` / `127.0.0.1` for probes and port-forward) on every route: UI, `/api`, WebSockets, `/hooks`, SCIM,
Slack interactions and OAuth/SSO callbacks. `X-Forwarded-Host` counts only from `ingress.trustedProxies` and must
pass the same exact allowlist. Session cookies are Secure, HSTS is sent. Register OAuth / OIDC / SAML / Slack
callback URLs under `https://<ingress.host>`. Details: INSTALL.md section 3a.

`ingress.host` must be a bare hostname (no scheme, port, path or wildcard); TLS and `trustedProxies` stay required.

### Hooks-only exposure (`ingress.serverMode=false`, the 6.6b behaviour)

- The ingress exposes only signed webhooks at `/hooks/` and, with `ingress.scim=true`, SCIM at `/api/v2/scim/`
  (bearer token). The chart sets `AGENTOS_PUBLIC_HOSTS` to `ingress.host`.
- **Admins and API clients** use a port-forward:
  `kubectl -n agentos port-forward svc/agentos-api 8000:80`, then open `http://127.0.0.1:8000`.
  Port-forward traffic does not pass through NetworkPolicies; login or the API token is still required.

### Ingress and trusted proxies

```yaml
ingress:
  enabled: true
  className: nginx
  host: agentos.example.com
  tls: { secretName: agentos-tls }        # existing Secret (cert-manager or your own)
  trustedProxies: [10.0.12.0/24]          # source addresses of the ingress controller pods
networkPolicy:
  ingressController:
    namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: ingress-nginx } }
    podSelector: { matchLabels: { app.kubernetes.io/name: ingress-nginx } }
```

`trustedProxies` becomes `AGENTOS_TRUSTED_PROXIES`: only these peers may set `X-Forwarded-For`, `-Proto` and
`-Host`. Use the narrowest range that holds your controller pods (their pod CIDR or node CIDR, depending on your
CNI and `externalTrafficPolicy`). Trusting every address is refused at render time.

## 4. Key manager (6.6a)

```yaml
kms:
  provider: aws            # local | aws | gcp | azure | vault
  keyId: arn:aws:kms:eu-west-1:111122223333:key/...
  fallbackLocal: false     # true also mounts master-key and allows the local fallback
serviceAccount:
  annotations: { eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/agentos-kms }
```

Provider credentials come from the provider's own chain (IRSA, GKE Workload Identity, Azure workload identity,
Vault token file). In KMS mode without fallback the master-key file is not mounted and its directory is read-only,
so no pod can create a key of its own. Allow egress to the KMS endpoint (`networkPolicy.extraEgress`). GCP and Azure
are tested against fakes only (6.6a). Move an existing install to a KMS with `agentos kms migrate` in a pod, after
a backup.

## 5. Upgrade (with migrations)

1. Back up (section 6).
2. `helm upgrade agentos deploy/helm/agentos -n agentos -f my-values.yaml`
3. The `pre-upgrade` hook Job runs `agentos migrate` with the new image before any new pod starts. If it fails,
   Helm stops the upgrade and the old pods keep running. Read `kubectl -n agentos logs job/agentos-migrate-<rev>`.
4. API and worker pods roll (`maxUnavailable: 0`, `maxSurge: 1`). Workers get 45 s to stop. A job whose worker
   stops is picked up by another worker once its 30 s lease expires.

Rollback: `helm rollback` restores the manifests but **not** the database schema. Restore the backup from step 1
if a migration must be undone.

## 6. Backups in Kubernetes

- **Mongo:** your provider's snapshots (Atlas, DocumentDB, ...) or `mongodump` from a trusted host, on a schedule.
- **AgentOS archive** (`agentos backup`, 5.5; one archive per workspace): run it in an API pod and copy it out.

  ```powershell
  kubectl -n agentos exec deploy/agentos-api -- agentos backup --out /tmp/agentos-default.backup --workspace default
  kubectl -n agentos cp <api-pod>:/tmp/agentos-default.backup ./agentos-default.backup
  kubectl -n agentos exec <api-pod> -- rm /tmp/agentos-default.backup
  ```

  `/tmp` is a per-pod emptyDir (size `scratch.sizeLimit`). For large instances, run a CronJob of your own with the
  same image, Secret and hardening as the chart's pods that writes to object storage.
- **The Secret** (above all the master key) is backed up by your secret store, separately.
- Restore: scale workers to 0, run `agentos restore <archive>` in an API pod, then scale back.

## 7. Scaling and high availability

- **API:** stateless apart from Mongo and Redis; scale with `api.replicaCount`. Users, approvals, run state and the
  queue are shared (the smoke test logs in through every API pod).
- **Workers:** `worker.replicaCount`, or:
  - `autoscaling.mode: keda`: a KEDA ScaledObject on the length of the Redis list `agentos:queue:pending`
    (`listLength` jobs per worker, between `minReplicas` and `maxReplicas`). KEDA reads Redis with `redis-password`
    through a TriggerAuthentication. Set `autoscaling.keda.redisAddress` (and `enableTLS` for managed Redis).
  - `autoscaling.mode: cpu`: a CPU HPA. This does **not** follow queue depth.
- **No run lost or executed twice when workers scale:** jobs are leased with fencing tokens, and a worker that has
  lost its lease stops before committing. The kind smoke test scales workers 1 → 3 → 1 while runs are active; the
  load test runs 100 concurrent runs. Results: `docs/evidence/6.6b.md`.
- **Approvals** stay single-decision across API pods (Mongo claim; a concurrent second request gets 409 or the
  same result).
- **Scheduler:** runs only in API pods (cron, inbox poller, retention); they compete for a Mongo leader lock and
  one pod fires schedules. Worker pods never run the scheduler or Slack Socket Mode.
- **Worker shutdown:** on SIGTERM a worker stops leasing, waits `worker.graceSeconds` (default 30, must be below
  `worker.terminationGracePeriodSeconds`) for its current run, then releases the lease (fenced: only if it is still
  the holder). Another worker resumes the run from the event log; committed sinks are not repeated.
- **Approved runs continue in the API pod** that recorded the decision (3.1 decide path), so API pods need the same
  egress as workers for the sinks that follow an approval.
- Spread pods with `api.topologySpreadConstraints` and `worker.topologySpreadConstraints`.

Known limits (details in the evidence reports 6.6b and 6.6-pre): the webhook rate limit
(120 requests per minute per client IP) is kept per pod; v1 project-file routes write to the pod's emptyDir, which
API pods do not share.

## 8. Monitoring (OpenTelemetry, 3.6b)

```yaml
otel:
  endpoint: http://otel-collector.observability:4318
  serviceName: agentos
  resourceAttributes: deployment.environment=prod,k8s.cluster.name=prod-eu
networkPolicy:
  extraEgress:
    - to: [ { namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: observability } } } ]
      ports: [ { port: 4318, protocol: TCP } ]
```

Traces and metrics go to the collector over OTLP. Health: `GET /api/health` (the probes send `Host: localhost`).
Queue depth for dashboards: `LLEN agentos:queue:pending` in Redis, the value KEDA reads.

## 9. NetworkPolicies

| Policy | Effect |
|---|---|
| `default-deny` | All AgentOS pods of the release: no ingress and no egress unless allowed below. |
| `api-ingress` | API pods accept the HTTP port only from the ingress controller (and `extraApiIngressFrom`). |
| `egress` | All AgentOS pods: DNS, Mongo (`mongo.peers`), Redis (`redis.peers`) and `extraEgress` only. |

Workers and the migration Job accept no inbound traffic. kubelet probes are not blocked (tested with Calico).

## 10. Test it yourself (kind)

```powershell
python deploy/helm/ci/kind_smoke.py --keep               # cluster, Calico, KEDA, image, install, all checks
python deploy/helm/loadtest/run_loadtest.py --runs 100   # load test against the same cluster
kind delete cluster --name agentos-66b
```

Needs Docker, kind, kubectl and helm on PATH, and about 4 GB of memory for Docker. Use case 34
(`python examples/usecases/34-kubernetes/run.py`) needs only helm.
