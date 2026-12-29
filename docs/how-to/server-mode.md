# Run AgentOS on a server (server mode and workers)

Goal: open AgentOS under a real address such as `https://<your-host>` instead of only on `localhost`, and, if you need
more capacity, run flows in separate worker processes.

!!! warning "Verification status"
    Beta. Server mode is tested in **MOCK** mode. Separate workers were also run with real MongoDB and Redis in Docker
    Compose. The Helm chart was tested on a local Kubernetes cluster (kind), not on a managed one.

## Who can use it

Whoever sets the server's environment; there is no UI for it.

| Feature | Standalone | Platform (MongoDB + Redis) |
| --- | --- | --- |
| Server mode (`AGENTOS_PUBLIC_URL`) | Yes | Yes |
| `agentos worker` | No | Yes |

Without `AGENTOS_PUBLIC_URL`, AgentOS is in **local mode**: the UI and API answer only on `localhost` and `127.0.0.1`.

## Steps: turn on server mode

1. Put a reverse proxy with a TLS certificate in front of AgentOS. AgentOS itself listens on `127.0.0.1` by default.
2. Set the environment:

    | Variable | Value |
    | --- | --- |
    | `AGENTOS_PUBLIC_URL` | Required: `https://<your-host>`, without a path. `http://` is accepted for `localhost` and `127.0.0.1` only |
    | `AGENTOS_TRUSTED_PROXIES` | The address or range of your proxy. Only it may set the `X-Forwarded-*` headers |
    | `AGENTOS_PUBLIC_HOSTS` | Optional extra host names, separated by commas: no scheme, no port, no `*` |
    | `AGENTOS_REQUIRE_ADMIN_MFA` | Recommended: `1`. Every admin must use two-step sign-in (MFA); see [Users, sign-up and sign-in](users-and-sign-up.md) |

3. Check the configuration, then start:

    ```powershell
    agentos doctor --project my-project
    ```

    ```powershell
    agentos serve --project my-project
    ```

4. Register callback addresses (SSO, OAuth, Slack) under the public URL.

AgentOS then accepts exactly the listed hosts plus `localhost` and `127.0.0.1`. With an https URL, session cookies are
marked Secure and browsers are told to use https only (HSTS).

## Minimal example

```powershell
$env:AGENTOS_PUBLIC_URL = "https://<your-host>"
$env:AGENTOS_TRUSTED_PROXIES = "<your-proxy-ip>"
agentos serve --project my-project
```

## Run separate workers (Platform only)

A worker runs flows and nothing else: no web page, no API, no scheduler.

**Docker Compose** (from the repository root, bash):

```bash
AGENTOS_EXTERNAL_WORKERS=1 docker compose -f deploy/docker-compose.yml --profile workers up -d --wait --scale worker=2
```

`AGENTOS_EXTERNAL_WORKERS=1` stops the API from running flows itself.

**By hand:** install the `platform` extra, set `AGENTOS_MONGO_URI` and `AGENTOS_REDIS_URI` to the same values as for the
server, and run:

```powershell
agentos worker --project my-project
```

| Variable | Meaning |
| --- | --- |
| `AGENTOS_ROLE` | Container image only: `api` (default) or `worker` |
| `AGENTOS_WORKER_GRACE_S` | How long a stopping worker waits for its current run: 30 seconds by default. Then another worker resumes the run |
| `AGENTOS_WORKER_HEARTBEAT_FILE` | A file the worker keeps touching, for health checks |

**Kubernetes:** the Helm chart sets all of this. See [Kubernetes](../KUBERNETES.md).

## Check that it works

- `agentos doctor` has a `server_mode` line with the public URL, the allowed hosts and the number of trusted proxies.
- `https://<your-host>` shows the sign-in page. A request with any other host name is refused.
- A worker that is stopped normally prints `Worker stopped after N job(s).`
- Run the scripted example (MOCK), from the repository root:

    ```powershell
    .\venv\Scripts\python.exe examples/usecases/35-server-mode/run.py
    ```

## If it refuses to start

AgentOS does not start with an unsafe configuration. The message names the setting, never its value. Causes:

- a public URL that is invalid, or `http://` on a real host;
- `AGENTOS_V1_NO_AUTH=1` or `AGENTOS_DEV=1` together with a public URL;
- a malformed or wildcard name in `AGENTOS_PUBLIC_HOSTS`;
- `0.0.0.0/0` or `::/0` in `AGENTOS_TRUSTED_PROXIES`;
- for a worker: MongoDB or Redis missing, or [migrations](upgrade.md) pending.

## Limits

- AgentOS must be at the root of its host. An address like `https://<your-host>/agentos` is not supported.
- IPv6 addresses cannot be used as the host name.
- After an approval, the rest of that run continues in the API process, not in a worker. Give both the same network
  access.
- The scheduler and Slack Socket Mode run in the API process only.
- The webhook rate limit is counted per process.

General security limits: [Known limitations](../KNOWN_LIMITATIONS.md). Details:
[INSTALL.md, section 3a](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/INSTALL.md). Examples:
[use case 35](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/35-server-mode/README.md) and
[use case 34](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/34-kubernetes/README.md) (Kubernetes).
Test evidence: [6.6-pre](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/6.6-pre.md).
