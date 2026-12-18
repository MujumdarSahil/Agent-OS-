# Install from source: the detailed walkthrough

For **Docker Compose**, **`pip install agentos`**, or **from-source** production setup, backups, upgrades, and diagnostics (`agentos init`, `agentos serve`, `agentos doctor`, `agentos migrate`, `agentos backup`, `agentos restore`), see [INSTALL.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/INSTALL.md).

This walks you from a clean machine to the visual flow builder running in **MOCK mode**: no API keys,
no cost, a simulated LLM, and emails that are never actually sent. In MOCK mode every model call (agent, llm and
extraction nodes) is answered by a built-in scripted model: no model provider is contacted even if provider keys are
set in your environment or in a `.env` file (checked by `tests/security/awib/test_mock_no_egress.py`).

> Verified from a fresh clone on Windows 11 / PowerShell 5.1 (see `docs/evidence/raw/2.3-cp3-readme-quickstart.txt`).
> The macOS/Linux commands are the direct equivalents but were not run on macOS/Linux in that check.

## 1. Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| Python | 3.11 | backend (`requires-python >= 3.11`) |
| Node.js | 20.19+ or 22.12+ (required by Vite 8) | web UI |
| Git | any recent | cloning |
| Docker Desktop | any recent | **only** Platform mode (MongoDB/Redis) |

## 2. Get the code and install

Windows PowerShell:
```powershell
git clone https://github.com/MujumdarSahil/Agent-OS-.git agentos
cd agentos
git checkout 2.0
python -m venv venv
.\venv\Scripts\python.exe -m pip install --upgrade pip
.\venv\Scripts\python.exe -m pip install -e .
cd ui
npm install
cd ..
```

macOS / Linux:
```bash
git clone https://github.com/MujumdarSahil/Agent-OS-.git agentos
cd agentos
git checkout 2.0
python3.11 -m venv venv
./venv/bin/python -m pip install --upgrade pip
./venv/bin/python -m pip install -e .
cd ui && npm install && cd ..
```

## 3. Quick start in MOCK mode (no API keys, no cost)

Use two terminals, both starting in the `agentos` folder.

**Terminal 1: backend.** These variables turn on the mock LLM, let runs started from the UI
actually execute (in-process worker), and trust `corp.local` as an internal email domain for the
examples (no domain is trusted by default).

Windows PowerShell:
```powershell
$env:AGENTOS_MOCK_LLM = "1"
$env:AGENTOS_INPROCESS_WORKER = "1"
$env:AGENTOS_INTERNAL_DOMAINS = "corp.local"
$env:AGENTOS_PROJECT = "demo"
.\venv\Scripts\python.exe -m uvicorn agentos_server.app:create_app --factory --host 127.0.0.1 --port 8000
```

macOS / Linux:
```bash
export AGENTOS_MOCK_LLM=1 AGENTOS_INPROCESS_WORKER=1 AGENTOS_INTERNAL_DOMAINS=corp.local AGENTOS_PROJECT=demo
./venv/bin/python -m uvicorn agentos_server.app:create_app --factory --host 127.0.0.1 --port 8000
```

**Terminal 2: web UI.**
```bash
cd ui
npm run dev
```

**Open the app** at http://localhost:5173/. On the first start there are no users yet, so the **setup page**
asks for the local API token (the backend prints where it is stored, by default `~/.agentos/api.token`) and creates
the first admin account; after that you log in with a username and password. Instead of the setup page you can also
run `agentos users create-admin`. Add more people under **Settings → Users** with a role: viewer (read), approver
(+ approve runs), builder (+ build, publish and run flows) or admin (everything).

**First thing to try:** build and publish the use case 01 flow in the visual builder (**Flows → + New
flow → Build visually**). The step-by-step walkthrough is in
[examples/usecases/05-visual-builder/README.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/05-visual-builder/README.md):
publish the safe version (recipient pinned), then remove the pinned recipient and watch publish refuse
the unsafe version and highlight the path.

**Describe it (4.0):** **Flows → + New flow → Describe it**. Click an example (support desk triage, phishing triage,
daily digest by email) or write your own description, then **Build draft**. You get a read-only preview with
UNTRUSTED steps marked, a step-by-step explanation, a security summary and the check result. Answer any questions
(AgentOS never guesses a recipient), click a one-click fix if the check fails, **Refine** with a follow-up, and
**Create draft** to open it in the visual editor, where the normal **Publish** runs the check again. In MOCK mode a
scripted model answers the examples; with a real provider the description is sent to that provider (nothing that
looks like a key is ever sent: such text is refused first).

## 4. Using a real model

1. Open **Providers & Vault** in the UI and add the API key for your provider. Keys are stored
   encrypted in the vault, and the API never returns them in plain text.
2. Stop the backend, start it again **without** `AGENTOS_MOCK_LLM` (PowerShell:
   `Remove-Item Env:AGENTOS_MOCK_LLM`; macOS/Linux: `unset AGENTOS_MOCK_LLM`).
3. Real model calls cost money with your provider. Not covered by the automated checks.

## Running offline with local models (4.4)

AgentOS supports fully air-gapped, zero-egress offline operation with proven local model servers:

1. **Install and run Ollama** (or LM Studio / llama.cpp server):
   ```bash
   ollama pull llama3.2
   ```
2. **Discover or register local models**:
   - Go to **Models & keys** → **Local models**.
   - Ollama models are discovered automatically (`GET /api/tags`); click **Add** to register them into your fallback chain.
   - For LM Studio or llama.cpp, click **Add Local OpenAI-Compatible Server** and specify the loopback endpoint (e.g. `http://127.0.0.1:1234/v1`).
   - "Local" status is proven at call time: only loopback hosts (`127.0.0.0/8`, `::1`) or explicitly admin-trusted private network hosts (RFC 1918 / RFC 4193) qualify. Public IP endpoints are strictly rejected for local status regardless of name or tag.
3. **Run in true Offline Mode**:
   - Start the backend with `AGENTOS_OFFLINE=1` (or enable offline mode in **Settings → Offline Mode**):
     ```powershell
     $env:AGENTOS_OFFLINE = "1"
     .\venv\Scripts\python.exe -m uvicorn agentos_server.app:create_app --factory --host 127.0.0.1 --port 8000
     ```
   - In offline mode, all public egress is refused: the router uses local providers only; `http_request`, `fetch_url` and MCP HTTP servers reach a loopback or private host only when an admin put it on `security.http_allowlist` (an entry may name one port, e.g. `127.0.0.1:8080`; since 5.7a loopback is no longer open by default), SMTP is confined to loopback or allowlisted private relays, and public Slack webhooks are refused; telemetry and remote model cost downloads are disabled; and sandbox WASM download is blocked.
   - An optional admin setting (**Settings → Offline Mode**) can also restrict `CONFIDENTIAL` data to local models only (`SECRET` data is always local-only under T-13).

## 5. Platform mode (optional: MongoDB + Redis)

Standalone mode (above) keeps everything in files and in memory. Platform mode stores data in
MongoDB and uses Redis for the queue. Start Docker Desktop first, then:

```bash
./venv/bin/python -m pip install -e ".[platform]"     # Windows: .\venv\Scripts\python.exe -m pip install -e ".[platform]"
sh deploy/docker/mongo-init.sh                               # Windows: pwsh deploy/docker/mongo-init.ps1 ; prints AGENTOS_MONGO_URI
docker compose -f deploy/docker/compose.mongo.yml up -d --wait
sh deploy/docker/redis-init.sh                               # Windows: pwsh deploy/docker/redis-init.ps1 ; prints AGENTOS_REDIS_URI
docker compose -f deploy/docker/compose.redis.yml up -d --wait
```
Set `AGENTOS_MONGO_URI` and `AGENTOS_REDIS_URI` to the printed values (they contain generated
passwords: keep them out of files you commit), then start the backend as in step 3.

> These are the scripts and compose files the CI `mongo-live` and `redis-live` jobs use; they were not
> re-run for this README because Docker Desktop was not running.

## Code sandbox (optional, 3.5): let agents run code safely

Agents can be given `python_exec`, `shell_exec`, `file_read` and `file_write`; the code runs only in a sandbox
(no network, no host files, no secrets), and with no sandbox available these tools refuse. Pick one backend:

- **Docker** (strongest; the only one for `shell_exec`): have Docker running (Docker Desktop on Windows/macOS).
  AgentOS pulls the allowlisted image `python:3.12-slim` pinned by digest on first use.
- **wasm** (Python only; no Docker needed; works on Windows):
  ```bash
  ./venv/bin/python -m pip install -e ".[sandbox-wasm]"   # Windows: .\venv\Scripts\python.exe -m pip install -e ".[sandbox-wasm]"
  agentos sandbox install-wasm                            # downloads the pinned CPython WASI build, checks its sha256
  ```

`agentos sandbox status` (or **Settings → Sandbox**, with a **Test sandbox** button) shows what is available.
Limits (30 s, 512 MB, 1 CPU, 64 processes, 100 KB output, 50 MB workspace, 20 calls per run) and the image
allowlist are admin settings; changes are audited. Example: `examples/usecases/12-data-analysis-sandbox`.

## Upgrading to 3.4: from the shared token to user accounts

Before 3.4 everyone used one local API token (the `#token=` link). Now:
1. Start the new version and open the UI. With no users yet you get the **setup page**: paste the local API token
   (from `~/.agentos/api.token`, or `AGENTOS_API_TOKEN` if you set it) and create the first admin. Or run
   `agentos users create-admin` on the machine.
2. Create accounts for other people under **Settings → Users** and give each a role.
3. Scripts keep working unchanged: the old token still works as a **legacy local token** with admin rights
   (`send_webhook.py`, the demo script, CI). Better: give each script its own **API token** (Settings → API tokens,
   `Authorization: Bearer <token>`); it acts with its owner's role and can be revoked on its own.
4. When nothing uses the legacy token any more, an admin can **disable** or **rotate** it in **Settings → Legacy local
   token** (both are audited). `/hooks/*` webhooks are unchanged: they still use only their HMAC signature.

## 6. Stopping everything

- Press **Ctrl+C** in both terminals.
- Platform mode: `docker compose -f deploy/docker/compose.mongo.yml down` and
  `docker compose -f deploy/docker/compose.redis.yml down` (data is kept in Docker volumes).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `401 Unauthorized` / login screen keeps appearing | Your session ended (12 h without use, 7 days at most, logout, password change or account disabled). Log in again. Scripts: check the API token or the legacy token. |
| `429 Too many failed logins` | Wrong passwords for that username from your address; wait the number of seconds shown. |
| `403 Forbidden: requires the … permission` | Your role does not allow it (see Settings → Users); an admin can change your role. |
| `403 Forbidden: CSRF check failed` | A browser request without the page's CSRF header or from another site. Reload the page; scripts should use an API token. |
| `Invalid Host header` | The API only answers on `localhost` / `127.0.0.1` (DNS-rebinding protection). Open `http://localhost:5173`, not a LAN IP or another hostname. |
| Runs stay `queued` forever | No worker is running. Start the backend with `AGENTOS_INPROCESS_WORKER=1`. |
| An email step is refused with "untrusted body … external recipient" | No internal domain is trusted by default. Set `AGENTOS_INTERNAL_DOMAINS` (or `security.internal_domains` in `agentos.config.yaml`). |
| `docker` commands fail / `--wait` never finishes | Docker Desktop is not running. Start it and check with `docker ps`. |
| `npm run dev` fails with "Cannot find native binding" | A broken `node_modules`. Delete `ui/node_modules` and run `npm install` again. |


