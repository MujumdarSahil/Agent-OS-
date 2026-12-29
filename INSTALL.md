# Installing, Upgrading, and Backing Up AgentOS

This guide covers the three ways to install and run AgentOS 2.0, creating your first admin account, running diagnostics with `agentos doctor`, upgrading safely with schema migrations, and backing up / restoring your data.

---

## 1. Three Ways to Install

### Option A: Docker Compose (Platform Mode: AgentOS + MongoDB + Redis)

Recommended for production or multi-worker deployments. Uses pinned container images, MongoDB replica set `rs0` with keyfile auth, password-protected Redis, and ports bound to `127.0.0.1` by default.

1. **Generate `deploy/.env` with random database passwords** (never commit `deploy/.env`; the script refuses to overwrite an existing file and never prints passwords):
   - macOS / Linux:
     ```bash
     sh scripts/generate-env.sh
     ```
   - Windows PowerShell:
     ```powershell
     pwsh scripts/generate-env.ps1
     ```
2. **Build and start the stack:**
   ```bash
   docker compose -f deploy/docker-compose.yml build
   docker compose -f deploy/docker-compose.yml up -d --wait
   ```
   To include the optional local Ollama container:
   ```bash
   docker compose -f deploy/docker-compose.yml --profile ollama up -d --wait
   ```
3. **Create the first admin user:**
   ```bash
   docker compose -f deploy/docker-compose.yml exec agentos agentos users create-admin
   ```
4. **Open AgentOS:** http://127.0.0.1:8000/

---

### Option B: install a release wheel (Standalone Mode)

Requires Python 3.11+. Wheels include the built React UI (`agentos_server/static`).

> **On PyPI, AgentOS is `agentos-secure`** (`pip install --pre agentos-secure` while 2.0 is in beta); you still
> `import agentos`. The package named `agentos` on PyPI belongs to an unrelated project: do **not** run
> `pip install agentos`, it would install someone else's code. To install a specific signed file, use the wheel attached to a
> [GitHub release](https://github.com/MujumdarSahil/Agent-OS-/releases), after checking it as described in
> [VERIFY_RELEASE.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/VERIFY_RELEASE.md).

1. **Install:**
   ```bash
   python -m venv venv
   # macOS / Linux:
   ./venv/bin/pip install ./agentos_secure-<version>-py3-none-any.whl
   # Windows PowerShell:
   .\venv\Scripts\pip.exe install .\agentos_secure-<version>-py3-none-any.whl
   ```
   Optional extras (same wheel file, with the extra in brackets):
   - `pip install "./agentos_secure-<version>-py3-none-any.whl[platform]"` for MongoDB + Redis support
   - `pip install "./agentos_secure-<version>-py3-none-any.whl[sandbox-wasm]"` for the WASI Python sandbox (`agentos sandbox install-wasm`)
   - `pip install "./agentos_secure-<version>-py3-none-any.whl[otel]"` for OpenTelemetry export
2. **Initialize a project folder, storage, master key, and first admin:**
   ```bash
   agentos init my-project
   ```
   `agentos init` creates the project layout, initializes storage and the vault master key, prompts for the first admin username and password (hidden, never echoed), and prints where your data, vault, and master key live.
3. **Start the server:**
   ```bash
   agentos serve --project my-project
   ```
   Open http://127.0.0.1:8000/.

---

### Option C: From Source

Requires Python 3.11+, Node.js 20.19+ (or 22.12+), and Git.

```bash
git clone https://github.com/MujumdarSahil/Agent-OS-.git agentos
cd agentos
git checkout 2.0
python -m venv venv
# Windows: .\venv\Scripts\python.exe -m pip install -e .
# macOS/Linux: ./venv/bin/python -m pip install -e .
cd ui && npm install && npm run build && cd ..
```

Initialize and start:
```bash
agentos init ./my-project
agentos serve --project ./my-project
```
Or use the source launcher directly (`python main.py --project ./my-project`, or `python main.py --dev` for Vite hot reload).

---

## 2. Creating the First Admin

You can create the initial admin user in any of three ways:

1. **`agentos init [path]`** — prompts for username and hidden password during project setup.
2. **`agentos users create-admin`** — creates an admin in the configured storage (`--username` and `--password-stdin` are available for scripts).
3. **Setup web page** — if no users exist when you first open http://127.0.0.1:8000/, the UI asks for the local API token (stored by default at `~/.agentos/api.token`) to create the first admin.

---

## 3. Health Diagnostics (`agentos doctor`)

Run `agentos doctor` before starting or after changing configuration:

```bash
agentos doctor --project my-project
```

It checks:
- Python version (`>= 3.11`)
- Target port availability (`--port`, default `8000`)
- Storage reachability (File directory permissions, or MongoDB/Redis connectivity)
- Vault decryption against the master key
- Configured provider keys (**names only**, never values)
- Code sandbox backend (`docker`, `wasm`, or unavailable)
- Ollama reachability and Offline Mode (`AGENTOS_OFFLINE=1`) status
- Pending schema migrations

`agentos doctor` exits with a non-zero code if any critical check fails and never prints secret values. Use `--json` for machine-readable output.

---

## 3a. Running on a server (server mode, 6.6-pre)

By default AgentOS runs in **local mode**: the UI and `/api` answer only to `Host: localhost` / `127.0.0.1`
(DNS-rebinding defense); a public host reaches only `/hooks` and SCIM (`AGENTOS_PUBLIC_HOSTS`).

To serve AgentOS under a real hostname, set **`AGENTOS_PUBLIC_URL`**. That switches on **server mode**:

| Setting | Meaning |
|---|---|
| `AGENTOS_PUBLIC_URL=https://agentos.example.com` | Required. `https://` only (plain `http://` is allowed for `localhost` / `127.0.0.1` testing only). No path, query or user info: AgentOS must be served at the root of its host (sub-paths are not supported). OAuth, OIDC, SAML and Slack callback URLs are built from this value, never from the request. |
| `AGENTOS_PUBLIC_HOSTS=hooks.example.com` | Optional extra hostnames (bare names: no scheme, port or `*`). |
| `AGENTOS_TRUSTED_PROXIES=10.0.12.0/24` | Addresses of your reverse proxy. Only these peers may set `X-Forwarded-Host`, `-Proto` and `-For`. Trusting everything (`0.0.0.0/0`, `::/0`) refuses start-up. |
| `AGENTOS_REQUIRE_ADMIN_MFA=1` | Recommended once other people can reach the server: every admin must use two-step sign-in (MFA), and the switch cannot be turned off in the UI. Without it, admin MFA is optional (see [Users, sign-up and sign-in](https://mujumdarsahil.github.io/Agent-OS-/how-to/users-and-sign-up/)). |

In server mode AgentOS accepts **exactly** `localhost`, `127.0.0.1`, the public URL's host and the extra hosts, on
every route (API, UI, WebSockets, webhooks, Slack, OAuth/SSO callbacks). Matching is exact after IDNA normalisation:
no wildcards, no suffix matching, the port must be absent or the public URL's port. A trailing dot, user info,
`%`, `\` or spaces are refused. WebSocket `Origin` and the CSRF `Origin`/`Referer` check use the same list.
Session cookies are `Secure; HttpOnly; SameSite=Strict` (the OAuth/OIDC state cookies are `SameSite=Lax` and the
SAML one `SameSite=None; Secure`, because the identity provider redirects or posts back cross-site), and every
response carries `Strict-Transport-Security`. Setup (`/api/v2/auth/setup`) needs the API token and is closed once an
admin exists.

Start-up is **refused** (names only, never values) when the public URL is invalid or plain http on a real host,
`AGENTOS_V1_NO_AUTH=1`, `AGENTOS_DEV=1`, an extra host is malformed or a wildcard, or the proxy list trusts every
address. `agentos doctor` shows the mode, the allowed hosts, the number of trusted proxies and any problem.

Terminate TLS at your proxy and forward to AgentOS on a private address. Register callback URLs (OAuth apps, OIDC,
SAML, Slack interactivity) under `AGENTOS_PUBLIC_URL`.

### Separate flow workers

`agentos worker` runs flows without HTTP, scheduler or Slack Socket Mode. It needs **Redis** (shared queue) and
**MongoDB** (shared storage) and refuses to start without them. The scheduler (cron, inbox poller, retention) runs
only in the API process; with several API replicas a Mongo leader lock keeps one active. On SIGTERM a worker stops
leasing, waits `AGENTOS_WORKER_GRACE_S` (default 30 s) for the current run, then hands the run back to the queue;
another worker resumes it from the event log without repeating sinks that were already committed.
When an approval is decided, the rest of that run (including the approved send) continues **in the API process that
recorded the decision**, not in a worker (unchanged 3.1 behaviour); give API and worker the same transports and
egress.

With Docker Compose:

```bash
AGENTOS_EXTERNAL_WORKERS=1 docker compose -f deploy/docker-compose.yml --profile workers up -d --wait --scale worker=2
```

`AGENTOS_EXTERNAL_WORKERS=1` keeps the API's own in-process worker off. In the container image `AGENTOS_ROLE`
selects the process: `api` (default) or `worker`. Kubernetes: see `docs/KUBERNETES.md` (docs site: Getting started, Kubernetes (Helm)).

---

## 4. Upgrading and Schema Migrations

AgentOS stores a schema version in your storage (`<project>/.agentos/state/schema_version.json` in File mode; `schema_migrations` collection in Mongo mode) and runs numbered, idempotent migrations.

1. **Preview pending changes without modifying storage:**
   ```bash
   agentos migrate --project my-project --dry-run
   ```
2. **Apply pending migrations:**
   ```bash
   agentos migrate --project my-project
   ```
3. **Automatic startup behavior:**
   - **File mode:** If migrations are pending on server startup, AgentOS automatically creates a backup archive under `<project>/.agentos/backups/` before applying them.
   - **Mongo mode:** The server **refuses to start** if migrations are pending, instructing you to run `agentos migrate` first (run `agentos backup --out ...` before migrating).

For Docker Compose upgrades:
```bash
docker compose -f deploy/docker-compose.yml exec agentos agentos backup --out /data/agentos/pre-upgrade.tar.gz
docker compose -f deploy/docker-compose.yml pull agentos
docker compose -f deploy/docker-compose.yml run --rm agentos agentos migrate
docker compose -f deploy/docker-compose.yml up -d --wait
```

---

## 5. Backups and Restore

### Creating a backup

```bash
agentos backup --project my-project --out agentos-backup.tar.gz
```

Includes (strict allowlist):
- `agentos.config.yaml` and `.agentos/` (storage state, flows, runs, events, knowledge bases, audit log + anchor; excludes `.agentos/backups/`)
- Legacy v1 entity folders created by AgentOS (`agents/`, `crews/`, `missions/`, `tools/`, `mcp_plugins/`, `federated_missions/`, `checkpoints/`)
- Encrypted credentials vault (`vault.json` or Mongo collections `credentials`, `audit`, `audit_head`, `audit_anchor`, `schema_migrations`, etc.)

Never backed up (automatically skipped):
- `.env`, `.env.*`, `.git/`, `venv/` / `.venv/`, `node_modules/`, `*.key`, `master.key`, `*.pem`, unrelated user files, or files inside allowlisted folders containing plaintext secret patterns. If a `.env` exists in the project folder, `agentos backup` reminds you to back it up separately.

**Important:** By default, the vault **master key is NOT included** in the archive (`agentos backup` prints a warning). Back up your master key separately (`~/.agentos/master.key` or `AGENTOS_MASTER_KEY`).

Every archive's `manifest.json` is signed with an HMAC-SHA256 key derived from your master key (`HKDF-SHA256`, `info="agentos-backup-manifest-v1"`). To bundle the master key inside a passphrase-encrypted archive (`scrypt` + `AES-256-GCM`):
```bash
agentos backup --project my-project --out agentos-backup.enc --include-master-key
```

### Restoring a backup

```bash
agentos restore agentos-backup.tar.gz --project restored-project
```

Safety checks on restore:
- Rejects path-traversal/symlink entries, verifies all SHA-256 checksums, and verifies the `manifest.json` HMAC signature **before writing anything** to the target. If no master key is available locally for an unencrypted archive, restore refuses unless `--allow-unverified` is explicitly passed (prints a loud warning).
- Refuses to overwrite a non-empty directory unless `--force` is passed. Even with `--force`, refuses directories that are not an AgentOS project (`agentos.config.yaml` or `.agentos/` must be present), and moves the previous project to `<target>.pre-restore-<timestamp>` instead of deleting it.
- Because non-AgentOS entries (such as `.git/`, `.env`, `venv/`, or user notes) are never backed up, `restore --force` does not carry them into the restored directory automatically; instead it preserves them in `<target>.pre-restore-<timestamp>` and prints a warning naming them so you can copy back what you still need.
- **File mode (all-or-nothing):** extracts to a temporary sibling staging directory on the same drive, verifies vault decryption and the 3.1 audit chain + anchor there, and only then swaps into place (writing `vault.json` last atomically). On any failure, the target project, vault file, and master key file are left untouched.
- **Mongo mode:** verifies imported credentials and audit chain after importing collections; note that multi-collection MongoDB restore is not wrapped in a distributed transaction, so a post-import verification failure reports the exact database state rather than rolling back prior collection imports.
