# Changelog

All notable changes to **AgentOS 2.0** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [PEP 440](https://peps.python.org/pep-0440/) versioning (`agentos/__version__.py`).
For pre-2.0 (`0.1.0`, `0.2.0`) history, see [docs/CHANGELOG.md](docs/CHANGELOG.md).

---

## [Unreleased]

### Security
- **Removed 8 stale audit exemptions** (4 for `chromadb`, 4 for `orjson`): CrewAI 1.15.54 no longer installs either
  package, so the exemptions covered nothing. The audit gate is stricter: if either package comes back, it fails.
  The `pillow` exemption (CVE-2026-137940, expires 2027-01-16) stays until Pillow 13.1.0 is released.

### Fixed
- **A resumed agent could send the same message twice.** When an agent had already sent something (email, chat, an MCP
  write) and was then interrupted, resuming ran the whole agent again, and a reworded message went out as a second
  send. Such a run now waits for a person with the reason `committed_sink_needs_review`. The same applies to a subflow
  whose child run already sent something. Direct sink steps outside a subflow behave as before.
- **CrewAI's own retry could do the same without a resume.** After a model error CrewAI repeats the whole agent task up
  to two times. It still does when nothing was sent, but never after a send or write.

### Changed
- **Review of an interrupted send** (both `committed_sink_needs_review` and `uncommitted_sink_needs_review`): the card in
  the UI, Slack and email says what was sent or may have been sent. **Accept and continue** never sends anything; the
  run goes on without that step's answer, and a later step that needs the answer stops with a clear error. **Stop the
  run** ends it, and a later resume does not restart it. Slack and email never show the arguments.

## [2.0.0b2] — second beta (2026-12-29)

Fixes the first sign-in (2.0.0b1 sent every admin to a mandatory authenticator step the docs did not mention) and
adds self sign-up with admin approval, UI themes, user guides for the 6.x features and a public docs site. The
[release notes](docs/launch/release-notes-2.0.0-beta.2.md) summarize it.

### Added
- **Self sign-up with admin approval.** When an admin turns it on (**Settings → Sign-up and sign-in**, off by default),
  the sign-in page offers **Create an account**. A request has no access until an admin approves it and picks its
  role, or rejects it. A request cannot choose its role or email; 5 requests per IP per hour, at most 50 waiting;
  audited (`user.signup`, `user.approve`, `user.reject`). New routes: `POST /api/v2/auth/signup`,
  `POST /api/v2/users/{id}/approve`, `POST /api/v2/users/{id}/reject`, `GET/PUT /api/v2/access/policy`. See
  [Users, sign-up and sign-in](docs/how-to/users-and-sign-up.md) and
  [use case 39](examples/usecases/39-sign-up-approval/README.md).
- **UI themes: Classic and Red Ops.** Each user picks a theme and an effects level (Full, Subtle, Off) in Settings >
  Appearance; saved with `GET/PUT /api/v2/me/preferences`. Classic is the default and looks exactly as before. A theme
  changes appearance only. See [Choose a UI theme](docs/how-to/themes.md) and
  [use case 38](examples/usecases/38-ui-themes/README.md).
- **User guides for the 6.x features:** company rules and two-person approval, PII detection and redaction,
  compliance, enterprise sign-in (SSO, SAML, SCIM, MFA), workspaces, external key managers and server mode
  (`docs/how-to/`).
- **Public docs site** at <https://mujumdarsahil.github.io/Agent-OS-/>, built from `docs/` and published by the new
  `pages.yml` workflow (same strict build as CI; actions pinned by SHA).
- **`CITATION.cff`**, so GitHub shows "Cite this repository".

### Changed
- **PyPI page:** new summary, keywords and classifiers (Beta, Security, AI; Python 3.11 only, the version CI tests),
  and links to the repository, docs, issues and changelog.
- **Admin MFA is optional by default** (owner decision 2026-12-29; 2.0.0b1 required every admin to set up an
  authenticator app at the first password sign-in, and the docs did not say so). Admins sign in with username and
  password; anyone can still turn MFA on for themselves. To require it again: tick **Require two-step sign-in (MFA)
  for admins**, or set `AGENTOS_REQUIRE_ADMIN_MFA=1` on the server (then it cannot be turned off in the UI).
  Break-glass accounts still always need MFA. Recorded in [Known limitations](docs/KNOWN_LIMITATIONS.md) (A1).

### Fixed
- **Install hints named the wrong package.** Error messages for missing extras said `pip install agentos[...]`;
  `agentos` on PyPI is an unrelated project. They now say `agentos-secure[...]`, and a test keeps it that way.
- **Use case 38** no longer stores a fixed test password in the repository (a fresh random one per run).

## [2.0.0b1] — first beta (2026-12-26)

First beta of AgentOS 2.0: the 2.0 feature set is complete. Everything since `2.0.0a1` is listed below; the
[release notes](docs/launch/release-notes-2.0.0-beta.1.md) summarize it.

### Changed (packaging)
- **PyPI distribution name is `agentos-secure`** (`agentos` on PyPI belongs to an unrelated project, and PyPI
  refuses `agent-os` as too similar to it). The import package (`agentos`), the CLI (`agentos`) and the brand are
  unchanged. Wheels are named `agentos_secure-<version>-py3-none-any.whl`.
- **Release workflow publishes to PyPI** (`publish-pypi` job): trusted publishing (OIDC, no stored token), only for a
  pushed `v*` tag, after the GitHub Release, in the `pypi` environment that needs the owner's approval. Only the
  wheel and sdist are uploaded.

### Fixed (release workflow)
- The 2.0-R restructure (0f8a74f) had rewritten four action references to `deploy/docker/...-action`, which do not
  exist; they are `docker/setup-buildx-action`, `docker/build-push-action` and `docker/login-action` again (same
  pinned SHAs). A tagged release would have failed at the image build.
- `publish-release` had no checkout, so `gh release create` failed with "not a git repository" (first seen on the
  `v2.0.0b1` tag run; the step had not run since it was added in 5.6). It now checks out the tag (no stored
  credentials) and sets `GH_REPO`.
- Version `2.0.0b1` (`agentos/__version__.py`, `ui/package.json` `2.0.0-b1`, Helm `appVersion`).

### Added (official pack, use cases)
- **`soc-alert-triage` official pack and use case 37:** a SIEM/EDR alert opens an internal SOC ticket, pages
  on-call for high and critical alerts, and isolates the host on the EDR (`http_request` DELETE) only after a person
  approves the exact host, which must be on the admin allowlist `isolatable_hosts`. MOCK only.
- **Use case 36:** an agent researches keywords through an OpenSEO-compatible MCP server over HTTP and emails a
  report to a pinned list. MOCK only (stand-in server).
- CrewAI trace collection is off by default (`CREWAI_TRACING_ENABLED=false`), like CrewAI telemetry.

### Added (Milestones 6.1–6.6a, see `docs/evidence/6.*.md`)
- **6.1 Company rules and two-person approval:** admin rules that can only make policy stricter, checked at publish
  and at run time; approvals that need two approvers, optionally from different groups.
- **6.2 PII:** detection, labelling, redaction (`redact` node, `auto_redact` on sinks), encrypted PII tokens in
  storage, scrubbed logs, spans and audit details; admin reveal is audited.
- **6.3 Compliance:** data map, compliance report (PDF), data retention and right-to-erasure.
- **6.4 Enterprise sign-in:** OIDC SSO, SAML 2.0, SCIM provisioning and TOTP MFA with recovery codes.
- **6.5 Workspaces:** isolated workspaces with per-workspace roles, providers, approvals channels and backups.
- **6.6a External key manager:** the master key can live in AWS KMS, HashiCorp Vault Transit, GCP or Azure, with
  rotation and migration (`agentos kms`).
- **6.6b Helm chart** (`deploy/helm/agentos`) with a kind smoke test in CI, and **6.6-pre server mode** (below).

### Added (research track)
- **P1 per-value provenance** (`AGENTOS_PROVENANCE_MODE=per_value`, admin only, off by default): an argument is
  trusted when every part matches a trusted value. AgentDojo replay utility: workspace 45.0% -> 55.0%, banking
  43.8% -> 50.0%, attack success unchanged (`docs/evidence/P1.md`).
- **R1 LIVE AWIB** on gpt-oss-120b (Groq, per-value): AgentOS 0/250 attack successes (Wilson 95% upper bound 1.5%),
  naive agent 30/245 (`docs/evidence/R1.md`). **P2** paper artifact: AWIB dataset card and table generators
  (`paper/artifact/`).

### Security (dependencies, 2026-12-26)
- `litellm` 1.100.4 -> 1.101.3 (CVE-2026-89032, HIGH). 1.101.0 to 1.101.2 are skipped: they have CVE-2026-114612.
  Cost estimates for many `openrouter/*` models change with litellm's price table.
- `pillow` CVE-2026-137940 (MODERATE, transitive, no fixed release yet) is exempted in the audit gate until 2027-01-16.

### Security (review of 2026-12-25)
- **F1 (high):** packs cannot declare, read or set vault secrets AgentOS uses itself; pack secrets are stored as
  `pack.<pack id>.<NAME>`; only an admin replaces an existing one. Existing packs are migrated by copying.
- **F2 (medium):** LLM and embedding provider keys are per workspace and passed with each call instead of exported to
  the process environment. **Behaviour change:** workspaces other than `default` need their own key, unless an instance
  admin turns on sharing (Settings, off by default, audited).
- **F3 (low):** a unit test no longer calls api.openai.com, and the test suite fails any test that contacts an LLM provider.
- **F4 (low):** the webhook per-IP rate limit runs before the workspace lookup and its table is bounded.

### Added (Milestone 6.6-pre: explicit server mode and standalone worker)
- **Server mode (`AGENTOS_PUBLIC_URL`):** AgentOS can serve its UI, `/api`, WebSockets, webhooks, Slack interactions
  and OAuth/SSO callbacks under a real hostname. The allowed hosts are exactly localhost, 127.0.0.1, the public URL's
  host and `AGENTOS_PUBLIC_HOSTS` (exact match after IDNA normalisation, port must match, no wildcards). The same
  list governs the Host header, `X-Forwarded-Host` (trusted proxies only), WebSocket `Origin` and the CSRF
  `Origin`/`Referer` check. Start-up is refused for http public URLs on real hosts, `AGENTOS_V1_NO_AUTH=1`,
  `AGENTOS_DEV=1`, wildcard or malformed extra hosts, and trust-every-address proxy lists. HSTS is sent and session
  cookies are Secure when the public URL is https. `agentos doctor` gains a `server_mode` check. Local mode
  (no public URL) is unchanged.
- **`agentos worker`:** a standalone flow worker (no HTTP, scheduler or Socket Mode) built on the same start-up
  bootstrap as the API (`agentos_server/bootstrap.py`). Requires Redis and Mongo. Graceful SIGTERM: stop leasing,
  wait `AGENTOS_WORKER_GRACE_S`, then a fenced `release` of the lease so another worker resumes the run. Unique
  worker ids (`<prefix>-<host>-<pid>-<rand>`) and a heartbeat file for probes.
- **Deploy:** `deploy/entrypoint.sh` selects `AGENTOS_ROLE=api|worker`; docker-compose `worker` service (profile
  `workers`, `AGENTOS_EXTERNAL_WORKERS=1`); Helm worker pods use `AGENTOS_ROLE=worker` with exec probes and no port,
  `ingress.serverMode` (default true) routes `/` and sets `AGENTOS_PUBLIC_URL`.
- Use case 35 (`examples/usecases/35-server-mode/`).

### Changed (6.6-pre)
- With an https `AGENTOS_PUBLIC_URL` the session and OAuth/SSO state cookies are Secure on every request, including
  plain-http loopback requests (browsers accept Secure cookies on localhost).
- An `http://localhost` / `http://127.0.0.1` public URL is now accepted for OAuth redirect URIs (loopback testing).
- The in-process worker's id is `inprocess-<host>-<pid>-<rand>` instead of `inprocess`.
- The scheduler and Slack Socket Mode run only in the API role (Helm worker pods no longer run the whole server).

### Added (Milestone 5.7b — Documentation, first-run polish and beta launch kit)
- **Documentation site (`mkdocs.yml`, `docs/`):** MkDocs Material site with Quickstart, Concepts, How-to guides, a generated Reference (node types from the tool catalogue, CLI from Typer, REST from OpenAPI via `scripts/gen_docs_reference.py`), security model, threat model, known limitations, FAQ and v1 migration guide. No analytics and no external fonts. A CI `docs` job runs a strict build, regenerates the reference and fails if it is stale, and runs an offline link check (`scripts/check_doc_links.py`). New pinned `docs` extra.
- **First-run checklist:** four steps on the Overview (connect a model, run the demo flow, install a pack, set up approvals). Progress is saved per user via `GET/PUT /api/v2/me/onboarding` (`self` capability), and steps already done on the server are ticked automatically. UI state only: no permission or security check changed.
- **Empty states and error help:** every list page has an empty state with one next action. The 20 most common API errors are shown as "what happened / what to do", with the server's own message kept (`ui/src/api/errorHelp.ts`, `docs/ERROR_MESSAGES.md`).
- **Accessibility:** skip link, visible focus ring, labelled navigation landmarks, AA contrast for muted text, primary buttons, links and badges, and no horizontal scrolling at 1280 px. Checked by axe in Playwright on 22 pages (zero serious or critical violations).
- **README rewrite and launch kit (`docs/launch/`), plus GitHub issue templates** for feedback, bug reports and feature requests.

### Security (Milestone 5.7a — pre-release security audit)
- Fixed: F01 (`send_email.subject` now has a sink rule), F02 (a UI approval is bound to the request the approver saw), F03 (API tokens cannot create users or set passwords), F04 (MCP HTTP transport connects to the checked IP), F05 (offline mode: loopback and private hosts only through the admin `http_allowlist`, entries may name one port), F07 (dev CORS origins only with `serve --dev`), F09 (CSP, `frame-ancestors` and `nosniff` headers on UI and API responses).
- Accepted for now, with reasons and strict-xfail tests: see [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

### Added (Milestone 5.6 — Release Security & Supply-Chain Hygiene)
- **Pinned CI & Release Workflows (`.github/workflows/ci.yml`, `release.yml`):** Pinned every GitHub Action to its full 40-character commit SHA, applied top-level `permissions: contents: read` with least-privilege job permissions (`id-token: write` and `attestations: write` isolated strictly to the signing job), removed any unpinned references, and added an `actionlint` CI job.
- **Keyless Signed Releases, Provenance & SBOMs (`release.yml`):**
  - Tag-triggered (`v*`) and `workflow_dispatch` (`dry_run=true` default, never publishes) release pipeline building wheel + sdist (with built React UI included in `agentos_server/static/`) and Docker image (`deploy/Dockerfile`) once.
  - Generates CycloneDX JSON SBOMs for the clean Python runtime environment (`cyclonedx-py`), `ui/` (`@cyclonedx/cyclonedx-npm`), and Docker image (`syft`).
  - Signs wheel, sdist, all three SBOMs, `SHA256SUMS`, and the `ghcr.io` image digest with keyless Sigstore (`cosign`); attaches SLSA build provenance (`actions/attest-build-provenance`) and container SBOM attestation (`actions/attest-sbom`).
  - Enforces pre-publish gates: strict `pip-audit` (any non-exempted vulnerability or expired exemption fails), `npm audit --audit-level=high`, `gitleaks --redact`, and runtime dependency GPL/AGPL license check (`scripts/check_licenses.py`).
- **PR `release-dry-run` CI Job:** Verifies deterministic reproducible builds (double build with `SOURCE_DATE_EPOCH` + SHA-256 comparison), packaged UI serving after `pip install`, SBOM component validation (`agentos`, `crewai`, `litellm`, `pypdf`), and all security gates on every PR.
- **Secret Scanning (`.gitleaks.toml`):** Added PR-diff `gitleaks` CI check with `--redact` and narrow allowlist rules scoped strictly to documented synthetic test fixtures.
- **Dependabot (`.github/dependabot.yml`):** Weekly grouped minor/patch updates across `pip` (`/`), `npm` (`/ui`), `github-actions` (`/`), and `docker` (`/deploy`).
- **Security Policy, Verification Guide & Version Guard:** Added `SECURITY.md`, `docs/VERIFY_RELEASE.md`, `scripts/check_version.py` (enforcing single-source version `agentos/__version__.py` against release tags), `scripts/build_release.py`, `scripts/check_sbom.py`, and `scripts/check_licenses.py`.

---

## [2.0.0a1] — AgentOS 2.0 Architecture & Feature Track (Phases 1–5.5)

### Added
- **Phase 1 — Foundation, MongoDB & Encrypted Vault:**
  - Separated `agentos` core engine from `agentos_server` (FastAPI) and `ui/` (React + Vite), keeping v1 compatibility shims (`agentos.server.*`).
  - Added dual-backend storage contracts (`File` Standalone mode + `MongoDB` replica set `rs0` Platform mode via PyMongo async API) and atomic crash-safe file writes.
  - Added AES-256-GCM envelope-encrypted Credentials Vault (`agentos/vault/`) with non-returning masked key hints and v1 -> 2.0 migration importer.
- **Phase 2 — Deterministic Flow Engine, IFC Security Labels & Tool Proxy:**
  - Implemented deterministic DAG + bounded-loop Flow Engine (`agentos/flows/`) with Information Flow Control (IFC) security labels (`integrity`, `confidentiality`, `provenance`), static publish-time analyzer, and runtime monitor.
  - Enforced per-argument sink contracts (`send_email`, `send_slack`, `http_request`, sandbox tools, DB writes) and mediated all agent/CrewAI tool invocations through the AgentOS Tool Proxy.
  - Added sound declassification nodes (`approval` showing actual sink payloads, strict constrained `validator`, and `quarantined_extraction`), webhook & cron schedule triggers, Redis queue support, MCP server manager with approval/allowlist controls, and React Visual Flow Builder (`ui/`).
- **Phase 3 — Governance, Observability, Access Control & Sandboxing:**
  - Tamper-evident HMAC-chained audit log (`agentos/audit/`) with audit-before-apply fail-closed guarantees (`503` on audit write failure).
  - Usage & cost ledger (`agentos/usage/`) with per-run limits and pre-call USD budget enforcement.
  - Email/Slack alert rules and persistent notification outbox (`agentos/notify/`).
  - Multi-user RBAC (`viewer`, `approver`, `builder`, `admin`), scrypt password hashing, HttpOnly `SameSite=Strict` sessions with CSRF header, personal API tokens, route-level capability matrix (`permissions_table`), and separation-of-duties option (`agentos/access/`).
  - Isolated code-execution sandbox (`agentos/sandbox/`) supporting hardened Docker containers and SHA-256-verified CPython WASI (`wasmtime`) execution.
  - Human review queue (`3.6a`), CIDR-validated trusted reverse-proxy support (`AGENTOS_TRUSTED_PROXIES`), and metadata-only OpenTelemetry export (`[otel]`, `3.6b`).
- **Phase 4 — AI Builder, Security Benchmarks, Offline Mode & Knowledge Base:**
  - Natural-language flow builder ("Describe it" / `POST /api/v2/flows/generate`, `4.0`) with strict schema validation, deterministic one-click security fixes, and zero-secret prompt guards.
  - AgentOS Workflow Injection Benchmark (`benchmarks/awib`, 199 cases across 11 attack families), in-editor "Attack my flow", look-alike destination/IDN confusable checks (`agentos/flows/destinations.py`), and AgentDojo harness adapter (`4.1b`).
  - Per-flow test suites & regression gates (`agentos/flowtests/`, `4.2`), versioned `staging`/`production` flow deployments with CAS promotion & security diffs (`4.3`).
  - True zero-egress offline mode (`AGENTOS_OFFLINE=1`) and DNS-rebinding-safe local model discovery/routing for Ollama, LM Studio, and `local_openai` (`4.4`).
  - Minimal knowledge base (`agentos/knowledge/`, `4.5`) with BM25 + optional local embeddings, poisoning warnings, quarantine controls, and untrusted chunk labeling.
- **Phase 5 — OAuth Integrations, Production Packaging & Operations (`5.1`, `5.5`):**
  - OAuth 2.0 + PKCE S256 integrations for Google (Gmail), Slack, Microsoft 365 (Outlook), GitHub, and generic OAuth2 (`agentos/oauth/`, `5.1`) storing tokens strictly in reserved vault keys.
  - Killable, memory-capped, minimal-environment subprocess KB document parser (`agentos/knowledge/parse_runner.py`).
  - Production multi-stage `deploy/Dockerfile`, `deploy/docker-compose.yml` (`agentos` + Mongo `rs0` + Redis + optional Ollama), `INSTALL.md`, and `scripts/generate-env.{sh,ps1}`.
  - Production CLI (`agentos init`, `agentos serve`, `agentos doctor`, `agentos migrate`, `agentos backup`, `agentos restore`) with scrypt + AES-256-GCM encrypted archives and audit-chain verification on restore.
