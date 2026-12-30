# Known limitations (security)

Security findings that are known, **not fixed**, and accepted for now, each with a reason. They come from the
5.7a pre-release security audit ([evidence/5.7a.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/5.7a.md)). Every one with an attack test keeps
that test as `xfail(strict=True)` under `tests/security/audit_5_7a/`: the test passes the day the limitation is
fixed and then forces its marker to be removed.

Fixed in 5.7a and therefore not listed here: F01 (send_email subject sink rule), F02 (UI approval bound to the
shown request), F03 (API tokens cannot create users or set passwords), F04 (MCP HTTP DNS rebinding), F05 (offline
mode: loopback only through the admin `http_allowlist`, entries may name one port; owner decision, the suggested
`fetch_url.url` sink rule was not adopted), F07 (dev CORS only with `serve --dev`), F09 (CSP / frame-ancestors /
nosniff headers).

| ID | Severity | Limitation | Why it is accepted now | Mitigation today | Test |
| :--- | :--- | :--- | :--- | :--- | :--- |
| F11 | medium | **Known-vulnerable Python packages in the dev environment.** pip-audit on the dev venv: 250 advisories in 28 packages (raw: `evidence/raw/5.7a-pip-audit.txt`). Runtime-relevant ones (cryptography PKCS7, urllib3, requests, python-multipart, pyasn1, protobuf, orjson, multidict, dnspython) were checked and are not reachable from AgentOS routes as used; the rest are dev / ML extras. `npm audit`: 0. | Upgrading needs new downloads and a full regression run of every suite (core, SWE, Playwright, use cases, AWIB); it does not fit this milestone's < 1 hour rule for mediums. **Recommendation:** a dedicated dependency-bump milestone before the 2.0 release, then pip-audit in CI. | Vulnerable code paths not used (see the triage in the evidence report). | none (scanner result) |
| F06 | low | **Full audit-log rollback is not detected.** Restoring an older copy of BOTH `.agentos/audit/` and `.agentos/state/audit_anchor.json` makes `verify()` report ok; the later entries are gone. Truncation and edits are detected. | Needs file-system write access to both stores (already a full local compromise). A real fix needs an external monotonic counter or remote anchor (e.g. a signed checkpoint sent off-host), which is a design change. | Hash chain + anchor detect truncation and edits; backups are HMAC-signed. | `test_a7_storage_files.py::test_f7_audit_full_rollback_detected` |
| F08 | low | **Python runtime dependencies are not pinned.** `pyproject.toml` uses lower bounds only and there is no lock file with hashes, so a compromised or broken future release would be installed automatically. | Pinning / a hashed lock file affects every install path (pip, packaging, CI) and belongs with the dependency-bump milestone (F11). | `ui/package-lock.json` locks the UI; signed releases + SBOM are planned in Phase 5. | `test_a8_config_supply_chain.py::test_c7_runtime_dependencies_are_pinned` |
| F10 | low | **`SafeMarkdown` remote-image filter is case-sensitive.** `![a](HTTPS://host/x.png)` and `/\host` paths render a live `<img>`, so an untrusted document could make the viewer's browser fetch an attacker URL. | **Latent:** no page mounts `SafeMarkdown` in this build (pack READMEs, KB text and run outputs are rendered as escaped text). The new CSP (`img-src 'self' data: blob:`, F09) also blocks remote images in the served UI. Fix before the component is used: normalise the URL (lower-case scheme, backslashes) and allow only relative / `data:` images. | CSP `img-src`; component unused. | `test_a9_web_ui.py::test_w5_markdown_remote_images_blocked` |

## Provider keys and workspaces (security review 2026-12-25, F2)

LLM and embedding provider keys are per workspace: each call sends the key from the calling workspace's vault, and
nothing is copied into the process environment. What remains instance-wide:

- **Environment / `.env` provider keys** belong to the `default` workspace and the CLI (owner decision). Other
  workspaces cannot use them unless an instance admin turns on "Share Instance Provider Keys with All Workspaces"
  (Settings, off by default, audited). While it is on, those workspaces' calls use the default workspace's provider
  account, billing and provider-side data.
- **Provider base URLs** (for example `OLLAMA_BASE_URL` and the OpenAI-compatible endpoint) come from the environment and
  apply to every workspace.
- **The v1 `/api/providers/keys` routes** write `.env`, so they set instance keys. They are limited to instance admins.
- **Several server or worker processes:** a key or sharing setting changed in one process reaches a worker before its
  next job once its copy is older than 30 seconds, and another API process for keys likewise; another API process
  picks up a changed **sharing setting** only when it restarts.

## Vault references in a builder's own flows (observed in the same review, not fixed)

A builder's own (non-pack) flow may name any vault entry of its workspace except `oauth.*` in an `http_request` header,
and the value is sent to hosts on the admin's allowlist. Reserved names such as `slack_approvals.signing_secret` are
refused for packs only. Mitigation today: the HTTP allowlist is admin-only.

## MCP servers over HTTP cannot authenticate yet (found while building use case 36)

The HTTP MCP transport sends no authentication headers: `secret_env` reaches stdio servers only. MCP servers that
require an API key or OAuth over HTTP, such as OpenSEO's hosted service, cannot be connected. Workaround: run the
server yourself on a private network without sign-in and allowlist its address
([use case 36](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/36-seo-keyword-report/README.md)).
Planned: header secrets read from the vault per request, never logged, after the 2.0 beta.

## Admin MFA is optional by default (owner decision 2026-12-29, A1)

| ID | Severity | Limitation | Why it is accepted now | Mitigation today | Review by |
| :--- | :--- | :--- | :--- | :--- | :--- |
| A1 | medium | **Admins can sign in with a password alone.** 6.4 decision D2 made MFA mandatory for admins while SSO is off; since 2026-12-29 it is optional by default. A leaked or guessed admin password is then enough to sign in as admin. | Owner decision: during the beta, first-time users (installing with pip and opening the app) were stuck at a mandatory authenticator step the docs did not mention. Making it optional keeps the first run simple; MFA stays fully supported. | MFA can be required with one switch (**Settings → Sign-up and sign-in → Require two-step sign-in (MFA) for admins**) or forced on a server with `AGENTOS_REQUIRE_ADMIN_MFA=1`; break-glass accounts always need MFA; logins are rate limited with backoff; passwords need 12+ characters; sign-in and policy changes are audited. Tests: `tests/integration/server/test_signup_policy.py` (both modes) and `tests/integration/server/test_sso_api_6_4.py` (the mandatory mode). | Before 2.0.0 final: the owner decides whether the default becomes "required" (for example for server mode with a public URL). |

## An interrupted agent step waits for a person after a send (2026-12-30)

- After a send, an interrupted agent step now waits for a person instead of re-running. AgentOS cannot continue an
  agent in the middle, and running it again could send a second, differently worded message. The same applies to a
  subflow whose child run already sent something.
- Accepting the review does not recover the agent's answer. Later steps that use that answer stop with an error.
- An agent that sent nothing is still run again from its first step, also when an `error_handler` had already handled
  its failure.
- A timed-out agent step does not stop its Python thread. That thread can still send after the step has timed out, and
  a send that happens just after a resume has checked the run is not caught.
- The retention sweep does not clear the `args` of `sink_intent` and `tool_called` events until the run itself is
  deleted.
