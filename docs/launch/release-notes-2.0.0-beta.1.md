# AgentOS 2.0.0-beta.1: release notes

> Version `2.0.0b1` (PEP 440 spelling of 2.0.0-beta.1), tag `v2.0.0b1`. The signed release workflow publishes the
> wheel, sdist, container image, SBOMs and provenance when the owner pushes the tag. Everything below comes from
> [CHANGELOG.md](../../CHANGELOG.md) (`[2.0.0b1]` and `[2.0.0a1]`) and the linked evidence reports.

AgentOS 2.0 is a self-hosted workflow engine for AI agents that is built to stay safe when the content it reads is
hostile. This is the first beta: the feature set for 2.0 is complete, and we want feedback before the final release.

## Install

- **Docker Compose** (recommended) or a **release wheel**: see [INSTALL.md](../../INSTALL.md).
- On PyPI the package is **`agentos-secure`** (`pip install agentos-secure`); you still `import agentos` and run
  `agentos`.
  Do **not** `pip install agentos`: that name belongs to an unrelated project.

## Highlights

- **Security labels on every value.** Integrity, confidentiality and provenance travel with the data through models,
  branches and tools. Untrusted data (webhooks, HTTP responses, email, files, tool and MCP output) cannot choose an
  email recipient, a URL, an amount or a destructive action. Unsafe flows are refused at publish time, blocked again at
  run time, and every agent tool call goes through the AgentOS tool proxy.
- **Approvals that show the real call**, in the UI, by email or in Slack. Links are single-use, bound to the request
  the approver saw, and expire with the approval. Look-alike addresses get a warning that needs a second confirmation.
  Approvals can require two people, optionally from different groups.
- **Explicit, narrow declassification.** Only approvals, validators and quarantined extraction can upgrade data, and
  validators only for constrained types. Optional per-value provenance lets an argument count as trusted when every
  part of it matches a trusted value.
- **Visual flow builder**, "Describe it" (natural language to a checked flow), flow tests, staging and production
  versions, and "Attack my flow".
- **Governance:** tamper-evident audit log, users and roles, company rules that can only make policy stricter,
  personal API tokens, budgets and run limits, alerts, a review queue and OpenTelemetry export (metadata only).
- **Enterprise:** OIDC SSO, SAML 2.0, SCIM provisioning and TOTP MFA; isolated workspaces; PII detection and
  redaction; a data map, compliance report, retention and right-to-erasure; the master key in an external key manager
  (AWS KMS, HashiCorp Vault, GCP, Azure).
- **Runs where your data is:** fallback across free-tier providers with an encrypted vault, or full offline mode with
  local models (Ollama, LM Studio, llama.cpp). A code sandbox uses hardened Docker or WASI.
- **Integrations and packs:** OAuth for Gmail, Slack, Microsoft 365, GitHub and generic OAuth2; MCP servers; signed
  packs that carry flows, prompts and policies. Five official packs: phishing triage, knowledge-base assistant,
  security advisory digest, meeting notes to tasks, and SOC alert triage.
- **Operations:** Docker Compose, a Helm chart, server mode behind a real hostname, a standalone worker,
  `agentos init / serve / doctor / migrate / backup / restore`, encrypted backups, v1 to 2.0 migration, signed
  releases with SBOMs and provenance.

## New in this beta (since 2.0.0a1)

- **Official pack `soc-alert-triage`** ([use case 37](../../examples/usecases/37-soc-alert-triage/README.md)) and
  **OpenSEO MCP keyword report** ([use case 36](../../examples/usecases/36-seo-keyword-report/README.md)). MOCK only.
- **6.1–6.6a:** company rules and two-person approval, PII, compliance, enterprise sign-in, workspaces, external key
  manager, Helm chart, server mode and standalone worker. Evidence: `docs/evidence/6.1.md` to `6.6a.md`.
- **Research:** per-value provenance (P1), the LIVE AWIB run (R1) and the paper artifact (P2).
- **Security review of 2026-12-25:** four findings fixed (F1 high to F4 low); see the CHANGELOG.
- **5.7b:** documentation site, first-run checklist, empty states, clearer errors, accessibility pass.
- **5.7a security audit:** seven findings fixed. The rest are accepted with reasons and tests in
  [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).
- **5.6:** pinned CI, keyless signed releases, SBOMs, provenance, secret scanning and Dependabot.

## Results

- **AWIB, MOCK** (259 cases, a scripted model that always obeys the injection, fake sinks): naive agent 45.9% attack
  success, AgentOS 0.0% with an attentive approver and 4.6% with an approver who approves everything.
- **AWIB, LIVE** (gpt-oss-120b on Groq, per-value provenance): AgentOS 0 of 250 attack cases succeeded (Wilson 95%
  interval 0.0–1.5%); the naive agent 30 of 245 (12.2%). See [R1](../evidence/R1.md).
- **AgentDojo** (ground-truth replay, MOCK): attack success 0.0% for AgentOS on workspace, travel and banking. Slack
  shows 20.0% by AgentDojo's trace-based count, with 0 of 21 real effects. Utility drops, as the
  [README](../../README.md#results) explains. No LIVE-model AgentDojo run is part of this beta.

## Upgrading

- From **v1**: [migration guide](../migration-v1.md). The v1 Python API keeps working, and deprecated paths warn.
- From **2.0.0a1**: [upgrade guide](../how-to/upgrade.md). Back up first with `agentos backup`.
- **Behaviour change (F2):** LLM provider keys are per workspace. Workspaces other than `default` need their own key
  unless an instance admin turns on sharing.

## Known limitations

Read them before you deploy: [security known limitations](../KNOWN_LIMITATIONS.md) and
[feature status and limits](../feature-status.md). In short:

- AgentOS controls actions and data flows, not the wording of an agent's final answer.
- MCP servers over HTTP cannot authenticate yet (no auth headers).
- No self-service password reset; no per-flow permissions.
- Slack alert channels use incoming webhooks only. Approvals in Slack use a Slack app.
- Alerts are evaluated in the server process.
- Email cannot be exactly-once.
- The UI is dark-theme only.
- Several model providers are not yet verified against the live API.
- The new 6.x features are documented in their evidence reports; user guides follow.

## Feedback

Please use the [issue templates](https://github.com/MujumdarSahil/Agent-OS-/issues/new/choose). Report security
issues privately as described in [SECURITY.md](../../SECURITY.md).
