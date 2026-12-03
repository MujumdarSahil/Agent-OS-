# AgentOS 2.0.0-beta.1: release notes (draft)

> **Draft.** No version bump, tag or release has been made. The owner bumps `agentos/__version__.py`, tags `v2.0.0b1`
> (PEP 440 spelling of 2.0.0-beta.1) and lets the signed release workflow publish. Everything below comes from
> [CHANGELOG.md](../../CHANGELOG.md) (`[2.0.0a1]` and `[Unreleased]`).

AgentOS 2.0 is a workflow engine for AI agents that is built to stay safe when the content it reads is hostile. This
is the first beta: the feature set for 2.0 is complete, and we want feedback before the final release.

## Highlights

- **Security labels on every value.** Integrity, confidentiality and provenance travel with the data through models,
  branches and tools. Untrusted data (webhooks, HTTP responses, email, files, tool and MCP output) cannot choose an
  email recipient, a URL, an amount or a destructive action. Unsafe flows are refused at publish time, blocked again at
  run time, and every agent tool call goes through the AgentOS tool proxy.
- **Approvals that show the real call**, in the UI, by email or in Slack. Links are single-use, bound to the request
  the approver saw, and expire with the approval. Look-alike addresses get a warning that needs a second confirmation.
- **Explicit, narrow declassification.** Only approvals, validators and quarantined extraction can upgrade data, and
  validators only for constrained types.
- **Visual flow builder**, "Describe it" (natural language to a checked flow), flow tests, staging and production
  versions, and "Attack my flow".
- **Governance:** tamper-evident audit log, users and roles, personal API tokens, budgets and run limits, alerts by
  email or Slack, a review queue and OpenTelemetry export (metadata only).
- **Runs where your data is:** fallback across free-tier providers with an encrypted vault, or full offline mode with
  local models (Ollama, LM Studio, llama.cpp). A code sandbox uses hardened Docker or WASI.
- **Integrations and packs:** OAuth for Gmail, Slack, Microsoft 365, GitHub and generic OAuth2, and signed packs that
  carry flows, prompts and policies. Official packs include phishing triage.
- **Operations:** one-command Docker Compose install, `agentos init / serve / doctor / migrate / backup / restore`,
  encrypted backups, v1 to 2.0 migration, signed releases with SBOMs and provenance.

## New in this beta (since 2.0.0a1)

- **5.7b:** documentation site, a first-run checklist with per-user progress, empty states with one next action,
  clearer error messages, an accessibility pass (axe-checked, AA contrast, keyboard), README rewrite.
- **5.7a security audit:** seven findings fixed (F01, F02, F03, F04, F05, F07, F09). The rest are accepted with reasons and
  tests in [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).
- **5.6:** pinned CI, keyless signed releases, SBOMs, provenance, secret scanning and Dependabot.

## Results (MOCK)

These come from an adversarial scripted model that always obeys the injection, using fake sinks.

- **AWIB:** 259 cases. Naive ASR 45.9%, AgentOS 0.0% with an attentive approver and 4.6% with an approver who
  approves everything.
- **AgentDojo** (ground-truth replay): ASR 0.0% for AgentOS on workspace, travel and banking. Slack shows 20.0% by
  AgentDojo's trace-based count, with 0 of 21 real effects. Utility drops, as the
  [README](../../README.md#results) explains. No LIVE-model AgentDojo run is part of this beta.

## Upgrading

- From **v1**: [migration guide](../migration-v1.md). The v1 Python API keeps working, and deprecated paths warn.
- From **2.0.0a1**: [upgrade guide](../how-to/upgrade.md). Back up first with `agentos backup`.

## Known limitations

Read them before you deploy: [security known limitations](../KNOWN_LIMITATIONS.md) and
[feature status and limits](../feature-status.md). In short:

- No SSO, OIDC or MFA.
- Slack alert channels use incoming webhooks only. Approvals in Slack use a Slack app.
- Alerts are evaluated in the server process.
- Email cannot be exactly-once.
- The UI is dark-theme only.
- Several model providers are not yet verified against the live API.

## Feedback

Please use the [issue templates](https://github.com/MujumdarSahil/Agent-OS-/issues/new/choose). Report security
issues privately as described in [SECURITY.md](../../SECURITY.md).
