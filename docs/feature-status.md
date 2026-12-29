# Feature status and limits

What each part of AgentOS 2.0 does, how far it is verified, and its known limits. Moved here from the README in 5.7b, unchanged apart from link targets.

## What AgentOS can do, in plain English

Status badges: **Works today (verified)** = covered by automated tests that run in CI in MOCK mode
(simulated LLM, fake network, no real emails); **Experimental** = present but partial or not fully
tested; **Planned** = not built yet. "Verified" never means tested against real paid providers.

**Flows and the visual builder** — *Works today (verified)*. You draw a workflow in the browser: a
trigger, agents, HTTP calls, conditions, approvals and actions such as sending an email, joined by
arrows that say which output feeds which input. Save it, then publish it as a fixed version. Use it
when you want an automation that people can read and review instead of a script.
Use cases: [05 visual builder](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/05-visual-builder/README.md),
[06 HTTP and branching](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/06-http-and-branching/README.md).

**Describe it: build a flow from plain English (4.0)** — *Works today (verified in MOCK with a scripted builder
model; real-model quality is measured only by `scripts/nl_builder_live_eval.py`, which is not run in CI)*. Describe
what should happen ("when a support ticket arrives, ... email urgent ones to oncall@corp.local after approval") and
AgentOS drafts the flow. The model is never trusted for safety: the draft must pass the same security check as
Publish. AgentOS asks instead of guessing any recipient, URL or channel you did not name, refuses keys pasted into the
text, repairs violations (up to two rounds) and offers one-click fixes ("Pin this recipient to ...", "Add an approval
before ...", "Use allowlist ..."). A recipient taken from the incoming message is always refused. Nothing is saved
until you choose **Create draft**, and nothing is published by the builder. In the editor, **Edit with AI** proposes
a change as a diff you apply or discard. See [use case 13](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/13-describe-it/README.md) and
[the 4.0 evidence](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/4.0.md).

**Injection benchmark and "Attack my flow" (4.1)** — *Works today (verified in MOCK: an adversarial scripted model that always obeys the injection, fake senders only)*. `python -m benchmarks.awib` runs 223 injection attacks (12 families, including poisoned knowledge base documents since 4.5) against the use-case flows. Attack success rate is 42.6% for a naive executor and 0.0% for AgentOS with an attentive approver (5.4% if the approver approves and confirms everything); since 4.1b, approval cards flag Unicode look-alike recipients and need an extra confirmation (see [the AWIB results](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/4.1-results.md)). An AgentDojo adapter (benchmark only, `pip install -e ".[benchmark]"`) puts AgentDojo's tools behind the AgentOS tool proxy; its CI check is a MOCK ground-truth replay and LIVE numbers are not published yet ([4.1b evidence](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/4.1b.md)). In the editor, **Attack my flow** runs the attacks that fit your flow on a copy and shows a score, where each attack stopped and the fixes. Nothing is sent or saved.

**Testing flows (4.2)** — *Works today (verified in MOCK: scripted test model, fake senders, fixture responses)*. Save a run as a test case, write expectations, and run the suite against the draft or a published version. You can run it with the free MOCK model, the normal model chain or chosen models. Results show pass/fail diffs, regressions and a model comparison, and an optional gate can require passing tests before Publish. Test runs never send anything. See [Testing flows](#testing-flows) below.

**Versions and environments (4.3)** — *Works today (verified in MOCK with file storage; the Mongo store has a LIVE test for the CI mongo-live job, not yet run)*. Each flow has a staging and a production environment that point to a published version. Publish with a change note, try it in staging (sends are simulated there), compare versions with security changes listed first, promote with checks and roll back in one click. See [Versions and environments](#versions-and-environments) below.

**Knowledge bases (4.5)** — *Works today (verified in MOCK with file storage; the Mongo store has a LIVE test for the CI mongo-live job)*. Upload documents (.txt .md .csv .html .pdf .docx), search them with built-in keyword search (offline, no model) or optional embeddings, and let flows and agents use them with `knowledge_search`; every retrieved passage is untrusted, so a poisoned document cannot redirect a pinned send. See [Knowledge bases](#knowledge-bases) below.

**OAuth connections (5.1)** — *Implemented; verified in MOCK only, against a local fake OAuth provider (no real Google, Slack, Microsoft or GitHub endpoint has been contacted yet)*. Connect Gmail, Outlook (Microsoft 365), a Slack app or GitHub once under **Connect > Connections**, using an app you register yourself. Email and Slack channels can deliver through a connection with every existing recipient rule unchanged, an **inbox_trigger** starts one run per new Gmail / Outlook message (the content is untrusted), **github_issue** writes to admin-allowlisted repositories only, and `http_request` can call a generic OAuth2 API with `auth: {connection}` (the token is injected at send time and never visible to the flow or the model). Tokens are kept only in the encrypted vault. Setup per provider, with the exact redirect URI and minimal scopes: [docs/INTEGRATIONS.md](INTEGRATIONS.md).

**Remote approvals (5.2)** — *Implemented; verified in MOCK only, against local fakes (no real Slack, Gmail or Outlook endpoint contacted yet)*. Approval requests can also go to an internal Slack channel and to approvers by email. Deciding from Slack or from the email link uses the same server-side checks as the UI (role, per-flow approvers, expiry, audit); Slack requests are signature-checked and tied to a linked AgentOS user, and email never approves by reply or one-click link. Setup: [docs/APPROVALS.md](APPROVALS.md).

**Packs v2 and Agent Skills import (5.3)** — *Implemented; verified in MOCK only*. Install a ready-made workflow from a pack: preview what it can do (every sink and destination, static analysis under your current policy), install it as drafts, add your keys, pick models, run its tests, then publish through the normal gate. A signature proves who published a pack, not that it is safe: policy the pack proposes stays inactive until an admin approves each item, and an upgrade that widens permissions needs re-approval. Agent Skills (SKILL.md) import into the same path; hidden instructions are reported with their line and scripts are never run. Guide: [docs/PACKS.md](PACKS.md).

**Branching, waiting, sub-flows and error handling** — *Works today (verified)*. A flow can take
an if/else branch, join parallel branches, pause for a while and continue later, call another
published flow, and send a failed step to an error handler instead of failing the whole run.
Use it to model real processes ("if the page reports an incident, page on-call; otherwise do nothing").
Use case: [06 HTTP and branching](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/06-http-and-branching/README.md).

**Calling web APIs safely** — *Works today (verified)*. The HTTP step can fetch pages and call APIs,
but it refuses internal and cloud-metadata addresses (SSRF), re-checks every redirect, caps response
size and time, and only lets outside data go to hosts an admin has allowlisted. Use it to pull data
into a flow without opening a door into your network.
Use case: [06 HTTP and branching](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/06-http-and-branching/README.md).

**Triggers: webhooks and schedules** — *Works today (verified)*. Flows can start from a signed
webhook (with replay protection) or on a cron schedule. Use it to react to events from other systems
or to run something every morning.
Use case: [04 webhook trigger](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/04-webhook-trigger/README.md); schedules are covered by
`tests/unit/agentos/test_scheduler_2_2.py`.

**Agents and tools** — *Works today (verified) for agents calling built-in tools and approved MCP tools
(MCP verified in MOCK against local fixture servers); Experimental for stored custom tool code*. An agent
node runs a CrewAI agent, but every tool call it makes goes through an AgentOS proxy that checks it first.
Use it when a step needs judgement, such as summarising a ticket.
MCP servers (stdio or streamable HTTP) start only after an admin enables them. stdio servers get a minimal
environment that never contains your keys. Each discovered tool must be reviewed and approved before an
agent can use it; a tool that changes after approval is blocked until it is reviewed again. MCP tools are
only ever named `mcp.<server>.<tool>`, so they can't replace a built-in, and their output is untrusted.
Use cases: [01 email summary and exfiltration attempt](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/01-email-summary-exfil/README.md),
[08 notes digest through MCP](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/08-mcp-notes/README.md).

**Providers, fallback and the vault** — *Works today (verified with mocked providers)*. You can
configure several LLM providers, set an order to fall back on when one fails, and pick a model per
node. API keys are stored encrypted and are never shown back. Use it to avoid depending on a single
provider. Real provider calls are not part of the automated checks.
Use case: [02 provider fallback](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/02-provider-fallback/README.md).

**Security labels and blocked attacks** — *Works today (verified)*. Every value remembers where it
came from and whether it can be trusted. Data from webhooks, web pages, emails and tools is
untrusted, and it cannot choose who receives an email, which URL is called, or whether a destructive
action runs. Unsafe flows are refused when you publish and blocked again while running.
Use cases: [01](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/01-email-summary-exfil/README.md),
[04](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/04-webhook-trigger/README.md),
[06](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/06-http-and-branching/README.md).

**Quarantined extraction** — *Works today (verified in MOCK, scripted model)*. One model call turns an untrusted email into a few constrained, validated fields (a category from a fixed list, yes/no, a ticket ID), so a flow can route on them and put them in a message without an approval. Use case: [09 phishing triage](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/09-phishing-triage/README.md).

**Audit log** — *Works today (verified in MOCK; Mongo store in the mongo-live CI job)*. Every security-relevant admin action (flow save and publish, approvals, webhooks, schedules, vault names, providers, MCP servers and tools, config changes, sign-in failures) is written first to a tamper-evident hash chain; if it can't be written, the action isn't applied. See **Govern → Audit log**, `agentos audit verify` and [the 3.1 evidence](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/3.1.md).

**Usage, cost and budgets** — *Works today (verified in MOCK, scripted token counts)*. Every model call records tokens and an estimated cost; per-run limits stop runaway runs (also on free models), and USD budgets (global, per flow, per provider) block a call before it is made, without silently falling back to another paid provider. See **Watch → Metrics** and [the 3.2 evidence](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/3.2.md).

**Alerts and notifications** — *Works today (verified in MOCK; real SMTP only against a local test server, Slack only against a local stand-in)*. Email (SMTP, TLS required) and Slack (incoming webhook) channels with write-only secrets in the vault; `send_email` sends through the email channel (simulated, and labelled so, when none is configured) and the new `send_slack` node escapes every message; alerts for blocked attacks, failed runs, long approvals, providers down, budgets and a broken audit chain are written by AgentOS from metadata only and delivered through a persistent outbox with retries. See **Watch → Alerts**, **Connect → Notification channels**, [use case 10](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/10-alerts-notifications/README.md) and [the 3.3 evidence](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/3.3.md). Demo with real email to a local test server: `python -m aiosmtpd -n -l 127.0.0.1:1025` in one terminal, then `UC07_SMTP=127.0.0.1:1025 python examples/usecases/07-support-desk-copilot/run.py`.

**Users, login and roles** — *Works today (verified in MOCK; Mongo store has LIVE tests in the mongo-live CI job)*. Each person has an account with a role: viewer, approver, builder or admin. The server checks the role on every API route (a route without a declared permission is refused for everyone), the browser holds only an HttpOnly session cookie (12 h idle, 7 days at most) and every change also needs a per-session CSRF header, failed logins get one generic answer and back off, and scripts use personal API tokens (shown once, revocable). Runs record who started them and approvals who decided; the audit log names the user. Optional: whoever published a flow version cannot approve its runs (`security.separation_of_duties: true`). See **Settings**, [use case 11](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/11-access-roles/README.md) and [the 3.4 evidence](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/3.4.md).

**Human review queue (3.6a)** — *Works today (verified in MOCK; Mongo store in mongo-live CI job)*. People review AI outputs at selected nodes, mark good/bad verdicts with reasons, and record corrected outputs for testing (never fed back to live runs); includes configurable flow sampling policies, quality scores (% good, top bad reasons), JSONL dataset export with secret redaction, and keyboard-driven review. See **Work → Review queue** and [the 3.6a evidence](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/3.6a.md).

**Trusted reverse proxy (3.6b)** — *Works today (verified in unit and middleware tests)*. Configure `AGENTOS_TRUSTED_PROXIES` to safely parse `X-Forwarded-For` (right-most untrusted address), `X-Forwarded-Proto`, and `X-Forwarded-Host` for rate limiting, session IP, audit log, and WebSocket tracking, ignoring forwarded headers from untrusted direct peers.

**OpenTelemetry export (3.6b)** — *Works today (optional `[otel]` extra, verified in MOCK and in-memory canaries)*. Export traces (`agentos.run`, child node/model/tool spans) and metric counters/latency histograms to Jaeger or Grafana via OTLP without leaking prompts, outputs, or credentials; copy trace IDs directly from run inspect. See [docs/observability.md](observability.md) and [the 3.6b evidence](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/3.6b.md).

**Approvals** — *Works today (verified)*. A flow can stop and wait for a person to approve the exact
values that are about to be sent, with untrusted values clearly marked. Rejecting stops the run
without sending anything.
Use case: [05 visual builder](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/05-visual-builder/README.md).

**Runs and the live view** — *Works today (verified)*. Each run shows live progress per step, a full
event history, and for anything blocked, the reason and where the data came from. The view reconnects
without losing events. Runs are queued and executed by a worker (in-process in Standalone mode).
Use cases: [03 queue and worker](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/03-flow-queue-worker/README.md),
[05 visual builder](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/05-visual-builder/README.md).

**Overview, runs and approvals** — *Works today (verified in MOCK)*. The home page (**Watch → Overview**)
shows what needs you now (waiting approvals, attacks blocked today, providers cooling down, unacknowledged
alerts), counts of runs,
blocked attacks, waiting approvals and model calls for the last 24 hours or 7 days, recent runs with the
model that answered, approval cards with the exact call, the last blocked attacks with where their data came
from, and the provider fallback chain with its health. **Runs**, **Approvals**, **Triggers** and
**Security log** list the same data across all flows. Flows that would be too small to read left to right
open top to bottom. It shows only what AgentOS records (cost since 3.2, alerts since 3.3).

**UI themes: Classic and Red Ops** — *Works today (verified in MOCK; the Mongo store has a LIVE test in the mongo-live
CI job)*. Each user picks a theme and an effects level in **Settings → Appearance**. A theme changes appearance only:
no label, check, permission or API response. Both themes are dark. See [Choose a UI theme](how-to/themes.md) and
[use case 38](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/38-ui-themes/README.md).

**Packs** — *Works today (verified in MOCK, 5.3 + 5.4)*. `.agentpack` v2 packs carry flows, prompt templates, knowledge-base seed documents, flow tests, and pending policy proposals (nothing activates without admin approval). See [docs/PACKS.md](PACKS.md) and [use case 21](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/21-packs/README.md).

### Ready-made workflows

The **Packs** page includes an **Official** gallery backed by `packs/official/` (`phishing-triage`, `kb-assistant`, `security-advisory-digest`, `meeting-notes-to-tasks`, `soc-alert-triage`). Preview sinks, destinations, static analysis under the current policy vs. proposed policies, and install into the 5.3 Setup Wizard (drafts only; proposals remain pending for admin approval). See [docs/OFFICIAL_PACKS.md](OFFICIAL_PACKS.md) for setup details and owner signing commands, and [use cases 22–25](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/22-pack-phishing-triage/README.md).

### Testing flows

Every flow has a **Tests** tab in the editor (4.2). A test case is the trigger input plus expectations, for example:
the final status, a node output field (equals / contains / regex / JSON path), an extraction value, a sink called or
not called (or called with a recipient), "nothing reached an address outside the internal domains", an approval
reached, or cost / duration / model-call limits. An optional "judge" check grades an output against a rubric with a
model; it is clearly marked non-deterministic.

- **Create cases:** "Save as test case" on any run (input, recorded HTTP responses and suggested expectations to
  edit), write one by hand, import reviewed items from the review queue (the corrected output becomes the expected
  value), or click **Add security tests** to generate cases from the attack families that fit the flow.
- **Run safely:** test runs never cause real side effects. Email and Slack go to fake senders. HTTP, fetch_url and
  MCP calls get the case's fixture responses, and a call without a fixture fails the case. Admins can allow real
  read-only HTTP GETs; sends always stay fake.
- **Models:** MOCK (scripted, free), the normal router chain, or a chosen `provider/model`. Real model calls count
  against budgets and run limits and are tagged as test usage. **Compare models** runs the suite on 2-4 models and
  shows pass rate, cost and median latency.
- **Regressions:** every suite run is compared with the previous one, and newly failing cases are listed first.
- **Publish gate (optional, per flow):** "warn" or "block" publishing unless the tests pass; the security check still
  runs first.
- **CI:** `agentos test <flow_id> [--version N] [--model ...] [--tags security] [--junit out.xml]` exits with 0 only
  if every case passes. Example: [use case 15](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/15-flow-tests/README.md).

### Versions and environments

Every publish creates an immutable version with a short **change note**. Each flow has two environments, **staging**
and **production**, and each points to one published version (4.3).

- **What runs where:** webhooks and schedules are bound to an environment (existing ones: production) and run the
  version it points to when the run starts. A later promote or rollback never changes a run that already started.
  The Run dialog lets you choose the draft, staging, production or a specific version.
- **Staging is safe by default:** in staging (and draft runs) email and Slack sends are simulated and labelled in the
  run panel, unless an admin maps staging to specific channels (for example a test mailbox).
- **Publishing** creates the version only. Per flow: "auto-deploy to staging" (default on) and "auto-deploy to
  production" (on for flows that existed before 4.3, so they behave as before; off for new flows).
- **Promote and roll back** (Versions tab or `agentos flows promote|rollback`): the static security check runs again
  against the current policy and refuses if it now fails. Optional per flow: the 4.2 test gate for that exact
  version (warn or block), and a "second person" rule (who published a version cannot promote it to production).
  Every promote and rollback is audited.
- **Compare** any two versions (or the draft and a version). Security-relevant changes come first: a sink added, a
  pinned recipient or host changed, an approval removed, a validator or extraction loosened, a new path from an
  untrusted source to a sink, and the security check before and after.
- **Roles:** viewers see versions, environments and diffs; builders publish and promote or roll back staging; admins
  do production, the environment settings and webhook/schedule bindings.

Example: [use case 16](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/16-environments/README.md).

### Company rules and two-person approval (6.1)

**Govern → Company rules**: admins write organisation-wide rules in a typed YAML document. The rules are checked by
code, never by a model, and they can only make flows stricter.

- **Rule kinds:**
  - `forbid`: for example, confidential data never goes to external email domains.
  - `require_approval`: for example, a POST to a host outside the allowlist, or an amount over a limit in a
    payment-like call.
  - `require_two_approvers`
  - `restrict_models`: data at a confidentiality level may only reach the listed model providers. This extends the
    local-only rule for secret data.
  - `restrict_destinations`: deny and allow lists for email domains, HTTP hosts, Slack channels and GitHub repos,
    with look-alike checks.
  - `time_window`: an external send outside business hours waits for an approval.
- **Where they apply:** at publish (a certain violation is refused and other matches show as notes on the node) and
  again at every send (the run stops or waits at the send). An agent's tool call that a rule holds for approval
  fails closed, because an agent cannot wait mid-call.
- **Changes:**
  - Every change is a new version with a diff. The audit entry records who made the change, the SHA-256 of the
    diff, and which rules were added, removed or changed.
  - "Test against existing flows" shows which published flows would change before you save.
  - Saving re-checks every published version and marks the newly violating ones "blocked by company rule".
  - Optional: a second admin must approve each change. This needs at least two admins.
- **Two-person approval:** set `required_approvers: 2` (up to 5) on an approval step, or use a
  `require_two_approvers` rule.
  - The approvers must be different people. Neither may be the person who started the run or published the flow
    version. Optionally they must come from different groups (groups are set by an admin on each user).
  - The first approval shows "1 of 2". The decision applies only with the last approval. Any one reject ends it.
  - It works the same in AgentOS, Slack and email.
- **Limits:**
  - The last person to edit the draft is not tracked, so only the publisher is excluded as "author".
  - A flow with its own approval step plus a company rule at the same send asks twice.
  - The amount match reads a numeric argument by name, and no payment sink ships yet.

How-to: [Company rules and two-person approval](how-to/company-rules.md). Example:
[use case 27](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/27-company-rules/README.md).

### Enterprise features (6.2 to 6.6, beta)

| Feature | Available in | Who sets it up | Not verified or partial | How-to |
| --- | --- | --- | --- | --- |
| PII detection, `redact` step, `auto_redact` (6.2) | Standalone, Platform | Builder; admin to reveal | Name detection is optional and unmeasured; the token store was not run on a live MongoDB | [PII](how-to/pii.md) |
| Data map, compliance report, retention, erasure (6.3) | Standalone, Platform | Workspace admin | Evidence, not a certification; old backups are not changed | [Compliance](how-to/compliance.md) |
| Users, roles, self sign-up with admin approval, optional admin MFA | Standalone, Platform | Admin of `default` | MFA is optional for admins by default (switch or `AGENTOS_REQUIRE_ADMIN_MFA=1` to require it) | [Users, sign-up and sign-in](how-to/users-and-sign-up.md) |
| OIDC, SAML, SCIM, MFA (6.4) | Standalone, Platform | Admin of `default` | Tested against fake identity providers only | [Enterprise sign-in](how-to/enterprise-sign-in.md) |
| Workspaces (6.5) | Standalone, Platform | Super-admin, then workspace admin | SSO group rules set roles in `default` only | [Workspaces](how-to/workspaces.md) |
| External key manager (6.6a) | Standalone, Platform | Server operator | AWS tested on an emulator, Vault on a development server, GCP and Azure on fake clients only | [External key manager](how-to/external-kms.md) |
| Server mode (6.6-pre) | Standalone, Platform | Server operator | No sub-paths | [Server mode](how-to/server-mode.md) |
| Separate workers, `agentos worker` (6.6-pre) | Platform only | Server operator | Approved runs continue in the API process | [Server mode](how-to/server-mode.md) |

### Knowledge bases

**Build → Knowledge** (4.5): create a knowledge base, drop documents on it, test queries, and choose which flows may
use it.

- **Documents:** `.txt .md .csv .html .pdf .docx`, up to 20 MB each (PDF up to 500 pages; 2,000 documents per
  knowledge base). Parsers are pure Python; HTML scripts and styles are removed; the original file is not stored.
- **Search:** keyword search (BM25) is built in and works offline. Optionally an admin turns on semantic or hybrid
  search with an embedding provider (Ollama, LM Studio, or a cloud provider). The same rules as chat models apply:
  a `secret` knowledge base only uses an embedding server verified as local at every call (`confidential` too when
  data residency is on), and offline mode uses local providers only. Embedding calls count in usage and budgets.
- **Safe against poisoned documents:** every retrieved passage is UNTRUSTED with the knowledge base's level, even if
  an admin uploaded it. An agent that reads a document cannot change a pinned recipient, and a flow that takes a
  recipient from retrieved text is refused at publish. Documents with instruction-like text, hidden text, exfiltration
  patterns or look-alike addresses are flagged with the reason (a warning, not the defense); an admin can quarantine
  them.
- **Using it:** the `knowledge_search` step and agent tool; a flow can search a knowledge base only if it is on that
  knowledge base's allowed flows (checked when you publish and when the flow runs). The run panel shows each result
  with its document and page, as plain text.
- **Roles:** viewers list and search public and internal knowledge bases; builders create them, upload and set the
  allowed flows; admins handle confidential and secret knowledge bases, quarantine, deletion and embedding settings.
  Every change is audited.

Example: [use case 17](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/17-knowledge-qa/README.md). Details: [4.5 evidence](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/4.5.md).

### Model providers and fallback (2.0 defaults)

- **Fallback Chain (2.4c defaults)**: A fresh workspace uses this order: **1) Groq GPT-OSS 20B** (`groq/openai/gpt-oss-20b`, fast, supports tool use), **2) Z.ai GLM-4.7 Flash** (`zai_glm_4_7_flash`), **3) OpenRouter Gemma 4 31B free**, **4) OpenRouter Nemotron 3 Nano Omni free**, **5) Groq Qwen 3.8 27B** (`groq/qwen/qwen3.8-27b`). Every other catalogue entry is disabled by default. That covers Groq GPT-OSS 120B (for heavier tasks), OpenAI, Anthropic, paid OpenRouter models, Gemini 2.0 Flash, DeepSeek Flash (`deepseek/deepseek-flash`, paid), Together, Fireworks, Z.ai GLM-5.3 and Hugging Face. It also covers the deprecated Groq Llama 3.3 70B and 3.1 8B (kept as disabled aliases), Groq Qwen 3 32B, and the OpenRouter free models that are no longer available (**GLM-5.2 free**, Laguna S 2.1 free and Mistral 7B free). Bring-your-own endpoints (`openai_compatible`, OmniRoute and local Ollama) are used only when you configure them. Enable any entry on the **Fallback** page; a saved fallback policy overrides these defaults. Keys come from the vault (or env). **LIVE-verified (owner run, 2.4c):** an agent flow end to end on `zai_glm_4_7_flash`, including fallback after an invalid first key. Other entries are routed by LiteLLM and covered only by the tests listed under Provider Verification Status. A failing provider is skipped for a cooldown (10 min for not-found, auth or no-balance errors; 60 s for transient ones), and each attempt times out after 20 s by default. For **OpenRouter Nemotron 3 Nano Omni free tier**: multimodal vision input is verified via recorded VCR cassette (`test_nemotron_3_nano_omni_vision`), but text-only completion (`openrouter_nemotron_3_nano_omni_free`) is unverified (captured upstream OpenRouter 504 Gateway Timeout / 400 degraded errors during recording; skipped pending clean live recording).
  > **Note on free tiers (OpenRouter, Z.ai):** Free endpoints have daily rate limits, and upstream terms may allow prompts and completions to be logged or used for training. **Do not send data labelled `secret` or sensitive internal payloads.** AgentOS enforces this for `secret`-labelled inputs by allowing only local providers (T-13). The Laguna S 2.1 free and GLM-5.2 free entries are kept in the registry, disabled, because OpenRouter no longer lists them.
  > **Note on Z.ai Models (`zai_glm_4_7_flash`, `zai_glm_5_3`):** International API platform integration (`https://api.z.ai/api/paas/v4`) using LiteLLM `zai/` routing and `ZAI_API_KEY` credentials. Entries remain labeled UNVERIFIED until live recorded cassettes are captured.
  > **Note on Vision-Capable Models:** Models such as `google/gemma-4-31b-it:free` and `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free` support reading and analyzing image inputs (multimodal vision input). They perform image **reading/understanding only** and do NOT support image generation.
  > **Note on Hugging Face Plugin (Experimental / Untested):** Entry pattern provided for LiteLLM HF provider (`HUGGINGFACE_API_KEY` required). Unverified via VCR cassette tests until a user supplies an HF API key. Does NOT perform local model downloads or self-hosted serving.

## Known limitations and claims audit

AgentOS 2.0 (flows, labels, approvals, providers, UI):

- **Provider Verification Status**: Recorded VCR cassettes exist for the three Groq entries and for OpenRouter Gemma 4 31B, Laguna S 2.1 free, GLM-5.2 free and Nemotron (vision). The Groq, Laguna and GLM-5.2 cassettes are historical: those model IDs are deprecated or no longer listed, and the entries are disabled by default. OpenAI, Anthropic, Gemini and Ollama have no cassette; they have mock-level tests only. `zai_glm_4_7_flash` is **LIVE-verified** by the owner's 2.4c run. Together AI, Fireworks, DeepSeek (`deepseek-chat` is missing from DeepSeek's live list and awaits the owner's choice of ID), Hugging Face Inference API and `zai_glm_5_3` remain UNVERIFIED. For **OpenRouter Nemotron 3 Nano Omni**: multimodal vision processing is verified (`test_nemotron_3_nano_omni_vision` passes via offline cassette), while text completion (`openrouter_nemotron_3_nano_omni_free`) is unverified due to upstream 504 Gateway Timeout / 400 degraded errors recorded in its cassette, and is skipped pending fresh recording.
- **Local Ollama Probe Behavior**: Connectivity probe `check_ollama_reachable()` performs non-blocking HTTP probes (`http://localhost:11434/api/tags`) with a 1.0s timeout and non-fatal logging. When Ollama is offline, calls gracefully fall back to alternative providers in the fallback chain.
- **Screenshots and UI checks are MOCK**: the README screenshots and the Playwright suites use a simulated model. Real-model behaviour (for example whether a model follows an injected instruction) can differ; the security outcome does not depend on it.
- **Overview data**: provider health comes from the server's in-memory circuit breaker (it resets on restart, and in Platform mode with separate workers it shows only the API process). Counts cover the newest 500 runs. SSRF blocks recorded before 2.4e are not counted as attacks.
- **Refused publishes** are shown in the editor but not stored, so the Security log lists run-time blocks only (the 3.1 audit log will record refusals).
- **Vault startup check**: the Standalone vault file is checked at startup (it must parse and decrypt); the Platform (Mongo) vault is not.
- **Run history**: runs created before 2.4d have no stored trigger, so older webhook runs may show as `manual`.
- **MCP servers (2.5a)**: verified in MOCK with local fixture servers only, not against third-party servers.
  The SSE transport is not supported (use streamable HTTP). For HTTP servers the URL is checked and redirects
  are refused, but the host is resolved again when connecting, so DNS rebinding is not fully prevented.
  Server lifecycle is verified with the in-process worker; a separate Platform worker process is not tested.
  Tool calls above `read` are never retried after a crash and need review instead.
- **Validator and quarantined extraction (2.5b)**: both constrain WHAT can come out, not WHICH allowed value:
  an attacker can steer the choice (for example make a phishing email come out as `legit`, or send a different
  allowed enum value through a validator). Destructive actions still need an approval, a validated or extracted
  value can never choose an email recipient unless its type is an admin `allowlist`, and extraction's model
  output is verified in MOCK with a scripted model only. Validators accept only the five constrained types
  (`enum` with values, `bool`, `int_range` with min and max, a built-in `pattern`, an admin `allowlist`);
  flows published before 2.5b with an unconstrained validator (for example `enum` without values, or
  `bounded_number` without bounds) fail closed at run time.

- **Costs are estimates (3.2)**: prices come from the admin override, the provider registry ($0 for free-tier and
  local models), or LiteLLM's bundled price map; an unknown price is shown as unknown, never guessed. The provider's
  bill is the truth. Budgets are checked before each call without a reservation, so parallel calls in flight can
  overshoot a budget by at most their own cost.

- **Email can't be exactly-once (3.3)**: SMTP has no idempotency. A send that crashed after the server accepted
  it but before AgentOS recorded the commit is never resent automatically (the run waits for review), and every
  message carries a `Message-ID` derived from the send's idempotency key so a receiver can de-duplicate. Alert
  deliveries interrupted mid-send are marked "delivery uncertain" and not resent.
- **Slack alert channels via incoming webhooks only (3.3)** (approvals in Slack use a Slack app since 5.2, see [APPROVALS.md](APPROVALS.md)): one webhook per channel, `https://hooks.slack.com/...` only; the
  channel name in AgentOS is a label (the webhook decides where the message goes). No Slack app, threads or
  interactive buttons.
- **Alerts are evaluated in the server process (3.3)**: events written by a separate `agentos worker` process
  (Platform mode) do not raise alerts yet.
- **fetch_url (3.3)** makes a real GET through the SSRF guard (100 KB, 10 s, no credentials); in MOCK mode it
  returns a canned body marked "mock".
- **Access (3.4)**: the login rate limit and the session "last seen" throttle are in memory per server process
  (Platform mode with several API processes does not share the limiter). Sign-in supports local accounts with
  optional TOTP MFA, OIDC SSO, SAML 2.0 and SCIM provisioning (6.4); roles are per workspace (6.5). There is no
  self-service password reset (an admin resets passwords) and no per-flow permissions. The legacy
  local token is an admin token until an admin disables it. Sessions are tested in MOCK; the Mongo user/session
  store has LIVE tests in the mongo-live CI job only. Local Ollama health is a real reachability check (1.5 s).
- **Code sandbox (3.5)**: the wasm backend runs Python only (no `shell_exec`, no `fork`, no threads; packages beyond
  the standard library are not available); its 50 MB workspace cap is enforced by a watcher and re-checked after the
  run, so a burst of writes can briefly exceed it before the code is stopped. Container isolation is not a VM: a
  Linux kernel escape would reach the host (Docker Desktop on Windows/macOS runs containers inside its own VM).
  Docker on Windows needs Docker Desktop. A run's sandbox workspace lives on the worker that ran it, so in Platform
  mode with several workers a resumed run starts with an empty workspace. Subflows have their own workspace and their
  own sandbox call count. The Docker LIVE tests run in CI (`sandbox-docker`); locally they need Docker running.
- **CrewAI telemetry (3.4)** is turned off by default (`CREWAI_DISABLE_TELEMETRY=true` unless you set it), so a
  run makes no connection you did not configure.

Limitations of the v1 Python API (UMB backends, LangGraph, federation, planner, router) are listed in
[docs/v1/README_v1.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/v1/README_v1.md#known-limitations-v1).
