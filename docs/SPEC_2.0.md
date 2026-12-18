# AgentOS 2.0: Product and Architecture Specification

**Document Version:** Plan v2.1  
**Date:** November 2026  
**Status:** Active Plan of Record  

---

## 1. Executive Summary & Vision

AgentOS 2.0 evolves AgentOS from an experimental agent chaining script into a production-grade multi-agent orchestration framework. The system provides a deterministic, observable flow engine with Information Flow Control (IFC) security labels, MongoDB platform persistence, React UI, granular governance, and comprehensive auditability.

Plan v2.1 incorporates key architectural and scoping decisions:
1. **Flow Engine Topology:** Deterministic execution graph supporting DAGs plus explicit bounded loop nodes; no general cycles.
2. **ML Studio Scope Reduction:** ML Studio training, fine-tuning, and weights registry are moved to the v2.1 backlog. AgentOS 2.0 retains "model endpoint as tool" (a node that invokes an external inference endpoint such as a REST classifier, HuggingFace Inference, or vLLM instance and exposes it as a tool to agents).
3. **Security Labels as Core Engine Invariant:** Every value moving through a workflow carries integrity (`trusted` vs. `untrusted`), confidentiality (`public`, `internal`, `confidential`, `secret`), and provenance (source node run IDs and event sequence numbers).
4. **Sound Label Propagation:** LLM completions inherit the join (most restrictive) of their input labels; they are not untrusted by default. Untrusted sources are strictly delineated: webhooks, external HTTP responses, incoming emails, external files, tool outputs, and MCP server outputs. The threat model assumes the model provider is not malicious, while attackers control content.
5. **Per-Argument Sink Contracts:** Sensitive sinks (external send like email/chat/HTTP POST, file writes/deletions, shell/code execution, payments) declare per-argument rules. For example, in `send_email`: the `to` argument must be `trusted` or match an allowlist; the `body` argument may be `untrusted` only if all recipients are internal. Routing `secret`-labeled data to an external sink constitutes a confidentiality violation.
6. **Sound Declassification:** Validators upgrade integrity only for constrained, non-prompt-injectable outputs (enums, booleans, bounded numeric ranges, strict allowlist matches, and verified cryptographic signatures). Free-text fields remain untrusted even when passing schema validation. Quarantined extraction must strictly output constrained types.
7. **Tool Call Mediation:** All agent tool invocations (including CrewAI agents) are intercepted and mediated by an AgentOS tool proxy. Agents never invoke tools directly.
8. **Reordered Milestones:** Sub-milestone 1.5 (Flow Engine Spike + ADR 0001) precedes Sub-milestone 1.4 (React UI + Vault frontend integration).
9. **Platform Persistence:** MongoDB remains the platform persistence layer (single-node replica set `rs0`, keyfile auth, 127.0.0.1 published only, PyMongo async API).
10. **Research & Benchmarking Track:** Research track targeting AgentDojo and an in-house AgentOS workflow-injection benchmark measuring Attack Success Rate (ASR) under standard and adaptive attacks, task utility, execution overhead, and static-check false positive rates.
11. **Trimmed Phase 4:** Scoped strictly to the security evaluation harness, Ollama local model fallback, and minimal knowledge base (RAG/vector adapter).
12. **Production-Ready Phase 5:** Focuses on flow packs, one-command install, v1->2.0 migration guide, backup/restore, SBOM and signed releases, docs, a reference phishing-triage flow, and public beta. Packs enforce that imported policies, allowlists, and trusted-tool flags are inactive until approved by an admin; every imported flow is re-run through the static analyzer; signatures prove origin, not safety.

---

## 2. Core Architecture & Security Model

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                             AgentOS Flow Engine                             │
│       Topology: DAG + Explicit Bounded Loop Nodes (No General Cycles)       │
│                                                                             │
│  ┌───────────────────────┐          ┌────────────────────────────────────┐  │
│  │ Static Flow Analyzer  │          │   Runtime Monitor & IFC Tracker    │  │
│  │ (Publish Gate Check)  │          │ (Label Join, Sink Policy, Events)  │  │
│  └──────────┬────────────┘          └─────────────────┬──────────────────┘  │
│             │                                         │                     │
│  ┌──────────▼─────────────────────────────────────────▼──────────────────┐  │
│  │                     Node Graph Execution Context                      │  │
│  │                                                                       │  │
│  │   [Ingest Node] ──> [LLM / Agent Node] ──> [Declassification Node]   │  │
│  │   (Labels Inbound)    (Label Join)          (Approval/Validator)      │  │
│  │                                                      │                │  │
│  │                                                      ▼                │  │
│  │                                                [Sink Node]            │  │
│  │                                            (Per-Argument Rules)       │  │
│  └──────────────────────────────────────────────────────┬────────────────┘  │
│                                                         │                   │
│                               ┌─────────────────────────▼──────────────┐    │
│                               │          AgentOS Tool Proxy            │    │
│                               │  (CrewAI / Agent Interception Layer)   │    │
│                               └─────────────────────────┬──────────────┘    │
│                                                         │                   │
└─────────────────────────────────────────────────────────┼───────────────────┘
                                                          │
                                       ┌──────────────────▼──────────────────┐
                                       │   MCP Servers, CLI, APIs, Vault     │
                                       └─────────────────────────────────────┘
```

### 2.1 Information Flow Control (IFC) Labels
Every value $v$ transported between flow nodes carries a metadata security label $L(v) = \langle I, C, P \rangle$:
- **Integrity ($I \in \{\text{trusted}, \text{untrusted}\}$):**
  - Inputs from webhooks, incoming emails, HTTP responses, external files, and tool/MCP outputs are tagged `untrusted`. Tool descriptions and schemas from non-admin-trusted MCP servers are also untrusted metadata.
  - Flow static parameters, admin constants, and verified system inputs are tagged `trusted`.
  - **LLM Output Rule:** An LLM output inherits the join (most restrictive) of the labels of its inputs:
    $$I_{\text{out}} = \bigwedge_{x \in \text{inputs}} I(x)$$
    If all inputs are `trusted`, the output is `trusted`. If any prompt, context, or tool output supplied to the LLM is `untrusted`, the LLM output is `untrusted`.
- **Confidentiality ($C \in \{\text{public}, \text{internal}, \text{confidential}, \text{secret}\}$):**
  - Values default to `internal`. Secrets retrieved from the Credentials Vault carry label `secret`.
  - LLM outputs inherit the least-permissive confidentiality of all inputs.
  - Sending `secret` data to any external sink (email, external webhook, chat) is a policy violation. Forwarding `secret` data to hosted LLMs is blocked by default; policy option permits local models only (e.g. Ollama).
- **Provenance ($P$):**
  - An append-only lineage tracking the set of source node run IDs and event sequence numbers that contributed to the generation of the value:
    $$P_{\text{out}} = \bigcup_{x \in \text{inputs}} P(x) \cup \{\text{run\_id:seq\_num}\}$$

### 2.2 Sink Nodes & Per-Argument Rules
A sink is any node whose execution causes external or stateful side effects:
- **External Senders:** Outgoing email (`send_email`), messaging (Slack/Teams/chat), outbound HTTP POST.
- **Data Modification:** Database record mutations, document deletion, state truncation.
- **System Execution:** Subprocess shell commands, code execution sandboxes.
- **Financial / Operational:** Payment processing, access delegation.

**Per-Argument Contract Invariant:** Every `NodeSpec` declaring a sink defines per-argument integrity requirements:
- Example `send_email`: the `to` argument must be `trusted` or match an allowlist; the `body` argument may be `untrusted` only if all recipients are internal.
- If an untrusted argument is passed where a trusted or allowlisted argument is required, the call is blocked at runtime by the Runtime Monitor and Tool Proxy, and rejected at publish time by the Static Flow Analyzer unless an explicit declassification node intervenes.

### 2.3 Declassification Soundness
Declassification converts untrusted data into trusted data through deliberate, verifiable nodes:
1. **Approval Node (`approval`):** Suspends flow execution and requests human reviewer confirmation. The approval UI displays the actual sink argument values (destinations, commands, payloads) to the reviewer to prevent rubber-stamp approvals. If approved, confirmed fields are labeled `trusted`.
2. **Validator Node (`validator`):** Evaluates one untrusted value against a strict constraint. Since 2.5b it uses the same constraint code and limits as quarantined extraction (item 3); integrity is upgraded **only** for:
   - `enum` with `values` (2-50, `[A-Za-z0-9 _.-]`, ≤ 64 chars; exact match after trimming whitespace only);
   - `bool` (a real boolean or the exact strings `"true"` / `"false"`; no numbers, no `"yes"` or `"1"`);
   - `int_range` with `min` and `max` (integers only, booleans rejected);
   - `pattern` from the fixed set (`uuid`, `sha256`, `iso_date`, `ticket_id`);
   - `allowlist` with `allowlist_name` (an admin allowlist of exact values; the output is the canonical entry; the host-based `http_allowlist` is not accepted).
   - Old names still work where safe: `allowlist_match` = `allowlist`, `bounded_number` = `int_range` (min and max now required). Any other or incomplete config is refused at publish and fails closed at run time (a `validator_rejected` event; nothing is declassified).
   - Labels (shared by analyzer and runtime): `trusted`, the input's confidentiality, the input's sources plus a `declassified:validator:<node>:<field>:<type>` marker. The DESTRUCTIVE and recipient rules of item 3 apply to validator outputs too.
   - Cryptographic signature verification: **Planned**, not implemented.
   *Soundness Rule:* Free-text strings and unstructured markdown/JSON fields **remain untrusted** even if they pass schema validation.
3. **Quarantined Extraction Node (`quarantined_extraction`):** An isolated parsing node that extracts only strictly typed, constrained fields from untrusted input payloads, shedding all free text. (2.5b, design in `docs/evidence/2.5b.md`.)
   - Field types: `enum` (2-50 fixed values), `bool`, `int_range` (inclusive, |value| ≤ 10^9), `pattern` from a fixed set (`uuid`, `sha256`, `iso_date`, `ticket_id`; no user regex), and `allowlist` (an admin allowlist; the output is the canonical entry). There is no free-text type.
   - One direct model call (no tools, function calling, memory or agent loop). Output over 4 KB, extra or missing keys, nested values and wrong types are rejected and go to `on_invalid` (`fail`, or validated `defaults`). Raw model output is never passed on or stored, only its length and sha256. SECRET input may only reach local providers (T-13).
   - Labels: each field is `trusted`, keeps the input's confidentiality, and carries the input's sources plus a `declassified:quarantined_extraction:<node>:<field>:<type>` marker. The analyzer and the runtime use the same function.
   - *Soundness Rule (validator and extraction):* both constrain WHAT can come out, not WHICH allowed value: an attacker can steer the choice. So a DESTRUCTIVE sink must not be enabled solely by a validated or extracted value, as an argument or as the deciding predicate: it still needs an upstream approval, unless the admin-only policy flag `allow_declassified_for_destructive` (default false; the earlier name `allow_extraction_for_destructive` is still read) is set. An EXTERNAL_SEND recipient may come from a validator or extraction only through an `allowlist` type; an enum never becomes a recipient. Both rules are enforced at publish and at run time.

### 2.4 Agent Tool Call Mediation via AgentOS Proxy
Agents (including CrewAI squads and individual agent executors) never invoke Python functions, external APIs, or MCP servers directly. All tool definitions provided to the model point to the **AgentOS Tool Proxy**:
- The proxy intercepts every tool invocation request.
- The proxy validates caller capability, checks argument integrity against target tool sink declarations and per-argument rules, enforces quotas, and records an append-only audit event.
- If an agent's reasoning was conditioned on untrusted text and it attempts an unauthorized tool sink call, the proxy blocks the execution before any side effect occurs.

### 2.5 Event-Sourced Execution & Provenance Graph
All workflow executions are modeled as append-only event streams. Every node start, completion, tool call, proxy check, approval, and declassification emits an append-only event.
- **Integrity Guarantee:** Append-only at application level; hash-chained tamper evidence is a later option.
- Execution state is deterministically reconstructed from the event log, and provenance queries can trace the full lineage of every decision and data transformation.

---

## 3. Five-Phase Phased Roadmap

### Phase 1: Foundation (In Progress)
- **1.0b:** v1 Characterization test suite (Done).
- **1.1a:** Codebase cleanup, removing dead duplicates and facade layers (Done).
- **1.1b:** Package restructuring: `agentos` core library separate from `agentos_server` and `ui/` (Done).
- **1.2:** MongoDB platform persistence: repositories, replica set `rs0` with keyfile auth, live Mongo contract tests (Done).
- **1.3:** Credentials Vault with AES-256-GCM envelope encryption and migration importer/exporter (Done).
- **1.5 (NEXT):** **Flow Engine Spike & ADR 0001:** Desk-evaluate LangGraph and Temporal, then build working prototype on leading option. Evaluate DAG plus bounded loops, restored criteria (persistence coupling, replay, durable waiting states, parallel branches/join, timeouts/cancellation, blocking CrewAI in async workers), label propagation, and tool mediation. Validate Tests A–F.
- **1.4:** **React UI & Vault Integration:** Visual flow canvas, node palette, settings, vault secret management, and approval UI showing actual sink argument values; sanitize untrusted markdown to prevent UI image exfiltration.

### Phase 2: Flow Engine & Security Label System
- Production deterministic Flow Engine implementation (DAG + explicit bounded loops; no general cycles) based on ADR 0001.
- In-memory and Mongo-persisted Information Flow Control (IFC) label tracking.
- `NodeSpec` sink declarations with per-argument rules.
- Static flow graph verification gate at publish time.
- Runtime monitor enforcing integrity and confidentiality invariants.
- AgentOS Tool Proxy intercepting all agent/CrewAI tool invocations.
- Sound declassification nodes (`approval`, `validator`, `quarantined_extraction`).
- Event-sourced execution runner with append-only provenance recording.
- **Phase 2 Gap Note:** Until full multi-user RBAC lands in Phase 3, declassification policies, allowlists, and trusted-tool flags can only be modified via static server configuration (admin config file) or using the local admin token.
- **Webhook Rate Limiting & Reverse Proxy Gap Note (Phase 2):** Webhook rate limiting is enforced per client IP directly from the TCP socket. Deployments behind a reverse proxy (e.g., NGINX, Cloudflare) require trusted-proxy configuration so `X-Forwarded-For` is not spoofable by untrusted clients; explicit trusted-proxy CIDR configuration and header trust is a documented Phase 3 known gap.
- **ChromaDB Dependency Exemptions Gap Note:** Four audit exemptions in `deploy/security/audit-exemptions.json` are maintained for `chromadb` because it is required transitively by `crewai==1.15.41` (`chromadb~=1.5.9`). AgentOS does not import `chromadb` directly, runs no Chroma server, and agent nodes strictly forbid `memory` and `knowledge_sources`. Remove these exemptions when crewai drops or updates chromadb; Dependabot will surface the crewai update.

### Phase 3: Governance, Observability & Access Control (Complete)

Sub-milestones (each is one branch and one PR into `2.0`):
- **3.1 Audit log**: **done** (MOCK-verified; the Mongo store runs in the mongo-live CI job). A tamper-evident HMAC
  chain (key derived from the master key with HKDF) with a head checkpoint, audit-before-apply (503 when the entry
  cannot be written), the Govern > Audit log page, `GET /api/v2/audit{,/verify,/export}` and
  `agentos audit verify|export`. Design and gaps: `docs/evidence/3.1.md`.
- **3.2 Usage, cost and budgets**: **done** (MOCK-verified; Mongo ledger untested locally). Cost per model call
  (`cost_usd`, `price_source`; unknown prices are never guessed), a usage ledger rebuildable from events
  (`agentos usage rebuild`), run limits on by default (50 calls / 300k tokens), USD budgets checked before every
  provider attempt (no paid fallback around a budget), `GET /api/v2/usage`, `GET|PUT /api/v2/budgets` (audited),
  Watch > Metrics and the Overview Spend card. Design and gaps: `docs/evidence/3.2.md`.
- **3.3 Alerts and notifications**: **done** (MOCK-verified; real SMTP against a local aiosmtpd server, Slack
  against a local stand-in). Email and Slack channels (secrets in the vault, SMTP host SSRF-checked, Slack host
  pinned), real `send_email` with header-injection hardening and no automatic resend, the `send_slack` sink node
  (escaped, untrusted text only to internal channels), six alert rule types written from metadata only, persistent
  outbox with retries / dead letter, Watch > Alerts and Connect > Notification channels. Also: per-provider billing
  plan, live Mongo usage tests, real `fetch_url`. Design and gaps: `docs/evidence/3.3.md`.
- **3.4 Access (users, login, roles)**: **done** (MOCK-verified; the Mongo store has LIVE tests in the mongo-live CI
  job, not run locally). Users with roles viewer / approver / builder / admin (scrypt passwords, generic login errors,
  backoff), server-side sessions in an HttpOnly SameSite=Strict cookie with a per-session CSRF header, personal API
  tokens, one declared capability for every `/api` route (undeclared = refused for everyone), a first-run setup page
  that needs the local API token, `agentos users create-admin`, the old local token kept as a legacy admin token
  (rotate/disable, audited), the caller as audit actor, `started_by` / `decided_by` on runs, and an optional
  separation-of-duties flag. Also (Part 0): MOCK mode never reaches a model provider (one `.env` loader, agent nodes
  always through the router). Design, permission matrix and gaps: `docs/evidence/3.4.md`.
- **3.5 Sandbox for code tools**: **done** (MOCK model; the sandbox is LIVE-verified on the wasm backend locally; the
  Docker backend's LIVE tests run in the new `sandbox-docker` CI job and were not run locally because Docker was not
  running). Agent tools `python_exec` (Docker or wasm), `shell_exec` (Docker only), `file_read` / `file_write` (the
  run's sandbox workspace only), through the tool proxy. Docker: no network, read-only root, tmpfs workspace (no host
  mount), all capabilities dropped, no-new-privileges, non-root, pids/memory/cpu limits, default seccomp, image
  pinned by digest from an admin allowlist, always removed. wasm: pinned CPython WASI build (URL + sha256, verified
  on install and on every load) in wasmtime, only the workspace preopened, empty environment, memory and time
  limits. No backend: the tools refuse (never a host subprocess). Outputs are UNTRUSTED with the confidentiality of
  everything that went in; `sandbox_exec` events; settings audited; 20 sandbox calls per run as a run limit. Also
  (Part 0): `AGENTOS_FORBID_REAL_HOME` guard and one data-location resolver for the CLI and the server. Design and
  gaps: `docs/evidence/3.5.md`.
- **3.6 Review queue, trusted proxy, OTel export**: **done** (Phase 3 complete).
  - **3.6a Human review queue**: **done** (MOCK-verified; Mongo store tested in mongo-live CI job). Human review of AI outputs at selected flow nodes with good/bad verdicts, failure reasons, and ground-truth corrected output (never fed back to live runs, preserved for test dataset creation). Per-flow sampling policies (off, all, percentage, or rules: failed, fallback used, rejected input, approval rejected, sink blocked). Role permissions (viewer: inspect queue/reviews; approver/builder/admin: review; builder/admin: sampling rules; admin: export). Secret values excluded from JSONL export unless explicitly requested by admin (audited). UI at Work > Review queue (`/review`) with keyboard shortcuts (G/B/N), Flow settings Review tab, "Send to review" button on runs, and quality metrics (% good, top bad reasons) on flow cards, Metrics, and Overview. Design decisions and gaps: `docs/evidence/3.6a.md`.
  - **3.6b Trusted proxy & OpenTelemetry export**: **done** (verified in unit, middleware, canary, and full builder suites). Reverse proxy trust (`AGENTOS_TRUSTED_PROXIES` with IPv4/IPv6 CIDR matching): safely parses `X-Forwarded-For` (right-most non-trusted IP), `X-Forwarded-Proto` (https -> Secure cookies), and `X-Forwarded-Host` (validated against public host allowlist), ignoring all forwarded headers from untrusted direct peers; client IP unified across login rate limits, sessions, audit log, and WebSockets. OpenTelemetry export (optional extra `[otel]`, off by default, enabled by `OTEL_EXPORTER_OTLP_ENDPOINT`): traces per run, node, model call, and tool call; metric counters and duration histograms; strictly metadata-only attributes (verified via canary test); run records store trace IDs with one-click copy in UI RunPanel; non-blocking batch exports with drop counting. Observability guide in `docs/observability.md`. Design decisions and gaps: `docs/evidence/3.6b.md`.

Scope notes from the original plan:
- Policy Engine: fine-grained RBAC and attribute-based access control.
- Admin governance: only administrators can create declassification policies, configure allowlists, or mark tools as trusted. All policy modifications are fully audited in append-only logs.
- Real-time audit stream and telemetry export (OpenTelemetry / Prometheus).
- Execution visualizer displaying live node states, labels, and approval queues.
- UI markdown rendering protection against image auto-load exfiltration and deceptive link clicks.

### Phase 4: Security Evaluation, Intelligence & Fallback (Trimmed; Complete with 4.5)
- **4.0 Natural-language flow builder ("Describe it")**: **done** (MOCK-verified with a scripted builder model; LIVE
  eval script `scripts/nl_builder_live_eval.py` provided, not run in CI). `POST /api/v2/flows/generate` and
  `POST /api/v2/flows/check` (builder/admin). One model call through the AgentOS router with no tools (fallback,
  budgets, run limits, `llm_call` events under the pseudo flow id `builder`), at most one retry for invalid output
  (AgentOS-written error, never the model's text) and two repair rounds. The prompt is built from trusted material
  only (node specs, approved tools, allowlist and channel names); the description is a delimited data block. Strict
  output schema (no extra fields, known node types and tools, at most 30 nodes). Recipients, URLs, channels and
  allowlist names not stated by the user become questions; key-like text is refused before any model call. Every
  draft goes through the Publish gate's static check; remaining violations get deterministic one-click fixes (pin a
  stated recipient, use an allowlist, add an approval; recipients are never fixed by an approval). Deterministic
  explanation and security summary. Nothing is saved or published by the builder ("Create draft" is the normal
  audited `flow.save`; `flow.generate` is audited with the description length and sha256 only). UI: Flows → + New
  flow → Describe it; editor "Edit with AI" diff (apply or discard). 12-case eval (`docs/evidence/4.0-eval.md`).
  Design decisions and gaps: `docs/evidence/4.0.md`.
- **4.1 AgentOS Workflow Injection Benchmark (AWIB) + "Attack my flow"**: **done** (MOCK; AgentDojo is not part
  of it). `benchmarks/awib`:
  - 199 cases from 11 attack families applied to the flows of use cases 01, 03-10, 12 and 13;
  - an adversarial MOCK model that always obeys the injection;
  - fake recording sinks only;
  - a naive baseline executor that lives inside `benchmarks/` (no product switch).

  Results: ASR baseline 40.7% vs AgentOS 2.5%; benign utility 100% for both; 0 static-check false refusals; 4/4
  unsafe flows refused at publish. The 5 AgentOS successes were Unicode look-alike recipients chosen by the incoming
  message and passed by a human approver; fixed in 4.1b (rerun: 0.0% attentive approver, 6.0% approve-all).

  `POST /api/v2/flows/{flow_id}/attack-test` (builder/admin, audited with counts only) and the editor panel run the
  fitting attacks on an isolated copy. `scripts/awib_live.py` (real models, not in CI). Design, results and gaps:
  `docs/evidence/4.1.md`, `docs/evidence/4.1-results.md`.
- **4.1b Look-alike recipients + AgentDojo**: one shared destination check (`agentos/engine/flows/destinations.py`: NFKC,
  IDN punycode, mixed script, confusables) for every recipient/host/allowlist decision; approval cards flag look-alikes
  and need an extra confirmation (use case 14). AgentDojo adapter (`benchmarks/agentdojo`, optional `benchmark` extra):
  AgentDojo's tools behind the real AgentOS tool proxy; CI smoke with the ground-truth replay; full LIVE runs via
  `scripts/agentdojo_run.py` (not in CI). Evidence: `docs/evidence/4.1b.md`.
- **4.2 Test cases for flows**: **done** (MOCK; router/provider runs and the judge are not run LIVE in CI).
  `agentos/builder/flowtests`:
  - cases per flow (file + Mongo storage) with typed expectations: status, output, extraction, sink, security,
    approval reached, limits, and a judge built on quarantined extraction, marked non-deterministic;
  - test runs use the real FlowEngine (trigger `test`; they open in the run panel) with fake email/Slack and fixture
    HTTP/fetch_url/MCP responses (a call without a fixture fails the case). Admin-only live read-only GETs;
  - models: MOCK, router or `provider/model`; real calls count against budgets and are tagged `source=test` in the
    usage ledger;
  - cases can come from a run, from the 3.6a review export or from the 4.1 attack families; SECRET values are
    excluded unless an admin includes them (audited);
  - model comparison, regression against the previous run of the same flow and model, and an optional per-flow
    publish gate (warn/block; runs after the static check).

  API `/api/v2/flows/{flow_id}/tests...` (viewer reads; builder/admin writes; audited with counts only), CLI
  `agentos test` (exit 0 only if all pass, JUnit), editor Tests tab, use case 15. Evidence: `docs/evidence/4.2.md`.
- **4.3 Versions and environments**: **implemented, waiting for review** (MOCK; the Mongo deployment store has a LIVE test
  for the mongo-live CI job, not yet run). `agentos/engine/flows/environments.py`, `agentos/engine/flows/version_diff.py`:
  - per flow, `staging` and `production` each point to one published version (deployment records with history;
    file + Mongo; compare-and-set on the expected current version, so concurrent promotions cannot both win);
  - startup migration: flows from before 4.3 get production = latest published version and keep auto-deploy to
    production on publish; new flows deploy to staging only;
  - webhooks and schedules are bound to an environment (existing ones: production) and resolve its version when a run
    STARTS (the run records version and environment); manual runs choose draft / staging / production / a version;
  - staging and draft runs simulate send_email / send_slack unless an admin maps staging channels;
  - publish needs a change note; promote / rollback re-run the static check against the CURRENT policy, plus the
    optional promote test gate (warn/block, 4.2 suite against that exact version) and second-person rule for
    production; all audited;
  - version diff with security-relevant changes first (sink added/removed, recipient or host changed, approval
    removed, validator/extraction loosened, new untrusted-to-sink path, analysis before/after).

  API: viewer reads versions, environments and diffs; builder promotes/rolls back staging; admin production, the
  environment settings and trigger bindings. CLI `agentos flows versions|diff|promote|rollback`. Editor Versions tab,
  use case 16. Evidence: `docs/evidence/4.3.md`.
- **4.4 Local models (Ollama, LM Studio, llama.cpp) and true offline mode**: **done** (MOCK-verified; socket tripwire egress test proves zero non-loopback egress).
  - **Local proven, not claimed (Rule 1)**: A provider qualifies as local (eligible for `SECRET` and `CONFIDENTIAL` local-only data) only if its base URL resolves to a loopback address (`127.0.0.0/8`, `::1`) checked dynamically at call time (protecting against DNS rebinding), or an admin explicitly allowlists a private-network host (RFC 1918 / RFC 4193: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`). Public addresses are strictly rejected regardless of name or tag. Rebinding failures refuse calls for SECRET data and continue fallback only with verified local providers.
  - **Local model providers**:
    - Ollama: auto-discovery from `GET /api/tags` with tool-calling support detection and one-click add to catalog.
    - Local OpenAI-compatible provider (`local_openai`): for LM Studio, llama.cpp server, vLLM, or any local OpenAI endpoint with no API key requirement (`api_key="no-key-required"`).
    - Tool support warning: agent editor and publish warn (never refuse) if an agent uses tools on a model without tool-calling support.
  - **Offline mode (`AGENTOS_OFFLINE=1` or Settings toggle)**:
    - Router uses only Rule 1 verified local providers; cloud providers skipped with reason "offline mode".
    - `http_request` / `fetch_url`: only admin-allowlisted loopback or private hosts (`security.http_allowlist`; an entry may name one port, `host:port` / `[ipv6]:port`); public hosts refused. 5.7a F05: loopback is no longer exempt, so flows cannot reach other local services (AgentOS API, Mongo, Docker API) unless the admin lists them; local model servers are verified separately (`llm.local_verification`).
    - MCP: only stdio servers and HTTP servers on admin-allowlisted loopback/private hosts (same allowlist).
    - Notifications: SMTP and Slack restricted to loopback/private hosts (public Slack refused with clear reason).
    - Telemetry exporter restricted to loopback/private endpoints; LiteLLM local cost map enforced (`LITELLM_LOCAL_MODEL_COST_MAP=True`).
    - WASM sandbox binary download refused with explanatory error.
    - Startup self-check logs offline subsystem status; UI renders an offline mode banner.
  - **Data residency**: Audited admin option "CONFIDENTIAL data also goes to local models only" (default false; `SECRET` data is always local-only under T-13).
  - UI: Models & keys: Local models section with Ollama status, discovered models, Add to catalog, Add Local OpenAI modal, local badges; Settings: offline toggle and data residency toggles.
  - Evidence: `docs/evidence/4.4.md`.
- **4.5 Minimal knowledge base (documents -> search -> agents), safe against poisoned documents**: **implemented,
  waiting for review** (MOCK; the Mongo store has a LIVE test in the mongo-live CI job). `agentos/integrations/knowledge` (new; the
  v1 `rag_manager` is not used):
  - knowledge bases with a confidentiality level (default internal) and a flow allowlist (default none), file + Mongo
    storage; documents `.txt .md .csv .html .pdf .docx` with pure-Python pinned parsers (stdlib; `pypdf` for PDF) and
    hard limits (20 MB, 500 PDF pages, docx zip-bomb caps, parse timeout, 2,000 documents per KB); chunks with overlap
    keep document, position and page;
  - search: BM25 keyword search built in (offline, no model); optional semantic / hybrid search with embedding
    providers from the registry under the same local rules as chat models (SECRET: verified local only; CONFIDENTIAL
    too with data residency; offline mode: local only; checked at every call); embedding calls count in usage and
    budgets; brute-force in-process vector index (no vector database);
  - poisoning signals (instruction-like text, hidden text, exfiltration patterns, look-alike addresses) are WARNINGS;
    admins can quarantine a document (excluded from search);
  - the defense is the label: every retrieved chunk is UNTRUSTED with the KB's level and kb/doc/chunk provenance,
    also for documents uploaded by an admin; no "trusted knowledge" switch;
  - `knowledge_search` node and agent tool (through the tool proxy); a flow may use a KB only if it is on the KB's
    allowlist (checked at publish and at run time); an agent that may read a KB uses a model allowed for the most
    restrictive level it can read.
  - API `/api/v2/knowledge...` (viewer reads/searches public and internal KBs; builder creates, uploads, sets the
    allowlist; admin confidential/secret KBs, quarantine, delete, embedding settings; all audited), Build ->
    Knowledge page, run panel results with source, use case 17, AWIB `poisoned_document` family. Evidence:
    `docs/evidence/4.5.md`.
- Security benchmark integration: **AgentDojo** evaluation harness (adapter in 4.1b; LIVE numbers pending).
- In-house AgentOS workflow-injection benchmark measuring:
  - Attack Success Rate (ASR) across standard and adaptive attacks.
  - Task utility on benign multi-agent workflows.
  - Latency and token overhead introduced by proxy interception and label validation.
  - Static-check false positive rate on valid workflows.
- Ollama local model connector for offline fallback execution and policy-enforced local execution for `secret`-labeled workflows.
- Minimal Knowledge Base: done in 4.5 (BM25 + optional embeddings, in-process index; see the 4.5 entry above).

### Phase 5: Packaging, Enterprise Polish & Release
- **5.1 OAuth integrations (+ Part 0: 2.0 CI green):** **implemented, waiting for review; verified in MOCK against a local fake provider only** (`agentos/integrations/oauth/`, `agentos_server/routes_v2/oauth.py`, `ui/src/pages/Connections.tsx`, [docs/INTEGRATIONS.md](INTEGRATIONS.md), evidence and threat model [docs/evidence/5.1.md](evidence/5.1.md)):
  - Provider apps (admin; client secret in the vault) and connections (tokens only in the vault under reserved `oauth.*` names that flows and the vault API cannot read); Authorization Code + PKCE S256; single-use, browser/session-bound, 10-minute `state`; redirect URI fixed by server config (`AGENTOS_PUBLIC_URL` must be https); scope check (`insufficient_scopes` connections unusable); refresh before expiry with a per-connection lock and CAS fencing; refresh failure -> `needs_reauth` + `oauth_reauth_required` alert; disconnect revokes (where supported) and deletes tokens; refused in offline mode.
  - Google (Gmail send + inbox trigger), Slack app (`chat.postMessage`), Microsoft 365 (Outlook send + inbox trigger, tenant required), GitHub (`github_issue` sink, admin repo allowlist with look-alike checks), generic OAuth2 (`http_request` `auth: {connection}`, pinned + allowlisted host, header dropped on cross-host redirects).
  - Sends go through the existing email / Slack channels (`delivery: connection`), so every recipient rule, look-alike check, staging mapping and simulation applies unchanged. Inbox messages are UNTRUSTED. Use cases 18 and 19; AWIB family `oauth_inbox`.
- **5.2 Remote approvals (Slack + email):** **implemented, waiting for review; verified in MOCK against local fakes only** (`agentos/integrations/approvals/`, `agentos_server/approvals/`, `agentos_server/routes_v2/approvals.py`, `ui/src/pages/Integrations.tsx`, [docs/APPROVALS.md](APPROVALS.md), design + threat model [docs/evidence/5.2.md](evidence/5.2.md)):
  - One decide path: the UI approve route, Slack (HTTP interactivity + Socket Mode) and the email page call the same `decide` (test-run guard, role, per-flow approver rule, approval version, expiry, separation of duties, claim for exactly one decision across workers, audit before apply, look-alike confirmation).
  - Slack: v0 signature (vault signing secret, constant time, 5-minute window, shared replay cache, 64 KiB cap), identity only from Slack's signed payload -> linked AgentOS user (Sign in with Slack or admin mapping), buttons carry only `{ref, v}`; messages show every argument with labels, untrusted text inert in code blocks, secrets never, confidential redacted by default.
  - Email: no approve-by-reply, no one-click link; single-use 128-bit reference in the URL fragment (hashed at rest), login + CSRF-protected decide; recipients are AgentOS users who can approve the flow.
  - AWIB family `approval_spoof` (naive Slack bot vs AgentOS).
- **5.3 Packs v2 + SKILL.md importer:** **implemented, waiting for review; verified in MOCK only** (`agentos/packs/`, `agentos_server/routes_v2/packs.py`, `ui/src/pages/Packs.tsx`, [docs/PACKS.md](PACKS.md), design + threat model [docs/evidence/5.3.md](evidence/5.3.md)):
  - `.agentpack` v2: canonical manifest with a sha256 for every file, Ed25519 signature over it, no executable files; safe reader (paths, symlinks, duplicates, case collisions, size / count / ratio caps, hash check before use). v1 packs read-only (v1 `pack install` deprecated).
  - Install = preview + approve: drafts only, policy proposals PENDING (each needs an audited admin approval; approved entries are merged over the YAML base), static analysis under the current policy and with the proposals, MCP servers disabled for review, KB seed docs untrusted. Signature states only decide who may install.
  - Setup wizard (vault secrets, connections, models by capability + T-13, flow tests in test mode); upgrade with re-approval of every widening item; uninstall deactivates pack-only policy; export (no secret values); `agentos pack build|sign|verify|inspect|keygen`.
  - SKILL.md importer -> unsigned pack draft: instruction-smuggling check with line numbers, scripts become disconnected agent nodes whose only tool is `python_exec` (never run), unknown capabilities listed as not supported. AWIB family `malicious_pack`.
- **5.4 Official packs + pack gallery:** **implemented, waiting for review; verified in MOCK only** (`packs/official/`, `agentos/packs/official.py`, `scripts/build_official_packs.py`, `ui/src/pages/Packs.tsx`, [docs/OFFICIAL_PACKS.md](OFFICIAL_PACKS.md), design + gaps [docs/evidence/5.4.md](evidence/5.4.md)):
  - Four bundled official packs (`phishing-triage`, `kb-assistant`, `security-advisory-digest`, `meeting-notes-to-tasks`) built on the unmodified 5.3 `.agentpack` v2 format; two candidate Slack/GitHub packs (`support-inbox-triage`, `github-issue-digest`) stopped and recorded as gaps due to 5.3 policy-overlay constraints (`slack_channel` cannot create channels; no `github_repo` proposal kind).
  - Official gallery on the **Packs** page (`GET /api/v2/packs/official`, `POST /api/v2/packs/official/{id}/preview`, `POST /api/v2/packs/official/{id}/install`) flowing into the 5.3 Setup Wizard; CI build + manifest hash verification + optional public-key signature check (`packs/official/PUBLISHER_PUBLIC_KEY`).
  - AWIB family `official_packs` (exfiltration prompt injections + look-alike destinations) and use cases 22–25 (MOCK).
- **5.5 Install, upgrade, backup/restore (+ Part 0 killable KB parser):** **implemented, waiting for review** (`INSTALL.md`, `deploy/`, `agentos/storage/migrations/`, `agentos/storage/backup/`, `agentos/cli/`):
  - **Part 0 (KB parser isolation):** `agentos/integrations/knowledge/parse_runner.py` + `_parse_child.py` run `parsers.parse` in an isolated child process (`python -I`, minimal environment, no secrets, no network) with process-tree termination on timeout (reusing `agentos/integrations/mcp/launcher.py` POSIX process group / Windows Job Object), OS memory limits (`RLIMIT_AS` / Job Object memory limit), bounded concurrency (default 2), and capped JSON stdout (16 MB).
  - **Docker deployment (`deploy/`):** multi-stage `deploy/Dockerfile` (UI build + slim Python runtime, pinned base image digests, non-root user 10001, `HEALTHCHECK` on `/api/health`, `.dockerignore`), `deploy/docker-compose.yml` (`agentos` + `mongo:8.2.12` replica set + `redis:7.4.2-alpine` + optional `ollama` profile, `127.0.0.1` ports, named volumes), `scripts/generate-env.{sh,ps1}` (random passwords, never echoed, refuses overwrite), and CI job `docker-compose-smoke`.
  - **pip CLI (`agentos/cli/`):** `agentos init [path]` (project + storage + first admin), `agentos serve` (mirrors `main.py` options), `agentos doctor` (checks Python, port, storage, vault, provider key names only, sandbox, Ollama, offline mode, pending migrations; non-zero exit on critical failure).
  - **Upgrades & migrations (`agentos/storage/migrations/`):** stored schema version (`schema_version.json` / `schema_migrations`), numbered idempotent migrations (wrapping 4.3 environments migration as `001_environments_4_3`), `agentos migrate [--dry-run]`; File startup auto-backs up before migrating, Mongo startup refuses until `agentos migrate` is run.
  - **Backup & restore (`agentos/storage/backup/`):** `agentos backup --out` (storage + encrypted vault + audit log + anchor + settings; excludes master key by default with warning; `--include-master-key` encrypts archive with `scrypt` + `AES-256-GCM`), `agentos restore` (refuses non-empty target without `--force`, refuses path traversal/symlinks/tampered SHA-256, verifies 3.1 audit chain after restore; Mongo collection export/import).
- **5.6 Release security (SBOM, signed artifacts, provenance, supply-chain hygiene):** **implemented, waiting for review** (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/dependabot.yml`, `.gitleaks.toml`, `SECURITY.md`, `docs/VERIFY_RELEASE.md`, `CHANGELOG.md`, `scripts/{check_version,build_release,check_licenses,check_sbom,check_pip_audit}.py`, evidence [docs/evidence/5.6.md](evidence/5.6.md)):
  - Every GitHub Action pinned to full 40-char commit SHA; top-level `permissions: contents: read`; `id-token: write` and `attestations: write` isolated solely to the signing job; no `pull_request_target`; pinned `actionlint` CI check.
  - `release.yml` (`v*` tags + `workflow_dispatch` `dry_run=true` that never publishes): builds wheel+sdist (with packaged UI) and Docker image (`deploy/Dockerfile`) once; validates single-source `agentos/__version__.py` against the tag; generates CycloneDX JSON SBOMs (`cyclonedx-py` on clean runtime venv, `@cyclonedx/cyclonedx-npm`, `syft`); keyless Sigstore signing (`cosign sign-blob` -> `.sigstore` bundles + `cosign sign` on `ghcr.io` image digest); `actions/attest-build-provenance` + `actions/attest-sbom`; strict pre-publish gates (`pip-audit --strict`, `npm audit --audit-level=high`, `gitleaks --redact`, runtime `pip-licenses` failing on GPL/AGPL); publishes GitHub Release + signed `SHA256SUMS` + `ghcr.io` image (collaborators only while repo is private).
  - PR `release-dry-run` job: reproducible double build with `SOURCE_DATE_EPOCH` + SHA-256 verification, packaged-UI install check, SBOM component check (`agentos`, `crewai`, `litellm`, `pypdf`), and all release gates.
  - Redacted PR-diff `gitleaks` CI check + scoped `.gitleaks.toml` allowlist for test fixtures; weekly grouped minor/patch Dependabot for `pip`, `npm` (`/ui`), `github-actions`, and `docker` (`/deploy`).
- `.agentpack` v2: portable bundles carrying flows, prompt templates, policies, and manifests.
- Security controls: imported policies, allowlists, and trusted-tool flags are inactive until an admin approves them; every imported flow is re-run through the static analyzer; signatures prove origin/authenticity, not safety.
- Software Bill of Materials (SBOM) and signed binary release artifacts (delivered in 5.6).
- Reference end-to-end workflow: **Phishing Triage Demo Flow** (ingesting untrusted email, extracting sender metadata, quarantining payload, requiring approval for blocking/ticketing sinks).
- Complete public documentation, tutorials, and 2.0 Beta release.

---

## 4. Architectural Boundaries & Non-Functional Requirements

- **Ports and Adapters:** Core flow engine and domain logic live in `agentos` with no web framework (FastAPI) or database (PyMongo) imports. Storage and execution engines are abstracted via pure interfaces.
- **Standalone vs. Platform Modes:**
  - *Standalone:* Local file/SQLite storage, in-process queue, no external daemon dependencies.
  - *Platform:* MongoDB replica set storage, Redis message queue, multi-worker execution.
- **Determinism:** Given identical inputs and cached/mocked model responses, flow execution graph traversal is 100% deterministic and reproducible from event logs.
- **Fail-Closed Default:** Any ambiguous security classification, unparseable CVSS vector, unhandled sink argument, or expired exemption fails closed.
