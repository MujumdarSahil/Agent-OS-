# Security model

## What AgentOS protects

**Workflow-level information-flow control.** Every value carries a label (integrity, confidentiality, provenance).
Steps that send, write, delete or run code declare rules for their arguments. AgentOS checks those rules on the
whole flow graph when you publish, and again on the real values at run time. See [Concepts](../concepts/index.md).

## Threat model summary

| | |
| --- | --- |
| **Attacker controls** | Content: email text, webhook bodies, web pages, HTTP responses, documents, tool and MCP outputs, pack contents. |
| **Attacker does not control** | The model provider (assumed not malicious), the AgentOS server and host, admin accounts. |
| **Goal we prevent** | Untrusted content choosing a recipient, URL, repository, channel or destructive action; `secret` data reaching an external sink. |
| **Goal we do not prevent** | A fooled model choosing *among allowed options* (for example a wrong category), or writing misleading text that a human then acts on. |

Full threat model with every threat ID: [Threat model](../THREAT_MODEL.md).

## Defenses, layer by layer

| Layer | What it does |
| --- | --- |
| Labels + join rule | Model output is exactly as trusted as what the model read. |
| Static check at publish | Refuses a flow with any untrusted-to-sink path; runs again on promote and rollback. |
| Runtime monitor + tool proxy | Every agent / CrewAI tool call goes through an AgentOS proxy that checks real labels. |
| Declassification | Only `approval`, `validator` and `quarantined_extraction`, and validators upgrade only constrained types. |
| Approvals | A person releases one exact call; look-alike recipients need extra confirmation. |
| Admin-only policy | Allowlists, declassification policy and trusted-tool flags are admin-only and audited. |
| Network guard | HTTP and MCP calls refuse private and metadata addresses (outside offline mode), re-check redirects, and cap size and time. |
| Sandbox | Agent code runs only in a sandbox (Docker or WASI) with no network, no host files, no secrets. |
| Vault | AES-256-GCM envelope encryption; the API never returns plaintext secrets. |
| Users and sessions | Roles on every route, HttpOnly session cookie + CSRF header, rate-limited login, revocable API tokens. |
| Audit log | Tamper-evident hash chain; an admin action that cannot be audited is not applied. |
| Supply chain | Pinned CI actions, signed releases with SBOM and provenance ([Verify a release](../VERIFY_RELEASE.md)). |

## Measured results

Attack success rates from the AgentOS injection benchmark (AWIB) and AgentDojo are in the
[README](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/README.md#results), with the method linked there. All
numbers are **MOCK** runs (an adversarial scripted model that always obeys the injection); no LIVE-model numbers are
published yet.

## What is not covered

Accepted, unfixed findings from the 5.7a pre-release audit are listed with severity, reason and mitigation in
[Known limitations](../KNOWN_LIMITATIONS.md). Report a vulnerability privately as described in
[SECURITY.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/SECURITY.md).
