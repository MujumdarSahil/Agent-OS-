# Security Policy

## Supported Versions

| Version / Branch | Security Support Status | Notes |
| --- | --- | --- |
| `2.0.x` (`2.0.0a1`+) | **Supported** | Active AgentOS 2.0 flow engine, IFC label enforcement, vault, sandbox, and UI release track. |
| `1.x` (`main`) | **Security fixes only** | Legacy v1 API maintenance; migrate to 2.0 for full IFC, RBAC, and sandbox protections. |
| `< 1.0` | **Unsupported** | Upgrade to `2.0.x`. |

## Reporting a Vulnerability

**Do not open a public GitHub issue or pull request for undisclosed security vulnerabilities.**

Please report security issues privately using **GitHub Private Vulnerability Reporting**:

1. Navigate to **Security -> Advisories -> Report a vulnerability** on this repository:
   `https://github.com/MujumdarSahil/Agent-OS-/security/advisories/new`
2. Include:
   - Affected AgentOS version (`agentos --version`), commit SHA, or Docker image digest.
   - Mode & configuration (Standalone vs. Platform MongoDB/Redis, sandbox backend `docker`/`wasm`).
   - Minimal reproduction steps or proof-of-concept flow/request.
   - Observed impact and which security invariant is violated.

## Response Timelines

| Stage | Target SLA |
| --- | --- |
| Initial acknowledgment | Within **48 hours** |
| Triage & severity assessment | Within **5 business days** |
| Status updates | At least every **7 days** while open |
| Remediation target (Critical / High) | **7 days** (Critical) / **14 days** (High) |
| Remediation target (Medium / Low) | **30 days** (Medium) / next scheduled release (Low) |

Coordinated public disclosure happens only after a fix and signed release are published (or an agreed disclosure window elapses).

## Scope

### In Scope (Core Security Invariants)

Reports demonstrating a bypass or violation of any AgentOS security guarantee are in scope:

1. **Approval bypass:** Executing a sink node or tool action that requires human approval without a valid, authorized, untampered approval decision (including UI rubber-stamp spoofing or forged remote approval payloads).
2. **IFC label laundering / declassification bypass:** Upgrading `untrusted` data to `trusted` without an authorized declassification node (`approval`, constrained `validator`, or `quarantined_extraction`), bypassing per-argument sink rules (such as recipient allowlists or look-alike destination checks), or leaking `secret`-labeled data to external sinks or non-local LLM endpoints.
3. **Sandbox escape:** Breaking out of the Docker or CPython WASI (`wasmtime`) code-execution sandbox (`python_exec`, `shell_exec`, workspace file tools), or escaping the isolated knowledge-base parser subprocess (`parse_runner`).
4. **Secret disclosure:** Exposing vault master keys, vault plaintext secrets, OAuth client secrets/tokens, API tokens, or credentials via REST APIs, audit logs, OpenTelemetry attributes, flow test exports, backup archives, or error messages.
5. **Auth / RBAC / CSRF / SSRF / Offline bypass:** Bypassing login/session/API-token authentication, role-capability checks (`permissions_table`), CSRF Origin/header validation, trusted-proxy IP checks, SSRF protections, or `AGENTOS_OFFLINE=1` egress enforcement.
6. **Release & supply-chain integrity:** Compromises in release artifact signing, SBOM provenance, or dependency audit gates.

### Out of Scope

- Findings that require `AGENTOS_MOCK_LLM=1` (mock test mode) or `--dev` unauthenticated local mode to reproduce.
- Vulnerabilities solely inside external third-party LLM providers or user-supplied local models unrelated to AgentOS mediation/labels.
- Denial of service against a single-user local development process without authentication bypass or resource-limit failure.
- Social engineering, phishing of maintainers, or automated scanner noise without a reproducible exploit path.

## Safe Harbor

We support good-faith security research. If you act in good faith and follow this policy:

- Access only your own test instances or synthetic test data — do not access, modify, or exfiltrate other users' data or production systems.
- Avoid service degradation or destructive testing against shared infrastructure.
- Give maintainers reasonable time to investigate and release a fix before disclosing details publicly.

Maintainers will not initiate legal action or pursue law enforcement referrals against researchers conducting good-faith vulnerability discovery and responsible disclosure within this scope.
