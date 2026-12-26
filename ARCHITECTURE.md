# AgentOS repository map

One page: what lives where and which way imports may point. Component architecture (flow engine, labels,
tool proxy): [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Security invariants: [docs/SPEC_2.0.md](docs/SPEC_2.0.md).
Layout introduced in 2.0-R ([docs/evidence/2.0-R.md](docs/evidence/2.0-R.md)); old import paths still work
(they warn) through `agentos/_compat.py`.

## Map

| Path | What lives there |
|---|---|
| `agentos/engine/` | flow engine (`flows/`: engine, node specs, security labels, provenance, tool proxy, static analyzer, policy), `queue/` (in-process / Redis), `triggers/` (scheduler, webhooks) |
| `agentos/security/` | vault + KMS, PII detection/redaction, access (users, roles, SSO, tokens), sandbox, workspaces, red team, real-home guard, offline mode |
| `agentos/storage/` | storage ports + File/Mongo adapters, migrations, backup/restore, company rules store, SQLiteCheckpointStore, project config models + loader, data locations, system settings |
| `agentos/integrations/` | LLM client/router/provider registry, MCP catalog/manager, OAuth, notify (SMTP/Slack), remote approvals, knowledge bases |
| `agentos/governance/` | GovernanceEngine, admin config, audit log, usage/budgets, review queue, compliance, telemetry |
| `agentos/builder/` | natural-language flow builder, flow tests, onboarding |
| `agentos/packs/` | .agentpack v2, v1 packaging + signer, project templates |
| `agentos/cli/` | `agentos` CLI and process start-up (logging, .env, server mode, worker env) |
| `agentos/legacy/` | v1 code (Agent, Squad, Planner, TaskRouter, UMBAdapter, federation, registries, v1 agents/demos). Kept working; no new features |
| `agentos/_compat.py`, `agentos/core/`, `agentos/server/` | compatibility only: old import paths -> new modules |
| `agentos_server/` | FastAPI app: `/api/*` (v1) in `routes/`, `/api/v2/*` in `routes_v2/`, worker, auth |
| `apps/swe/` | AgentOS SWE (`agentos_swe`), its docs and changelog |
| `ui/` | React UI (+ Playwright `ui/e2e`) |
| `tests/` | `unit/`, `integration/` (in-process API), `security/` (audit findings, AWIB), `e2e/` (use cases), `live/`, `apps/swe/` |
| `examples/` | use cases `usecases/NN-*` (run in CI, MOCK), demo project, plugin and MCP demos |
| `packs/`, `benchmarks/`, `paper/` | official pack sources; AWIB + AgentDojo benchmarks; paper artifact |
| `deploy/` | Dockerfile, compose, Helm, `docker/` (Mongo/Redis dev services), `security/audit-exemptions.json` |
| `scripts/`, `docs/` | CI/release helpers; mkdocs site, evidence reports, ADRs |

## Layering rules (import-linter: `lint-imports` in CI, config in `pyproject.toml`)

1. `agentos.engine` does not import `agentos.integrations`, `agentos_server`, `agentos.legacy` or `agentos_swe`.
2. Nothing outside `agentos.legacy` imports `agentos.legacy` (v1 code stays a leaf).
3. `agentos` does not import `agentos_server` (the server depends on the core, never the reverse).

Imports that existed before 2.0-R and break rules 1-2 are listed one by one in `pyproject.toml` with an ID
(`R-C1-nn`, `R-C2-nn`); follow-up work (engine ports, v1 surface adapters) removes them. Any new violation fails
CI. Code in this repository imports only the new paths (`tests/unit/test_no_old_imports_2_0r.py`).

Kept from earlier milestones: `agentos` has no FastAPI or Mongo imports outside `agentos/storage/mongo/`
(checked with `git grep` at 2.0-R); heavy dependencies (torch, chromadb, faiss, psycopg) are optional extras.
