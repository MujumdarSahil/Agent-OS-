# fix/2.0-ci-green: make every 2.0 CI job green without weakening a check

Branch `fix/2.0-ci-green`, off `2.0` at b63aaac (merge of PR #100). No PR opened (owner opens/merges).
Test labels: all local pytest results below are **MOCK** (mock LLM, no Docker, no Mongo). helm-kind is **LIVE**
(kind) in CI only.

## (a) What changed

| Commit | Files | Change |
|---|---|---|
| 5958346 | `agentos_server/bootstrap.py`, `tests/unit/agentos/test_migrations_5_5.py` | Product fix: pending-migration refusals (Mongo, worker) are decided before the keyring load / KMS unwrap. Test kept strict. |
| 9351973 | `tests/integration/server/test_nl_builder_api_4_0.py` | Test fix: budget test patches the workspace-scoped usage instance. |
| 6b2806e | `examples/usecases/33-kms/run.py` | `WRONG_KEY` renamed `WRONG_KMS_ARN` (a key ARN, not a secret). Sweep unchanged. |
| 54e75b0 | `deploy/security/audit-exemptions.json` | 4 owner-approved orjson exemptions, 30 days. |
| 2874811 | `INSTALL.md` | Kubernetes reference named instead of linked (file is included by the docs site). |
| 36b0533 | `.github/workflows/ci.yml` | SC2155: declare and export `SMOKE_API_TOKEN` separately (the only occurrence). |
| 493f164 | `deploy/helm/ci/kind_smoke.py` | Wait for the deployments KEDA 2.21.1 creates + the external metrics APIService. |

### 1a. Migration check vs key manager: REAL order change (6.6a), product fixed

- Before 6.6a (e936e6d, PR #94) the lifespan ran the migration check with no keyring step before it.
- 6.6a (da09090, PR #95) added, before the migration check: `KeyManager.load()` (reads the `keyring` collection)
  and, in KMS mode, `KeyManager.check()` (asks the KMS to unwrap `_system` and every workspace data key).
- The failing test's `_FakeDB` had no `keyring` attribute (real PyMongo returns a lazy collection, so that part
  was a stale double), but the underlying order change was real.
- Fix: `open_storage` now computes the migration plan and raises both refusals (worker with pending
  migrations; Mongo with pending migrations) before the keyring block. Fresh-install stamping and file-store
  `run_migrations` stay after the keyring (migration 005 re-encrypts the default vault with derived keys).
- Test: `_FakeDB.keyring` raises `AssertionError` on any use, and `KeyManager.load`/`check` are spied;
  the test asserts no key access happened before the `PendingMigrationsError`.
  Run against the old `bootstrap.py` (MOCK), the strict test fails with
  `AssertionError: keyring.find used before the pending-migration refusal`; with the fix the file passes (4 passed).
- **Known gap (owner decision 2026-12-13: record, do not fix here):** in local key mode `create_app` still
  loads, and on first start creates, the local `master.key` before the lifespan's migration check
  (`MasterKey.load(create=True)`, present before 6.6a too). The sync wiring (file-vault verification) needs it.
  Follow-up: defer local key creation until after the migration check.

### 1b. Builder budget: enforced; stale test double

`app.state.usage` is a `WorkspaceScoped` proxy since 6.5 (58c1af9, PR #92, the first commit where python-ci went
red). `monkeypatch.setattr(proxy, "price", ...)` failed before any request. The route
(`agentos_server/routes_v2/builder.py:105-134`) uses the proxy: `get_settings`, `RunGuard` and `price` resolve the
request's workspace on every call. The test now patches `usage.for_workspace("default")`; the request reaches
that instance only through the proxy and gets 429 with "budget" and `model_calls == 1`. Control: the same
description without a budget returns 200 (`test_nl_builder_api_4_0.py:69`). File result (MOCK): 7 passed.

### 1c. Secret sweep

Chose the rename (`WRONG_KMS_ARN`) over changing `SECRETISH`: the sweep is untouched, so it is not weakened.
`TOKEN` in use case 33 still matches and is still checked.

### 2. pip-audit

- orjson: **no fixed version exists.** OSV: PYSEC-2026-4403 introduced 2.0.10, last_affected 3.13.0;
  4404: 3.12.0, 3.13.0; 4405: 3.5.0 to 3.13.0; 4406: 3.8.4 to 3.8.9 and 3.10.6 to 3.13.0. 3.13.0 is the latest
  release (2026-10-07). orjson is required by langsmith, langgraph-sdk and chromadb; AgentOS does not import it.
  Owner approved exemptions on 2026-12-13:

  | ID | Package | Added | Expires | Reason (short) |
  |---|---|---|---|---|
  | PYSEC-2026-4403 | orjson | 2026-12-13 | 2027-01-12 | transitive, no fixed version, not imported |
  | PYSEC-2026-4404 | orjson | 2026-12-13 | 2027-01-12 | same |
  | PYSEC-2026-4405 | orjson | 2026-12-13 | 2027-01-12 | same |
  | PYSEC-2026-4406 | orjson | 2026-12-13 | 2027-01-12 | same |

- chromadb exemptions (unchanged, no expiry extended). No fixed chromadb exists: all four advisories list
  last_affected 1.5.9, the latest release.

  | ID | Severity | Added | Expires | Reason |
  |---|---|---|---|---|
  | PYSEC-2026-311 | CRITICAL | 2026-11-13 | 2027-02-11 | transitive via crewai (chromadb~=1.5.9), no fix; not imported; CrewAI memory/knowledge_sources disabled in agent nodes; affects Chroma HTTP server collections endpoint only |
  | PYSEC-2026-3814 | CRITICAL | 2026-11-13 | 2027-02-11 | same; HTTP server collection update endpoint only |
  | PYSEC-2026-3815 | HIGH | 2026-11-13 | 2027-02-11 | same; multi-tenant Chroma server authorization only |
  | PYSEC-2026-3813 | HIGH | 2026-11-13 | 2027-02-11 | same; Chroma HTTP server only |

- Follow-up (not done here): crewai 1.15.52 makes chromadb an optional extra (we pin 1.15.41), and newer
  langsmith / langgraph-sdk depend on `meteorjson` (Trail of Bits) instead of orjson (seen in
  `paper/artifact/requirements.lock`). Upgrading those could remove both chromadb and orjson from the tree and
  retire all 8 exemptions.

### 5. helm-kind

KEDA was already pinned (2.21.1 release manifest). That manifest creates `keda-operator`,
`keda-metrics-apiserver`, `keda-admission` (read from the manifest); the smoke test waited for
`keda-operator-metrics-apiserver`, which 2.21.x does not create. The smoke test still: builds and installs
AgentOS, runs use case 07 in MOCK, scales workers 1 -> 3 -> 1 checking no lost run, no node/sink executed twice
and gap-free event sequences; a cluster that does not start raises `SystemExit`, recorded as FAIL (exit 1).

## (b) Commands and output (raw files in `docs/evidence/raw/`)

| Check | Raw file | Result |
|---|---|---|
| Core pytest, CI command without `--cov` (MOCK, no Docker/Mongo) | `ci-green-pytest-core.txt` | `2333 passed, 95 skipped, 3 xfailed` in 31m28s, exit 0 |
| ruff (`agentos agentos_server` + changed files) | `ci-green-ruff.txt` | `All checks passed!` exit 0 |
| import-linter | `ci-green-lint-imports.txt` | `Contracts: 3 kept, 0 broken.` exit 0 |
| mkdocs build --strict | `ci-green-mkdocs.txt` | `Documentation built`, exit 0 (before: 1 warning, aborted) |
| `scripts/check_pip_audit.py --strict --requirements requirements.txt` | `ci-green-pip-audit.txt` | `[OK] Audit gate PASSED.` (8 findings, all EXEMPT) |
| actionlint | not run locally (not installed; download not approved) | CI only |
| helm-kind | not run locally (kind, helm not installed) | CI only |

## (c) Tests

No tests added or removed; no skip, xfail or ignore added. Two tests changed (1a stricter, 1b fixed double).
The 3 xfailed and 95 skipped are pre-existing (no marker changed on this branch); the skips include the
LIVE Mongo/Redis/Docker/wasm tests, skipped locally because Docker was not running. The CLAUDE.md baseline
(280/17) covers a smaller suite set, so it is not directly comparable to this full run.

## (d) Known gaps

- Local `master.key` load/create in `create_app` before the migration check (see 1a, owner: record).
- actionlint and helm-kind verified only by CI.
- Exemptions expire 2027-01-12 (orjson) and 2027-02-11 (chromadb).

## (e) Why CI went unnoticed (item 6)

Failing jobs per push run on `2.0` (public Actions API; job logs need auth):

| Date | Commit | PR | Failing jobs |
|---|---|---|---|
| 12-04 | c7c8906 | #83 | none (all green) |
| 12-05 | 2d35240 | #84 | gitleaks |
| 12-05 | 45a7c6b | #85 | gitleaks |
| 12-05 | bb7e8a1 | #87 | gitleaks, ui-e2e |
| 12-09 | bab4bce | #88 | docker-compose-smoke, gitleaks, ui-e2e |
| 12-09 | 50b3a42 | #89 | docker-compose-smoke |
| 12-10 | 58c1af9 | #92 | docker-compose-smoke, python-ci |
| 12-10 | 69eabf4 | #93 | docker-compose-smoke, python-ci |
| 12-11 | e936e6d | #94 | docker-compose-smoke, docs, gitleaks, python-ci, release-dry-run |
| 12-11 | da09090 | #95 | docker-compose-smoke, docs, gitleaks, python-ci, release-dry-run |
| 12-12 | 1bd217c | #96 | docker-compose-smoke, docs, helm-kind, python-ci, release-dry-run |
| 12-12 | f504fbd | #97 | docker-compose-smoke, docs, helm-kind, python-ci, release-dry-run |
| 12-12 | 84e36a2 | #98 | docker-compose-smoke, docs, gitleaks, helm-kind, python-ci, release-dry-run |
| 12-12 | 18ca1c6 | #99 | actionlint, docs, gitleaks, helm-kind, python-ci, release-dry-run |
| 12-13 | b63aaac | #100 | actionlint, docs, helm-kind, python-ci, release-dry-run |

First red per job still red at b63aaac: python-ci 58c1af9 (#92), docs and release-dry-run e936e6d (#94;
release-dry-run because the orjson advisories were published 12-08..12-10), helm-kind 1bd217c (#96),
actionlint 18ca1c6 (#99). Recovered before b63aaac: gitleaks (green at #100), ui-e2e (#89),
docker-compose-smoke (#99). The PR #100 `pull_request` run also had gitleaks and ui-e2e red; the push run did not.

Why unnoticed: 12 PRs were merged into `2.0` while its push CI was red, so red checks did not block merges
(branch protection / required checks could not be read without auth; inferred from the merges, not verified).
Each sub-milestone report quoted the jobs its own work touched. Also, CI does not run on feature-branch pushes
(`on.push.branches` is main/framework/2.0; feature branches need `workflow_dispatch`).

## (f) PR / CI

No PR (owner opens it). CI on `fix/2.0-ci-green`: not yet run. Pushes to this branch do not trigger
`CI Build & Lint`; it needs a `workflow_dispatch` on the branch (pending, see chat).
