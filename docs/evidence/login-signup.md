# Evidence: sign-up with admin approval, and optional admin MFA (2026-12-29)

Branch `feat/login-signup-optional-mfa` (off `2.0` at `2b3b0d4`). Owner request: "login and signup style; admin login
only for me; other users create a login; admin controls their permissions"; no mandatory authenticator for now.

## Why

Reproduced on a clean machine with the published beta (`pip install --pre agentos-secure`, `agentos init`,
`agentos serve`): the server starts and the password is accepted, but every admin is then sent to a mandatory
authenticator-app enrolment (6.4 decision D2) with a 32-character key and no QR code. README and quickstart did not
mention it, so first-time users were stuck at sign-in.

## (a) What changed

| File | Change |
| --- | --- |
| `agentos/security/access/service.py` | Access policy (`allow_signup`, `require_admin_mfa`, `AGENTOS_REQUIRE_ADMIN_MFA` forces MFA on); pending sign-up accounts (disabled, no membership); approve with role; reject (deletes the request and frees the username); a pending account cannot be enabled with the edit route; the membership migration skips pending accounts |
| `agentos/security/access/ratelimit.py` | `SignupLimiter`: 5 sign-ups per IP per sliding hour, bounded table |
| `agentos_server/routes_v2/access.py` | `POST /auth/signup`, `POST /users/{id}/approve`, `POST /users/{id}/reject`, `GET/PUT /access/policy`; `mfa_required_for` follows the policy (break-glass always MFA); `/auth/status` returns `signup`; strict request bodies (`extra=forbid`, no type coercion) |
| `agentos_server/permissions_table.py` | signup `public`; approve, reject, policy `instance_admin` |
| `agentos_server/bootstrap.py` | wires the sign-up limiter |
| `ui/src/components/AuthGate.tsx`, `ui/src/api/auth.ts`, `ui/src/pages/AccessSettings.tsx` | "Create an account" page (only when sign-up is on), "Sign-up and sign-in" settings card, "Waiting for approval" list with Approve (role) / Reject |
| `tests/integration/server/test_signup_policy.py` (new, 19 tests) | both MFA modes, sign-up off by default, no access while pending, no self-chosen role or email, approve, reject, admin-only, validation, rate limit, cap |
| `tests/integration/server/test_sso_api_6_4.py` | covers the mandatory mode: sets `AGENTOS_REQUIRE_ADMIN_MFA=1` |
| `tests/unit/agentos/test_restructure_1_1b.py` | route table: the 5 new routes |
| `ui/e2e/builder-signup.spec.ts` (new) | Playwright, real backend: admin signs in with a password only, sign-up, pending refused, approve as builder, sign in with that role |
| `examples/usecases/39-sign-up-approval/` + `tests/e2e/test_usecase_39.py` (new) | benign and attack inputs, MOCK |
| `.github/workflows/ci.yml` (docker-compose-smoke), `deploy/helm/ci/kind_smoke.py` | the admin login smoke checks expected the 6.4 mandatory MFA step; they now check the new default (the password gives an admin session; no cookie, no access). The mandatory mode stays covered by `test_sso_api_6_4.py` |
| docs | new `docs/how-to/users-and-sign-up.md`; README, quickstart, INSTALL, server mode, enterprise sign-in, feature status, docs index, CHANGELOG; `docs/KNOWN_LIMITATIONS.md` A1; regenerated `docs/reference/rest-api.md` |

Security decisions made while building it:

- A sign-up cannot set an **email**: a user's email is where approval links are sent (5.2), so only an admin sets it.
- A sign-up cannot set a **role**; every request starts with no access and the approving admin picks the role.
- A pending account with the right password learns it is pending; with a wrong password it gets the generic login
  error. Both cost one scrypt, like any other login attempt.
- `PUT /access/policy` refuses `"yes"` for `true` (strict booleans).

## (b) Commands and raw output

- Targeted suites and use case 39: `docs/evidence/raw/login-signup-tests.txt` (166 passed; use case 39 PASS).
- Full local runs on this branch (Linux, Python 3.11, MOCK):
  - `pytest tests/integration/server`: 451 passed, 6 skipped.
  - `pytest tests/e2e`: 71 passed, 1 skipped.
  - `pytest tests/unit tests/security`: 1928 passed, 108 skipped, 3 xfailed, **1 failed**:
    `tests/unit/test_llm_network_guard_f3.py::test_guard_fails_a_test_that_contacts_a_provider`. It fails the same way
    on unchanged `2.0` in this sandbox (the sandbox proxy answers the provider host with HTTP 403); unrelated to this
    change. CI is the reference.
  - `ruff check`, `lint-imports` (3 kept, 0 broken), `npm run lint`, `tsc -b`, `npm run build`: clean.
  - `mkdocs build --strict`, `scripts/check_doc_links.py`, `scripts/gen_docs_reference.py --check`: clean.
- Playwright (`ui/e2e/builder-signup.spec.ts`, real uvicorn backend, MOCK): 1 passed.
- Manual browser run against `agentos serve` from source: screenshots `docs/evidence/raw/login-signup-ui-1.png`
  (Create an account; pending sign-in refused) and `docs/evidence/raw/login-signup-ui-2.png` (policy card, waiting list).

## (c) Tests vs baseline

| Suite | Label | Result |
| --- | --- | --- |
| `test_signup_policy.py` (new) | MOCK | 19 passed |
| use case 39 (new) | MOCK | PASS (18 checks) |
| `builder-signup.spec.ts` (new) | MOCK | 1 passed |
| `test_sso_api_6_4.py`, `tests/unit/agentos/sso` | MOCK | all passed (mandatory-MFA mode via env) |
| `tests/integration/server` | MOCK | 451 passed, 6 skipped |
| `tests/e2e` | MOCK | 71 passed, 1 skipped |

No skip was added. No security check or CI gate was weakened in CI; the product default for admin MFA changed by owner
decision and is listed as A1 with reason, mitigation and review date.

## (d) Known gaps

- Admin MFA is optional by default (A1), review before 2.0.0 final.
- MFA enrolment still shows the key as text (no QR code yet).
- No CLI to reset a solo admin's MFA; with MFA optional this only matters once it is required.
- The sign-up rate limit is per process, in memory (like the login limit).
- Not tested on Windows by me; the owner tests both install ways on Windows.

## (e) Reproduce

```powershell
$env:AGENTOS_MOCK_LLM = "1"
.\venv\Scripts\python.exe examples\usecases\39-sign-up-approval\run.py
```

In the UI: sign in as the admin (username + password), **Settings → Sign-up and sign-in → Allow people to request an
account**, open the sign-in page in a private window, **Create an account**, then **Settings → Users → Waiting for
approval → Approve**.

## (f) PR and CI

CI on `f6b7cd1` (workflow_dispatch run 52533517401): **all 14 jobs passed** (python-ci, frontend-ci, docs,
wheel-install, gitleaks, ui-e2e, docker-compose-smoke, helm-kind, mongo-live, redis-live, sandbox-docker,
agentdojo-smoke, release-dry-run, actionlint). The previous run (52530827153) failed docker-compose-smoke and
helm-kind because both expected the mandatory admin MFA step; fixed in `f6b7cd1`.
PR link: added when the owner opens the PR.
