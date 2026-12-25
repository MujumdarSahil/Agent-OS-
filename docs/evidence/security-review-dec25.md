# Evidence: security review fixes (2.0 review, 2026-12-25), F1-F4

Branch `fix/security-review-dec25`, cut from `2.0` at `a579eca`. No pull request was opened (owner instruction).
Test runs below used the code at `8ea62e6`; only evidence files were added after it.

## (a) What changed

| Finding | Fix | Main files |
| :--- | :--- | :--- |
| F1 high | Names AgentOS uses itself (`slack_approvals.*`, `oauth.*`, `sso.*`, `scim.*`, `kms.*`, `notify.*`, `smtp.*`, `pii.*`, `wh_key_*`, `pack.*`, every provider key name) are refused at pack load, preview, install and setup, as are pack flows that read an undeclared secret. Setup stores `pack.<id>.<NAME>` and flows read that name. A builder can only create; replacing needs an admin (409 "already set"). Installed packs are migrated at server start by copying; old entries are never changed or deleted. | `agentos/security/reserved_secrets.py`, `agentos/packs/{manifest,service,analysis,store}.py`, `agentos_server/workspace_wiring.py` |
| F2 medium | Provider keys are read from the calling workspace's vault and passed with each call (engine, builder, v1 `LLMClient`, embeddings, connection tests). Nothing is exported to the process environment. No key: "no provider key configured for this workspace", and no call is made. Sharing is off by default, instance admin only, audited, with a Settings toggle. Provider cooldowns are per workspace. | `agentos/integrations/llm/{provider_keys,router_llm,router_factory,provider_registry}.py`, `knowledge/embeddings.py`, `agentos_server/{bootstrap,worker,workspace_wiring,run_manager}.py`, `routes_v2/{vault,system,providers,builder}.py`, `ui/src/pages/Settings.tsx` |
| F3 low | Patch target fixed. The root `conftest.py` blocks and fails any test outside `tests/live` that looks up an LLM provider host, even if the code swallows the error and whatever `AGENTOS_MOCK_LLM` is. It does not cover child processes a test starts. | `conftest.py`, `tests/unit/agentos/test_maturity.py` |
| F4 low | The per-IP limit runs before the workspace search. The table holds at most 10,000 addresses: idle ones are dropped first, then the least recently seen. | `agentos_server/routes_hooks.py` |

Docs: `docs/PACKS.md`, `docs/KNOWN_LIMITATIONS.md`, `CHANGELOG.md`.

**Behaviour changes**
- Workspaces other than `default` no longer use the default workspace's or `.env` provider keys unless sharing is on.
- A hosted provider without a key is skipped; before, LiteLLM was called without one.
- Packs that declare a reserved name, or use an undeclared secret, no longer load.
- No v1 function, class or route was removed. `export_vault_provider_keys` stays for scripts; the server no longer calls it.

**Existing tests changed**
- `test_packs_5_3.py`: two assertions expected the plain secret name; they now expect `pack.<id>.<NAME>`.
- `test_router_llm.py`, `test_engine_real_llm.py`: their fixtures now set fake keys. Nine tests called a hosted provider
  with no key, which F2 refuses. With F2 they passed on the developer machine only because of the keys in its `.env`.
- `test_maturity.py`: the F3 patch target, plus assertions that the mock was called.

## (b) Commands and results

Every terminal had `AGENTOS_FORBID_REAL_HOME=1` and no `OLLAMA_BASE_URL`. Provider key variables were blanked, as in CI.
Raw output: `docs/evidence/raw/security-review-dec25-*.txt`.

| Command | Label | Result | Raw file |
| :--- | :--- | :--- | :--- |
| `pytest tests/unit tests/integration tests/security tests/e2e` | MOCK LLM, LIVE Mongo | **2446 passed, 54 skipped, 3 xfailed, 4 failed** (all 4 also fail on 2.0, see (d)) | `-core-pytest` |
| `pytest tests/apps/swe` | MOCK | 688 passed | `-swe` |
| `pytest tests/e2e` (use cases) | MOCK | 67 passed, 1 skipped (helm not installed) | `-usecases` |
| `ruff check agentos agentos_server`; `lint-imports` | - | pass; 3 contracts kept | `-lint` |
| `npm run lint`; `npm run build` | - | pass | `-ui-build` |
| Playwright `management.spec.ts` | MOCK | 20 passed | `-playwright` |
| `npm run test:e2e:builder` (all builder specs) | MOCK | 57 passed | `-playwright-builder` |

**LIVE check of F2** (after the runs above, owner's new keys, one harmless prompt per provider per round, raw:
`-live-check`). A one-off script called `AgentOSRouterLLM` with a single provider; it is not part of the test suite.

| Provider | Workspace without a key | `default` workspace, round 1 | round 2 |
| :--- | :--- | :--- | :--- |
| `zai_glm_4_7_flash` | refused, no call made | RateLimitError (overloaded) | **replied "pong"** |
| `openrouter_gemma_4_31b_free` | refused, no call made | RateLimitError (upstream 429) | RateLimitError (upstream 429) |

In all four calls the key passed was the one configured for that provider.

## (c) Regression tests

All new tests are MOCK with fake keys. They pass on this branch. On **unfixed 2.0** (`-old-code`):

- 29 of 29 behavioural tests fail. In the reviewer's scenario the attacker's value replaces
  `slack_approvals.signing_secret`; in F2, acme's and globex's calls carry default's key.
- Four of the 29 fail there wholly or partly because they use something that does not exist on 2.0, so they are weaker
  proof: the changed-by-another-process worker test (missing module), the bad-key test (2.0 finds no key at all), and the
  builder-create-only and migration tests (`pack.*` name not found).
- The original F3 test under the new guard fails with "tried 12 connection(s) to api.openai.com".
- `test_reserved_secrets_f1.py` cannot be collected on 2.0, because the module it tests is new. It lists every vault call
  site and fails when a new one is added without review.

| New file | Covers |
| :--- | :--- |
| `tests/integration/server/test_pack_secrets_f1.py` | F1: reviewer scenario, reserved and undeclared names, create-only, migration |
| `tests/security/test_reserved_secrets_f1.py` | F1: reserved list against the vault call sites |
| `tests/integration/server/test_provider_keys_f2.py` | F2: own key per workspace, refusal, sharing, embeddings, cooldowns, worker, v1 thread |
| `tests/unit/test_llm_network_guard_f3.py` | F3 guard |
| `tests/unit/agentos/test_webhook_rate_limit_f4.py` | F4 order and bound |

**Against a baseline:** the full 2.0 baseline run was skipped by owner decision, so there is no like-for-like count
comparison. Failures were compared with 2.0 one by one. No skip reason comes from this change.

## (d) Known gaps

1. **Four core tests fail with LIVE Mongo, on 2.0 too** (two rounds on each, `-core-failures-vs-2.0`). They were not fixed
   here. Without Mongo none fails (3 passed, 2 skipped):
   `test_pii_canary_api_and_disk`, `test_cli_users_create_admin`, `test_parallel_appends_are_contiguous[mongo]`,
   `test_startup_recovery_live_mongo`. The runs set a throwaway `AGENTOS_MONGO_DB`; the causes were not investigated.
2. **Not run:** Redis, WASM sandbox, Vault dev server, Helm. CI has not run on this branch. F2 is verified LIVE with one
   provider only (Z.ai, see (b)); OpenRouter and all others have no successful LIVE call, and no LIVE run used two
   workspaces with different real keys.
3. **Published flow versions** of already-installed packs read the old secret name until published again.
4. **Still instance-wide (F2):** `.env` provider keys (for `default`, or everyone when shared), provider base URLs, and the
   v1 `/api/providers/keys` routes. With several API processes, another one sees a sharing change only after a restart.
5. **Found, not fixed:** a builder's own (non-pack) flow can still name a reserved entry such as
   `slack_approvals.signing_secret` in an `http_request` header to a host on the admin allowlist. Only `oauth.*` is refused
   there. See `docs/KNOWN_LIMITATIONS.md`.
6. **Incident during this work:** a failing draft of the F2 test printed two real-looking provider keys (OpenRouter and Z.ai
   format) from the developer's `.env` into the assistant session transcript. They are in no commit or log file. The
   test now compares labels, never key values. The owner was asked to rotate both keys.
7. The 6.6b kind smoke log committed in `cc3f1a6` records a FAILED run (Docker was down).

## (e) Reproduce

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:OLLAMA_BASE_URL=$null; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe -m pytest -q tests/integration/server/test_pack_secrets_f1.py tests/security/test_reserved_secrets_f1.py tests/integration/server/test_provider_keys_f2.py tests/unit/test_llm_network_guard_f3.py tests/unit/agentos/test_webhook_rate_limit_f4.py
```

In the UI: Settings > "Share Instance Provider Keys with All Workspaces".

## (f) PR and CI

No PR (owner instruction), so there is no CI result yet.
