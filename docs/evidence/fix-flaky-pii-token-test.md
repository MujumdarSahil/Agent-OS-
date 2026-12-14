# Evidence: fix/flaky-pii-token-test

Branch `fix/flaky-pii-token-test`, cut from `2.0` at `87d6699` (merge of PR #101). Test-only change; no product code touched.

## (a) What changed

| File | Change |
| :--- | :--- |
| `tests/unit/agentos/test_erasure_pii_tokens.py` | `test_seed_is_really_tokenized`: drop the `"867" not in stored` check. Remove every `STORAGE_TOKEN_RE` match from the stored JSON first, then assert that the email (both cases), the phone in both formats and the phone's full digit run `15558675309` are absent. The `>= 3 tokens` check is kept. |
| `tests/integration/server/test_pii_api_6_2.py` | `test_reveal_rejects_non_tokens_and_audits_refusals`: `"4539" not in str(entries)` also searched `hash`, `prev_hash` (64 hex each), `ts` and the 16-hex token id (`target`, `details.token_id`). Now: the full card in both formats against all entries, and the `"4539"` fragment against the entries without those random fields. |
| `tests/unit/agentos/test_install_cli_5_5.py` | `test_cli_doctor_checks_and_never_prints_secrets`: doctor output contains the master key id `kek-<16 random hex>`. That id is replaced before searching for the canary fragments `987654` / `123456`. |

**Cause.** CI run 49222830582 on `2.0` failed this way. Storage tokens look like `[[pii:email:<16 random hex>|*@example.test]]`. A 3-digit fragment shows up in some of those ids by chance; the failing run here shows `[[pii:email:1867c2b75be24934`. The data was tokenized; the check was wrong. The other two tests have the same flaw at lower odds: a 4-digit fragment against about 4 × 64-hex digests plus timestamps, and a 6-digit fragment against a 16-hex id.

**Search of `tests/` for the same pattern.** I searched for literal short hex or digit fragments in `not in` asserts, and for slice fragments (`x[:n]`, `x[-n:]`). Other hits were left alone because they cannot match by chance:
- `test_saml_scim_api_6_4.py:217`: a 12-char token fragment.
- `test_mfa_6_4.py:66`: 8- and 6-char base32 fragments; odds of a chance match are about 1e-8.
- `test_oauth_core_5_1.py:55`: searches the vault hint, which is derived from the value and has no random part.

## (b) Commands and raw output (all MOCK)

Every terminal first ran `$env:AGENTOS_FORBID_REAL_HOME="1"; $env:OLLAMA_BASE_URL=$null`. `pytest-repeat` is not installed in the venv, so `--count` came from a 12-line stand-in plugin in the system temp folder: `pytest_generate_tests` parametrizes each test N times. Nothing was installed into the venv. Every repetition gets a fresh `tmp_path` and therefore a new `MasterKey`.

| Raw log | What | Result |
| :--- | :--- | :--- |
| `raw/flaky-pii-old-300.txt` | pre-fix test from `2.0`, `test_seed_is_really_tokenized` × 300 | **6 failed, 294 passed** (reproduces the flake; the first separate run gave 2 failed / 298) |
| `raw/flaky-pii-new-300.txt` | fixed `test_erasure_pii_tokens.py`, all 5 tests × 300 | **1500 passed, 0 failed** in 185 s |
| `raw/flaky-pii-related-300.txt` | the two other fixed tests × 300 each | **600 passed, 0 failed** in 400 s |
| `raw/flaky-pii-pytest-core.txt` | `pytest tests/unit/agentos tests/integration/server tests/unit/packaging tests/e2e -q -p no:cacheprovider` (no Mongo, no Docker started) | **2137 passed, 111 skipped, 0 failed** in 1376 s |
| `raw/flaky-pii-ruff.txt` | `ruff check` on the 3 changed files | All checks passed |

`raw/flaky-pii-old-300.txt`: pytest's failure repr prints `MasterKey(key_id=kek-…)`, a SHA-256 fingerprint of a throwaway test key, not key material. Those ids are redacted as `kek-<redacted>` in the saved log (rule 6).

## (c) Tests and baseline

No tests were added or removed; three assertions were changed. Labels: all **MOCK**.

The baseline in CLAUDE.md (265 passed / 32 skipped without Mongo) predates later milestones. The last recorded 2.0 core run (`raw/ci-green-pytest-core.txt`: 2333 passed, 95 skipped, 3 xfailed) used a wider scope, so neither set of counts is directly comparable with this one. This diff adds no skip, xfail or marker, so it cannot change the skip count.

## (d) Known gaps

- LIVE Mongo was not run; this change touches no Mongo path.
- CI has not run on this branch yet. It needs a `workflow_dispatch` started by the owner.
- No pull request was opened (as instructed).

## (e) Reproduce

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:OLLAMA_BASE_URL=$null; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe -m pip install pytest-repeat   # or any --count plugin
.\venv\Scripts\python.exe -m pytest -p no:randomly --count=300 -q tests/unit/agentos/test_erasure_pii_tokens.py
```

## (f) PR and CI

No PR (the owner opens it). CI: not run yet, pending a `workflow_dispatch` on `fix/flaky-pii-token-test`.
