# Fix: right to erasure over 6.2 PII tokens

Branch `fix/2.0-erasure-pii-tokens` (off `2.0` at bab4bce). All results are **MOCK** (file storage, synthetic
identifiers, MOCK LLM).

## Problem

Found while merging `2.0` into the 6.4 branch: `ui/e2e/builder-compliance.spec.ts` failed at the right-to-erasure
preview (0 matches for an email that a run had just received). Since 6.2 (D2) detected PII is stored as tokens
(`[[pii:email:<id>|*@example.test]]`) in events, run outputs and checkpoints; the value is only in the encrypted
`pii_tokens` store. Erasure (6.3) reads the raw storage and matched only the raw text, so it reported 0 items while the
subject's data stayed stored. Reproduced on `origin/2.0`'s own backend (`raw/6.4-merge-2.0-erasure-probe.txt`).

## (a) What changed

- `agentos/pii/tokens.py`: `PiiTokenVault.find_ids(matches)` decrypts each token record in memory and returns the ids
  whose value matches, plus a count of records it could not decrypt; `forget(ids)` deletes those records and clears
  the process cache. No existing method changed.
- `agentos/compliance/erasure.py`: the matcher checks token values with the existing raw matcher (so email case and
  phone formatting variants match), adds the matching token ids (storage and redaction token syntax) to the pattern,
  and `execute` deletes the subject's token records after the redactions. The raw identifier is still never logged or
  audited.
- `agentos/compliance/models.py`: optional fields `pii_tokens_matched`, `pii_tokens_unreadable` (preview) and
  `pii_tokens_deleted` (result), default 0. Existing fields unchanged.
- `docs/COMPLIANCE.md`: section 4 describes erasure of tokenized data.
- `agentos/tests/test_erasure_pii_tokens.py`: 5 new tests.

## (b) Commands and raw output

| Command | Result (MOCK) | Raw file |
|---|---|---|
| `pytest agentos/tests/test_erasure_pii_tokens.py test_compliance_6_3.py test_compliance_api_6_3.py agentos/tests/pii test_pii_api_6_2.py tests/ci/test_usecase_28.py tests/ci/test_usecase_29.py` | 71 passed, 1 skipped (optional spaCy extra `pii-ner` not installed) | `raw/fix-erasure-targeted-pytest.txt` |
| `ruff check agentos agentos_server` | All checks passed | `raw/fix-erasure-ruff.txt` |
| `pytest agentos/tests agentos_server/tests agentos/packaging/tests tests/ci -q --ignore=agentos/tests/test_sandbox_docker_3_5.py` | 1 failed, 2048 passed, 87 skipped, 3 xfailed (37 min 57 s) | `raw/fix-erasure-pytest-full.txt` |
| rerun `pytest agentos/tests/test_router_llm.py` | 29 passed | `raw/fix-erasure-pytest-rerun.txt` |
| `npx playwright test -c playwright.builder.config.ts` (FULL builder, real backend) | 56 passed, 1 failed (`builder-2.4e` README screenshots: `UNKNOWN: unknown error, open docs/images/security-log.png`, a file lock); `builder-compliance.spec.ts` **passed** | `raw/fix-erasure-playwright-builder.txt` |
| rerun `builder-2.4e.spec.ts` + `builder-compliance.spec.ts` | 5 passed | `raw/fix-erasure-playwright-rerun.txt` |
| `python scripts/gen_docs_reference.py --check` | up to date | (stdout) |

The full-run failure `test_router_llm.py::test_hard_failures_open_a_long_cooldown[err0]` passes alone and this branch
changes nothing under `agentos/llm` (order or timing dependent, not caused by this fix). The builder e2e rewrites
tracked screenshots; they were restored with `git checkout` and are not part of this change.

## (c) Tests vs baseline

Reference: the 6.4 Part B full run (same command), 2037 passed, 87 skipped, 3 xfailed, 0 failed. This branch:
2048 passed + 1 failed (flaky, above) = 2049 = 2037 + 7 tests from 6.3 (merged into `2.0` since; counted with
`--collect-only`) + 5 new tests. Skips unchanged (87).

New, all MOCK: `test_seed_is_really_tokenized` (precondition: stored events hold tokens, not values),
`test_erasure_finds_and_erases_tokenized_email` (other case; events and run outputs redacted; vault record deleted;
another subject's token in the same event untouched; nothing in audit or logs; audit chain verifies),
`test_erasure_finds_tokenized_phone_in_other_format`, `test_unrelated_identifier_matches_nothing`,
`test_records_under_another_key_are_counted_not_matched`. No existing test changed.

## (d) Known gaps

- Values the PII detector did not tokenize are matched as raw text, as before.
- Token records encrypted under another key (a per-process key after a restart without a master key, the 6.2 gap)
  cannot be checked; they are counted in `pii_tokens_unreadable`, not erased.
- Token caches in other processes (a separate worker) are not cleared; they hold values only until restart. A token
  for the same value written later by such a worker would not be stored again until it restarts.
- Old backups still hold the token records they captured (existing backup notice).
- The preview decrypts every token record: linear in the number of stored PII values.

## (e) Reproduce

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe -m pytest agentos/tests/test_erasure_pii_tokens.py agentos/tests/test_compliance_6_3.py -q
cd ui; npx playwright test -c playwright.builder.config.ts e2e/builder-compliance.spec.ts
```

## (f) PR / CI

Branch pushed. PR into `2.0` to be opened by the owner (gh CLI not signed in on this machine).
