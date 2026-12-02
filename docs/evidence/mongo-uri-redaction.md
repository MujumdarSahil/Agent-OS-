# Evidence: MongoDB URI redaction (security fix)

Branch `fix/mongo-uri-redaction`, cut from `origin/2.0` at `900dbac`. All test results here are **MOCK**: no MongoDB,
no Redis, no LLM. The canary URI points at `127.0.0.1:1`, where nothing listens.

## (a) What changed

**The leak.** `AGENTOS_MONGO_URI` (`mongodb://user:password@host/...`) holds the Mongo root password. It reached
output in two ways:

| # | Site | Before | Now |
|---|---|---|---|
| 1 | `agentos_server/app.py` startup, Mongo `except` | `logger.error` and the `RuntimeError` embedded the full URI. `raise ... from e` also chained the raw PyMongo exception into the traceback. | Logs the redacted URI and the exception type only. The `RuntimeError` holds the redacted URI, type and sanitized text, raised `from None`. |
| 2 | `agentos/cli/main.py` root `typer.Typer` | Typer's default rich traceback prints each frame's **local variables**. Any unhandled storage error printed `uri = 'mongodb://user:password@...'`, twice. This affected migrate, init, users create-admin, flows test/deploy, import/export, backup/restore and anything else that opens storage. | `pretty_exceptions_show_locals=False` |
| 3 | `agentos/storage/mongo/__init__.py` `open_mongo_storage` | Raw PyMongo exception (with the URI in the caller's locals and frames). | Single choke point: connect, ping and index failures raise `MongoUnavailableError(ConnectionError)` with the redacted URI, PyMongo type and sanitized, truncated text, `from None`. `DefaultMongoDbForbidden` and `BaseException` behave as before. |
| 4 | `agentos/cli/doctor.py` storage check | `{e}` raw in the report detail. No leak was observed, but nothing prevented one. | `redact_secrets(str(e), AGENTOS_MONGO_URI)` |
| 5 | `agentos/tests/test_redis_queue_2_2.py` skip/fail reason | Embedded the Redis URI, which can hold a password. `-rs` prints skip reasons into `docs/evidence/raw/`. | Redacted URI and sanitized error |

**New helper** in `agentos/core/locations.py`, the module that already enforced "never the URI" in
`describe_data_location`:
- `redact_uri(uri)` turns `scheme://user:pw@hosts/db?opts` into `scheme://***@hosts/db?opts`. It covers `mongodb+srv://`,
  multiple hosts, redis, and no scheme. It over-masks on purpose: the userinfo runs to the last `@` before `?`, so an
  unescaped `@` or `/` in a password stays hidden. Query values whose names contain password, secret or token are
  masked too.
- `redact_secrets(text, *uris)` masks every `scheme://userinfo@` in free text, secret-named query values, and the
  literal password of each given URI in its raw, percent-decoded and percent-encoded forms.

**Audit of other sites (no change needed):**
- `describe_data_location`: database name only, already tested.
- backup/restore messages: database name only.
- transfer `ValueError`s: no URI.
- `main.py` and `agentos/cli/serve.py` `dict(os.environ)`: passed to a subprocess, never printed.
- Server and doctor Redis wiring: type only.
- PyMongo's own DEBUG logs (`pymongo.topology`, `pymongo.serverSelection`): host and port only. Observed in the red run.
- Tracked docs are clean: `docs/evidence/1.3.md:42` is already masked as `***`, and the scripts use variables.

**Not changed, flagged for the owner:** `docker/mongo-init.ps1` and `.sh` print the full URI on purpose, so the
operator can copy it into `.env`.

Public API: no v1 API changed. `open_mongo_storage` now raises `MongoUnavailableError` (a `ConnectionError`) instead
of PyMongo's error types. Nothing in the repo catches PyMongo error types (`git grep` for
`ServerSelectionTimeoutError` and `ConnectionFailure` found none). Python's own traceback still shows source lines and
the sanitized message; it never showed local variables.

Trade-off: `from None` drops the original PyMongo traceback. The exception type and sanitized message are kept, which
is enough to tell a timeout from an auth failure.

## (b) Commands and raw output

The environment for every run:
`$env:AGENTOS_FORBID_REAL_HOME="1"; $env:OLLAMA_BASE_URL=$null; $env:AGENTOS_MOCK_LLM="1"; $env:AGENTOS_MONGO_URI=$null`.
The Python used is the main checkout's venv, run from this worktree. `agentos.__file__` resolves to the worktree.

| Run | Raw file | Summary |
|---|---|---|
| Core suite **before** (900dbac, unchanged) | [raw/mongo-uri-redaction-before.txt](raw/mongo-uri-redaction-before.txt) | `1579 passed, 86 skipped, 2152 warnings in 1044.72s` |
| Core suite **after** | [raw/mongo-uri-redaction-after.txt](raw/mongo-uri-redaction-after.txt) | `1597 passed, 86 skipped, 2152 warnings in 943.99s` |
| New tests, fix applied (`-v`) | [raw/mongo-uri-redaction-green.txt](raw/mongo-uri-redaction-green.txt) | `18 passed in 52.09s` |
| New canary tests with the **fix reverted** (helper kept) | [raw/mongo-uri-redaction-red.txt](raw/mongo-uri-redaction-red.txt) | `3 failed, 15 deselected`: the server and CLI tests fail because the canary appears in the traceback, the ERROR log record and the Typer locals box. The doctor test fails only on the "redacted host present" assertion (there was no leak there). |
| ruff 0.14.7 | [raw/mongo-uri-redaction-ruff.txt](raw/mongo-uri-redaction-ruff.txt) | Changed files `All checks passed!`; `agentos agentos_server` has 0 violations |

Core suite command: `python -m pytest agentos/tests agentos_server/tests agentos/packaging/tests tests/ci -q -rs -p no:cacheprovider`

The red-run raw file contains the canary password. It is a fake test string defined in the test file, not a secret.
No raw file contains a real credential: `grep -c -E "mongodb://[^ *]*:[^ ]*@"` on the before, after and ruff files
returns 0.

## (c) Tests: MOCK, counts vs baseline

New file `agentos_server/tests/test_mongo_uri_redaction.py`, 18 MOCK tests:
- 12 `redact_uri` cases and 2 `redact_secrets` cases.
- `open_mongo_storage` raises `MongoUnavailableError`. The canary is absent from the full formatted traceback and
  from `args`; there is no `__cause__`, and the context is suppressed.
- `create_app` lifespan startup fails. The canary is absent from the exception and the full traceback chain, from
  every `caplog` record (message, `exc_text`, `exc_info`) and from `capsys` stdout/stderr, and from every file in the
  project folder.
- A real subprocess, `agentos migrate --project <tmp>`, fails. The canary is absent from stdout and stderr.
- `run_doctor`: the canary is absent from the JSON-serialized report.
- Each canary test also asserts that the redacted host (`mongodb://***@127.0.0.1:1/`) is present, so a pass cannot
  come from the URI never being used.

Counts (both runs MOCK, no Mongo): before **1579 passed / 86 skipped / 0 failed**, after **1597 passed / 86
skipped / 0 failed**. The +18 are the new tests. The skip list is identical except that 4 Redis skip lines moved by
4 line numbers (the edited helper). The CLAUDE.md baseline line ("265 passed, 32 skipped without Mongo") is out of
date compared with the actual 2.0 tip. SWE/tests/swe was not run: no SWE file changed.

## (d) Known gaps and skips
- **No LIVE run.** Mongo, Redis and Docker were not started, so a real Mongo auth failure (`OperationFailure` with
  the wrong password) was not exercised LIVE. The same `except Exception` path sanitizes it, and the unit tests cover
  the text sanitizer.
- `redact_secrets` masks the literal password text wherever it appears. A very short password could over-mask
  unrelated text in an error message. That is cosmetic, and safe.
- `docker/mongo-init.*` still prints the URI on purpose (see (a)). Changing that is an owner decision.
- Rule 11 (use case under `examples/usecases/`): not applicable; this is a security fix, not a user-facing feature.

## (e) How to reproduce
```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:OLLAMA_BASE_URL=$null; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe -m pytest agentos_server/tests/test_mongo_uri_redaction.py -v
```
Manual check, using a fake password and a dead port:
```powershell
$env:AGENTOS_MONGO_URI="mongodb://demo:FakePw123@127.0.0.1:1/"; $env:AGENTOS_MONGO_DB="demo_probe"
.\venv\Scripts\python.exe -c "from agentos.app import main; main()" migrate --project $env:TEMP\probe
# shows MongoUnavailableError: MongoDB connection failed at mongodb://***@127.0.0.1:1/ (...) and never FakePw123
$env:AGENTOS_MONGO_URI=$null
```

## (f) PR and CI
No PR was opened, as the task instructed: the branch was pushed only. CI has not run. The owner opens the PR into
`2.0`.
