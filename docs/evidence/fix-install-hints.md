# Evidence: install hints name `agentos-secure`

Branch `fix/install-hint-package-name`, based on `origin/2.0` at `6bf91e6`. AgentOS is published on PyPI as
`agentos-secure`; the PyPI project `agentos` belongs to someone else (`INSTALL.md`, Option B). Some hints still
told users to install `agentos[...]`.

## (a) What changed

| Commit | Files | Change |
|---|---|---|
| `c6346da` fix | `agentos/engine/queue/redis.py`, `agentos/governance/telemetry.py`, `agentos/security/access/sso/oidc.py`, `agentos/security/access/sso/saml.py`, `examples/usecases/30-sso/run.py`, `examples/usecases/31-saml-scim/run.py` | User-facing messages: `agentos[x]` is now `agentos-secure[x]` |
| `c6346da` fix | `agentos/security/pii/ner.py`, `agentos/storage/__init__.py`, `agentos/storage/mongo/__init__.py` | Same change in docstrings |
| `c6346da` fix | `tests/integration/server/test_sso_api_6_4.py` | Fake message and assertion follow the new text |
| `c6346da` fix | `tests/unit/test_install_hints.py` (new) | Guard test |
| `c8b6220` docs | `docs/how-to/upgrade.md` | `pip install -U agentos` is now `pip install -U agentos-secure` |

No logic, import package, CLI name or public v1 API changed.

## (b) Commands and raw output

| Command | Label | Result | Raw output |
|---|---|---|---|
| `pytest tests/unit/test_install_hints.py -v`, before the fix | MOCK | 1 failed, 14 passed; the failure lists the 9 wrong hints | `raw/fix-install-hints-before.txt` |
| `pytest <guard, SSO/SAML/SCIM, PII, Redis queue, telemetry, storage, use cases 30 and 31> -v -rs`, after the fix | MOCK | 238 passed, 16 skipped, 0 failed (473.79s) | `raw/fix-install-hints-after.txt` (first line has the full command) |
| `git grep` for wrong hints outside `docs/evidence` and the guard test, after the fix | static | no `agentos[...]`; see below | `raw/fix-install-hints-search.txt` |
| `ruff check agentos agentos_server tests/unit/test_install_hints.py` | static | exit 0 | `raw/fix-install-hints-ruff.txt` |

All test runs used `AGENTOS_FORBID_REAL_HOME=1` and `AGENTOS_MOCK_LLM=1`.

The second search still matches 5 lines, none of them a wrong hint: the deliberate warnings in `INSTALL.md`,
`README.md` and `docs/launch/release-notes-2.0.0-beta.1.md`, a `croniter` hint, and an `agentos sandbox` CLI command.

## (c) Tests added

15 test cases in `tests/unit/test_install_hints.py` (MOCK, static scan). One scans the git-tracked text files under
`agentos/`, `agentos_server/` and `examples/`; 14 check the pattern on good and bad samples. No existing test was
removed or skipped. The `CLAUDE.md` baseline counts cover different, whole suites, so they are not compared here.

## (d) Known gaps and skips

- The full test suite was not run, only the suites listed above.
- 16 skips, all for missing services or extras: 11 need LIVE Mongo, 4 need LIVE Redis, 1 needs spaCy (`pii-ner`).
- The real "extra is missing" branches were not triggered: the SSO API test raises its own copy of the OIDC message.
- The guard test does not scan `docs/`, where some pages name the wrong package on purpose. It needs `git` and a checkout.
- Old evidence reports that mention `agentos[...]` or `pip install agentos` were left as historical records.
- No secret scanner (gitleaks) is installed locally; the new raw logs only got a pattern search for keys and passwords, with no hits.
- Not checked: `docs/VERIFY_RELEASE.md` and `docs/observability.md` name the release wheel `agentos-<version>-...whl`,
  which may be out of date since the rename. Outside the approved scope.

## (e) Reproduce

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe -m pytest tests/unit/test_install_hints.py -v
```

To see it fail, change any `agentos-secure[sso]` under `agentos/` back to `agentos[sso]` and run it again.

## (f) PR and CI

No PR opened, so no CI result yet. Opening one needs the owner's approval.
