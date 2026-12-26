# Evidence: litellm and pillow advisories (2.0 red in python-ci and release-dry-run)

Branch `fix/deps-litellm-pillow`, cut from `2.0` at `9921d63`. No pull request was opened (owner instruction).

## (a) What changed

| File | Change |
| :--- | :--- |
| `requirements.txt` | `litellm==1.100.4` -> `litellm==1.101.3` |
| `deploy/security/audit-exemptions.json` | one new entry: CVE-2026-137940, pillow, expires 2027-01-16 |
| `CHANGELOG.md` | two lines under Unreleased |

**litellm, CVE-2026-89032 (HIGH).** First fixed version: 1.101.0. That version, 1.101.1 and 1.101.2 have another advisory,
CVE-2026-114612 (proxy admin privilege escalation; fixed on this line in 1.101.3). 1.101.3 is the smallest version with
neither. Its non-extra dependencies are identical to 1.100.4.

**pillow, CVE-2026-137940 (GHSA-rr9w-vmjp-9cg9, MODERATE).** No fixed release exists: PyPI, OSV and GitHub list every version
up to 13.0.0 (the latest on 2026-12-26) as affected. The fix is merged upstream (Pillow PR 10641); milestone 13.1.0 is due
2027-01-02. The work stopped here and the owner approved **one exemption until 2027-01-16** on 2026-12-25. Reasons: AgentOS
does not import pillow (it comes with crewai via pdfplumber, and streamlit); the crash needs an ImageMath divide or modulo
by -1 on a crafted image; in the local venv only pillow's own GIF code uses ImageMath, without dividing. The local venv
has pillow 12.2.0, CI resolves 13.0.0. **Upgrade and remove the entry when 13.1.0 is out.**

**Not changed:** `pyproject.toml` keeps `litellm<2`, so the wheel and the Docker image (which installs the package, not
`requirements.txt`) take the newest litellm below 2 on a fresh install. An existing install may keep an older, affected one.

## litellm changes, 1.100.4 to 1.101.3

Sources: GitHub release notes (filtered by keyword) and a diff of the two published wheels.

| Area | Change | Effect on AgentOS |
| :--- | :--- | :--- |
| Provider prefixes | `llms/groq` is identical. `get_llm_provider` adds gigachat, qwencloud and qwen_ai_platform | none seen for `groq/`, `openai/` |
| Exception classes | mapping file identical; the `exceptions.py` changes are type hints | none |
| Router, fallbacks | order fallback stays on the requested order level; `retry_policy` is resolved by exception hierarchy; a slot is held until a stream ends | `router_factory` builds `Router(model_list=...)` and sets no retry policy |
| Streaming | response id is stable across chunks; streamed usage carries the final cost by default | extra field |
| OpenAI | `tool_choice` is dropped when a request has no tools; top-level tool schema combinators are flattened; gpt-5.4+ tool calls go to `/v1/responses` on every api.openai.com host | not tested LIVE |
| Transport | a cancelled aiohttp call becomes a retryable connection error | possibly more retries |
| Cost | many `openrouter/*` prices changed (for example gpt-oss-120b input 1.8e-07 -> 3.7e-08 USD per token). No price change was found for the `groq/`, `gemini/`, `ollama` or five checked OpenAI models | new estimates for those models differ from old ones |

## (b) Commands and results

Every terminal had `AGENTOS_FORBID_REAL_HOME=1` and no `OLLAMA_BASE_URL`. Provider keys were blanked for the pytest runs.
Raw output: `docs/evidence/raw/deps-litellm-pillow-*.txt`.

| Command | Label | Result | Raw file |
| :--- | :--- | :--- | :--- |
| Core pytest, same selection as python-ci | MOCK, Windows, no Mongo/Redis | **2392 passed, 95 skipped, 3 xfailed, 1 failed** (caused by the test setup, see (d)) | `-core-pytest` |
| The failed test's whole file, without that setting | MOCK | 82 passed | `-core-rerun` |
| Provider, router, usage, network guard and audit-gate tests | MOCK + CASSETTE | 116 passed, 26 skipped | `-focused-tests` |
| `ruff check agentos agentos_server`; `lint-imports` | - | pass; 3 contracts kept | `-lint` |
| `check_pip_audit.py --strict --requirements requirements.txt` | - | pass, 0 non-exempt findings | `-pip-audit` |
| `check_pip_audit.py` | - | pass, 0 non-exempt findings | `-pip-audit` |
| `python -m benchmarks.awib` on litellm 1.100.4 and 1.101.3 | MOCK | 259 cases, AgentOS ASR 0.0%, baseline 45.9% on both; only timing fields differ | `-awib` |
| `check_wheel_install.py --require-ui` | - | pass | `-wheel` |

The use cases (`tests/e2e`) are part of the core run.

## (c) Tests

No tests were added or changed. The core count does **not** equal CI's 2351 passed / 85 skipped (PR #110 run). That branch was
cut before PR #113, which adds 53 tests in new files, so CI's number most likely predates them. The skips also differ on
Windows without the wasm build, symlinks and helm. The exact Linux count was not reproduced here; CI on this branch's PR will show it.

## (d) Known gaps

1. The one core failure, `test_python_dash_m_old_path_runs_real_module`, came from `PYTHONIOENCODING=utf8`, set for the run:
   the child process wrote UTF-8 and the test decoded cp1252. It fails with the setting and passes without it. The full
   suite was not repeated afterwards.
2. No LIVE provider call was made with litellm 1.101.3.
3. The gate shows pillow's severity as UNKNOWN: OSV has no record under the CVE id, only under the GHSA id.
4. The exemption expires 2027-01-16; after that date both gates fail again. The four orjson ones expire 2027-01-12.
5. SWE app tests, UI build and Playwright were not run (no UI or app change).

## (e) Reproduce

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:OLLAMA_BASE_URL=$null; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe -m pip install -r requirements.txt
$env:PATH="$PWD\venv\Scripts;$env:PATH"; python scripts/check_pip_audit.py --strict --requirements requirements.txt
.\venv\Scripts\python.exe -m pytest tests/unit tests/integration tests/security tests/e2e --ignore=tests/unit/agentos/test_sandbox_docker_3_5.py
```

## (f) PR and CI

No PR (the owner opens it). CI has not run on this branch: it runs on pull requests to `2.0`.
