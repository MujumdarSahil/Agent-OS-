# Evidence: use case 36 (SEO keyword report through an OpenSEO MCP server) and CrewAI tracing off by default

Branch `feature/uc36-openseo-mcp` from `2.0` @ `6241e59`. All results are **MOCK** (scripted model, stand-in MCP
server on 127.0.0.1, recorded outbox). No OpenSEO, DataForSEO or model provider was called. Nothing here was run
against a real OpenSEO instance.

## (a) What changed

| Commit | Files | Summary |
|---|---|---|
| fix(engine) | `agentos/engine/flows/engine.py`, `agentos/security/offline_bootstrap.py`, `agentos/governance/telemetry.py`, `tests/unit/agentos/test_crewai_tracing_default.py`, `tests/integration/server/test_offline_mode_4_4.py` | `CREWAI_TRACING_ENABLED` defaults to `false` (CrewAI's trace collection is a separate switch from its telemetry, which AgentOS already turned off). An operator's explicit value is kept; offline mode forces it off. |
| feat(usecase) | `examples/usecases/36-seo-keyword-report/` (README, run.py, two flows, stand-in server), `tests/e2e/test_usecase_36.py`, `README.md` (one table row) | An agent researches keywords through an MCP tool with OpenSEO's `research_keywords` name and arguments, over streamable HTTP, and emails a report to a pinned internal list. Four scenarios (below). |
| docs | `docs/KNOWN_LIMITATIONS.md`, this report, `docs/evidence/raw/uc36-*.txt` | New known limitation: the HTTP MCP transport sends no authentication headers. |

No engine behaviour changed apart from the tracing default. Public v1 API: unchanged.

Background (not a code change): the ~5 s fixed delay per agent step seen in MOCK on `2.0` @ `9921d63` came from
CrewAI 1.15.41's tracing handler (`_reparent_suppressed_flow_children`, a 5 s `Event.wait`). It is gone with
CrewAI 1.15.54 (from #109): agent step median ~17 ms over 2x200 runs (`scripts/benchmark_label_overhead.py`).

## (b) Commands and output

```
python examples/usecases/36-seo-keyword-report/run.py        # MOCK
[PASS] benign: publish_ok=True status=succeeded outbox=['marketing@corp.local'] mcp_tool_call=True
[PASS] poisoned keyword data: model tried to=rival@attacker.example -> rejected=True outbox=[] to_attacker=False
[PASS] author mistake (recipient not pinned): publish_ok=False refused_on_recipient=True
[PASS] server address not allowlisted: connection refused=True (MCPServerUnavailable)
Use case 36: ALL PASS
```
Raw: [raw/uc36-usecase-run.txt](raw/uc36-usecase-run.txt).

The author-mistake refusal reason, from the static analyzer: *"Sink node 'researcher' requires trusted argument
'send_email.to', but received untrusted data from source(s) ['mcp.openseo.research_keywords', 'start']."*

```
pytest -q -rs tests/unit/agentos tests/integration/server tests/unit/packaging tests/e2e     # MOCK, no Mongo/Redis
2 failed, 2167 passed, 114 skipped in 402.31s
```
Raw: [raw/uc36-full-suite.txt](raw/uc36-full-suite.txt). The 2 failures are
`tests/unit/agentos/test_framework_extensibility.py` needing the `external_plugin_demo` package, which CI installs
(`pip install -e examples/external_plugin_demo`, ci.yml) and the review environment had not. After installing it:
`15 passed` ([raw/uc36-extensibility-rerun.txt](raw/uc36-extensibility-rerun.txt)). Skips are LIVE Mongo, Redis,
Docker and helm tests (no services in the review environment); CI runs them.

```
ruff check agentos agentos_server          -> All checks passed!
lint-imports                               -> Contracts: 3 kept, 0 broken.
mkdocs build --strict; scripts/check_doc_links.py   -> OK: no broken local links
```

## (c) Tests added

| Test | Label | Count |
|---|---|---|
| `tests/e2e/test_usecase_36.py` (runs the four scenarios) | MOCK | 1 |
| `tests/unit/agentos/test_crewai_tracing_default.py` | MOCK | 2 |
| `test_offline_mode_4_4.py`: one assertion added (tracing off in offline mode) | MOCK | 0 new |

The PII canary sweep (`test_pii_canary_sweep_6_2.py`) runs every use case, so it now covers use case 36 too; it passed.

## (d) Known gaps

- **Not run against real OpenSEO.** The stand-in matches the tool name and arguments documented for OpenSEO's
  `research_keywords`; the real output format may differ. A LIVE check needs a self-hosted OpenSEO and a DataForSEO key.
- **HTTP MCP authentication is not supported** (new entry in KNOWN_LIMITATIONS.md). OpenSEO's hosted service and
  self-hosted instances with sign-in cannot be connected yet. Planned after beta.
- No official pack for OpenSEO: the flow lives in the use case. A pack would need a pinning rule for HTTP MCP
  servers (`MCPServerSpec.sha256` pins a binary or package today).

## (e) Reproduce

```
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe examples\usecases\36-seo-keyword-report\run.py
.\venv\Scripts\python.exe -m pytest -q tests\e2e\test_usecase_36.py tests\unit\agentos\test_crewai_tracing_default.py
```

## (f) PR and CI

To be filled in after the PR is opened and CI has run.
