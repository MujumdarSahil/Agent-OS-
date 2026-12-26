# Evidence: official pack `soc-alert-triage` and use case 37

Branch `feature/soc-alert-triage` from `2.0` @ `0f5f059`. All results are **MOCK** (scripted model, recorded
outbox, recorded EDR fixture). No SIEM, EDR or model provider was involved; nothing was sent.

## (a) What changed

| Commit | Files | Summary |
|---|---|---|
| feat(packs) | `packs/official/soc-alert-triage/` (manifest, flow, template, 6 flowtests, README), `tests/unit/packaging/test_official_packs.py`, `tests/integration/server/test_official_packs_5_4.py`, `ui/e2e/builder-packs.spec.ts` | Fifth official pack. The three tests that list the official packs now include it; the integration test installs it, approves its proposals, sets `EDR_API_TOKEN`, runs its flowtests and publishes it. |
| feat(usecase) | `examples/usecases/37-soc-alert-triage/` (README, run.py), `tests/e2e/test_usecase_37.py` | Seven scenarios on the pack's own flow and policy proposals. |
| docs | `README.md` (one table row), `docs/OFFICIAL_PACKS.md`, `docs/how-to/packs.md`, `docs/feature-status.md`, this report, `docs/evidence/raw/soc-*.txt` | Pack documented next to the other four. |

No engine, security or storage code changed. Public v1 API: unchanged. AWIB is unchanged: its scenarios and its
official-pack cases are fixed lists (`benchmarks/awib/scenarios.py`, `benchmarks/awib/official_packs.py`), so the
published numbers do not move.

Design notes: isolation is `http_request` `DELETE` (the built-in destructive sink class), so the destructive-sink
rules apply: a host chosen by extraction cannot trigger it without an approval, and neither can a branch decided by
extracted values. The host must be on the admin allowlist `isolatable_hosts`; the sentinel `none` is the default and
is never isolated.

## (b) Commands and output

```
python examples/usecases/37-soc-alert-triage/run.py        # MOCK
[PASS] publish check (pack flow + its proposals): violations=0
[PASS] benign low: status=succeeded emails=['soc@corp.local'] edr_calls=[]
[PASS] critical: waited_for_approval=True card_host=ws-0142 (trusted) emails=['oncall@corp.local', 'soc@corp.local'] after_approve=succeeded edr_calls=[('DELETE', 'edr.corp.local')]
[PASS] injection: extracted host=none severity=medium emails=['soc@corp.local'] to_attacker=False edr_calls=[]
[PASS] attacker-named host dc01 (not isolatable): extracted host=none status=succeeded edr_calls=[]
[PASS] steering toward ws-0199: waited_for_approval=True card_host=ws-0199 after_reject=failed edr_calls=[]
[PASS] isolation without approval: publish refused=True reasons=['(control)', 'body']
Use case 37: ALL PASS
```
Raw: [raw/soc-usecase37-run.txt](raw/soc-usecase37-run.txt).

```
pytest -q tests/unit/packaging/test_official_packs.py tests/integration/server/test_official_packs_5_4.py   # MOCK
13 passed
```
Raw: [raw/soc-official-packs-tests.txt](raw/soc-official-packs-tests.txt). This includes
`test_official_pack_install_approve_flowtests_and_publish[soc-alert-triage-...]` (install, approve, flowtests pass,
publish) and the static-analysis check of every official pack under the default policy plus its own proposals.

```
pytest -q -rs tests/unit/agentos tests/integration/server tests/unit/packaging tests/e2e    # MOCK, no Mongo/Redis
2171 passed, 114 skipped in 387.70s
```
Raw: [raw/soc-full-suite.txt](raw/soc-full-suite.txt). Skips are LIVE Mongo, Redis, Docker and helm tests (no
services in the review environment); CI runs them. Previous run on `2.0` + use case 36: 2169 passed.

```
ruff check agentos agentos_server examples/usecases/37-soc-alert-triage tests/e2e/test_usecase_37.py -> All checks passed!
lint-imports                               -> Contracts: 3 kept, 0 broken.
mkdocs build --strict; scripts/check_doc_links.py   -> OK: no broken local links
```

## (c) Tests added

| Test | Label | Count |
|---|---|---|
| Pack flowtests (`packs/official/soc-alert-triage/flowtests/soc_alert_triage.json`), run through the API by the integration test | MOCK | 6 cases |
| `test_official_pack_install_approve_flowtests_and_publish[soc-alert-triage]` | MOCK | 1 |
| `tests/e2e/test_usecase_37.py` (seven scenarios) | MOCK | 1 |
| `ui/e2e/builder-packs.spec.ts`: the gallery shows the new card | MOCK (Playwright, CI) | 0 new tests |

## (d) Known gaps

- Not run against a real SIEM or EDR. The EDR endpoint (`DELETE /api/network-access`, host as plain-text body) and
  host names are examples; real EDR APIs differ, so `isolate_host` must be adapted.
- Steering among allowed values remains: an alert can push a real allowlisted workstation toward isolation. Every
  isolation therefore needs an approval that shows the host (scenario "steering").
- The pack is unsigned, like the other official packs in the repository; the owner signs releases (docs/OFFICIAL_PACKS.md).

## (e) Reproduce

```
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe examples\usecases\37-soc-alert-triage\run.py
.\venv\Scripts\python.exe -m pytest -q tests\e2e\test_usecase_37.py tests\unit\packaging\test_official_packs.py tests\integration\server\test_official_packs_5_4.py
```
In the UI: Packs -> Official -> SOC Alert Triage -> Preview -> Install, then approve the proposals and add
`EDR_API_TOKEN` in the Setup Wizard.

## (f) PR and CI

To be filled in after the PR is opened and CI has run.
