# UI themes, part 1: theme system and Red Ops

Branch `feature/ui-theme-redops` from `2.0` (77b36c1). Date: 2026-12-28. All results below are **MOCK** (scripted model,
fake email, temp home) unless a line says otherwise. Raw logs: `docs/evidence/raw/ui-theme-redops-*.txt`.

## (a) What changed

| Commit | Content |
|---|---|
| 1 `refactor(ui)` | Every hard-coded colour in `ui/src` is a token in `index.css`. Safety labels get classes, `data-safety` and icons (hidden in Classic). |
| 2 `feat(api)` | `GET/PUT /api/v2/me/preferences`: `agentos/builder/preferences.py`, `agentos_server/routes_v2/preferences.py`, permission table, instance-wide Mongo collection, backup list, `mongo-live` CI entry. |
| 3 `feat(ui)` | `ui/src/theme/*`, `ui/src/pages/AppearanceCard.tsx`, `ui/e2e/theme.spec.ts`, one ticker line per page. |
| 4 `test(usecase)` | `examples/usecases/38-ui-themes/`, `tests/e2e/test_usecase_38.py`. |
| 5 `docs` | How-to, changelog, feature status, one README line, regenerated API reference, this report. |

No existing API, label, check or permission changed. No new npm or Python dependency.

**Owner decision:** Classic keeps its badges exactly as they were. The amber / cyan / filled-red style applies in Red Ops
and is the default for later themes.

## (b) Commands and results

| Check | Command | Baseline (`2.0`) | This branch |
|---|---|---|---|
| Python | `pytest tests/unit tests/integration tests/security tests/e2e --ignore=tests/unit/agentos/test_sandbox_docker_3_5.py` | 2398 passed, 95 skipped, 3 xfailed | 2419 passed, 96 skipped, 3 xfailed |
| Coverage gate | `python scripts/check_coverage.py` | not run | passed |
| UI, mocked API | `npx playwright test --workers=1` | 20 passed | 20 passed |
| UI, real backend | `npm run test:e2e:builder` | 56 passed, 1 failed | 70 passed |
| UI lint, build | `npm run lint`, `npm run build` | passed | passed |
| Python lint, layering | `ruff check agentos agentos_server`, `lint-imports` | not run | passed; 3 contracts kept |
| Docs | `mkdocs build --strict`, `gen_docs_reference.py --check`, `check_doc_links.py` | not run | passed |
| Use case 38 | `python examples/usecases/38-ui-themes/run.py` | new | PASS |

The one baseline failure was the first test after a cold start (the login page took longer than 5 s). It passed when
rerun alone (`...-baseline-e2e-builder-rerun.txt`).

**Classic is unchanged.** The build of `2.0` and the build of this branch were served against the same backend and data,
with a fixed clock, and compared pixel by pixel on 30 screens (24 pages, 2 flow editors, 3 dialogs or states, login):
`...-classic-pixels.txt`.

- 26 screens are identical.
- Settings differs in height, because of the new Appearance card. It was identical after commit 1, apart from the
  sidebar noise below.
- 3 screens differ by 12 pixels at the bottom of the sidebar. This is rendering noise: over three comparison runs that
  spot has exactly two renderings, the old build produces both, and the new build produces no other.
- CI guards Classic with a frozen table of all its token values (`ui/e2e/theme-classic.json`), because pixels differ
  between operating systems. The 24 tokens that existed before were compared with the `2.0` stylesheet: none changed.

**Real CSP:** the built UI served by uvicorn (not Vite), Red Ops with full effects, 6 pages: no console error, no inline
script, and `data-theme="redops"` is already set when React first renders (`...-csp.txt`).

### Screenshots

| Classic, before | Classic, after |
|---|---|
| ![](raw/ui-theme-redops-classic-overview-before.png) | ![](raw/ui-theme-redops-classic-overview-after.png) |
| ![](raw/ui-theme-redops-classic-approvals-before.png) | ![](raw/ui-theme-redops-classic-approvals-after.png) |

Red Ops: [Overview](raw/ui-theme-redops-overview.png), [Approvals](raw/ui-theme-redops-approvals.png),
[Flows](raw/ui-theme-redops-flows.png), [Settings > Appearance](raw/ui-theme-redops-settings.png),
[Security log](raw/ui-theme-redops-security-log.png).

## (c) Tests added

| File | Label | Count |
|---|---|---|
| `tests/integration/server/test_preferences_theme.py` | MOCK | 20 |
| `tests/unit/agentos/test_preferences_mongo_live.py` | LIVE Mongo | 1 (skipped here, see gaps) |
| `tests/e2e/test_usecase_38.py` | MOCK | 1 |
| `ui/e2e/theme.spec.ts` | MOCK | 13 |

- **API:** defaults, save, partial update, per-user isolation, unknown theme, effects or field (422), oversized body
  declared or streamed (413), CSRF, anonymous, legacy token, workspace switch, no permission change.
- **UI:** switch, reload, server as source of truth, failed save, damaged cache, effects levels, paused canvas, boot skip,
  reduced motion, labels and stacking on Approvals, dialogs above effects, ticker, axe on 7 pages with effects Full and
  Off, contrast over the code rain, token completeness, Classic frozen.
- axe cannot judge text over stripes or a canvas, so those contrasts are computed. That check found text below 4.5:1 on
  Overview, Alerts, Packaging and Builder during development; all were fixed.

## (d) Known gaps

- **Mongo LIVE was not run.** Docker was not running on this machine. The test is in CI's `mongo-live` job, where a skip
  fails. This is the one additional skip compared with the baseline.
- gitleaks, pip-audit and actionlint were not run locally; CI runs them.
- The boot lines are decoration, not a status check. The how-to says so.
- Before `main.tsx` runs, the browser may paint an empty near-black page. No Classic UI is shown.
- The event ticker exists at Full only, and not with reduced motion. On Approvals, the BLOCKED badge comes from it.
- The ticker loads with the page and does not poll by itself.
- Reduced motion shows the static glow and scanlines at Full or Subtle.
- Both themes are dark. "The UI is dark-theme only" still holds.

Noticed, not changed: a few icons and one badge on Providers, Tools and Squads use undefined colour variables without a
fallback (fixing them would change Classic). The onboarding store is kept on whichever workspace is used first after a
start (read in the code, not reproduced).

## (e) Reproduce

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe examples/usecases/38-ui-themes/run.py
.\venv\Scripts\python.exe -m pytest tests/integration/server/test_preferences_theme.py
cd ui; npx playwright test -c playwright.builder.config.ts theme.spec
```

By hand: open **Settings > Appearance**, choose Red Ops, then open Approvals.

## (f) Pull request and CI

No pull request was opened, as instructed. CI has not run on this branch.
Compare: <https://github.com/MujumdarSahil/Agent-OS-/compare/2.0...feature/ui-theme-redops?expand=1>
