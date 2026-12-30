# Evidence: fix/2.0-agent-resume-duplicate-send

Branch `fix/2.0-agent-resume-duplicate-send`, cut from `2.0` at `008b80a`. Every result below is **MOCK**: scripted
model, in-memory transport, fake MCP server, file storage in a temp folder. Nothing was tested LIVE (Docker, Mongo,
Redis, real Slack, SMTP or a real model). Every run had `AGENTOS_FORBID_REAL_HOME=1` and `AGENTOS_MOCK_LLM=1`.

**The bug.** An agent sends an email, then its model call fails or its worker stops. `resume()` ran the whole agent
again. The idempotency key hashes the arguments, so a reworded body got a new key and a second email went out.

**The fix.** An interrupted agent that already sent something now waits for a person.

## (a) What changed

| Area | Change |
| :--- | :--- |
| `engine.py`, new `sink_review.py` | Before `resume()` runs an interrupted agent again, it looks for sends after that step's last `node_succeeded`. If there are any, the run waits with reason `committed_sink_needs_review`, the tool names and the arguments. The arguments go through the normal event writer, so personal data is tokenized. The idempotency key is unchanged and there is no text matching. |
| Subflows | The same check covers a subflow's child run, nested children included, for agent and direct sends (owner decision). |
| Accept / Stop (both review reasons) | **Accept** sends nothing. The step's only output is `accepted_without_output: true`, labelled untrusted. A later step that maps the missing answer stops with an error naming the step and the value (owner decision). **Stop** ends the run, and a later `resume()` leaves it stopped. |
| `engine.py`, `proxy.py` | CrewAI's own retry no longer repeats an agent after a send (see "Extra finding"). |
| Slack and email | "Review needed", tool names, sent or may have been sent, buttons "Accept and continue" / "Stop the run". Arguments are never shown there. |
| UI | A review card shows what was sent or may have been sent and which later steps will stop. The old text "Rejected: nothing was sent" is no longer used for reviews. |
| `routes_v2/flows.py`, `retention.py` | The approver can see the real values (audited, as for approvals). Retention also clears them. |
| Docs | `CHANGELOG.md` `[Unreleased]`, `docs/KNOWN_LIMITATIONS.md`. |

**One small change to the existing uncommitted check:** it skips a send that a person already accepted. Otherwise the
same step would be parked again after every accept. Its reason and its condition are otherwise unchanged.

**Extra finding, fixed here with the owner's approval.** The second email could also go out with no resume at all.
CrewAI repeats the whole task up to two times when a model call raises. It still does if nothing was sent, but not
after a send or write.

No existing test expected the old re-run, so no existing test's expectation was changed.

## (b) Before and after (MOCK)

`pytest tests/unit/agentos/flows/test_agent_resume_duplicate_send.py -v --tb=short`, same test file on both sides:

| Code | Result | Raw log |
| :--- | :--- | :--- |
| Old (`008b80a` engine) | **17 failed, 5 passed** | `raw/fix-agent-resume-before.txt` |
| Fixed | **22 passed** | `raw/fix-agent-resume-after.txt` |

From the old run, one agent run that sent two differently worded emails:

```
E   AssertionError: ['Checkout is down', 'Checkout has an outage']
E   assert 2 == 1
```

The five tests that already passed on the old code are regression guards: (b) identical body, (e) nothing was sent,
model failure before any send, a subflow that sent nothing, and a direct sink outside a subflow.

## (c) Tests and checks

| Check | Label | Result | Raw log |
| :--- | :--- | :--- | :--- |
| `pytest tests/unit tests/integration tests/security`, before | MOCK | 2398 passed, 97 skipped, 2 xfailed, **0 failed** | `raw/fix-agent-resume-baseline-pytest.txt` |
| Same, after | MOCK | 2429 passed, 95 skipped, 3 xfailed, **0 failed** | `raw/fix-agent-resume-full-pytest.txt` |
| `lint-imports` | - | 3 kept, 0 broken | `raw/fix-agent-resume-lint-imports.txt` |
| UI `npm run build` (includes the type check) and `npm run lint` | - | clean | not saved |
| UI `test:e2e` specs (mocked API) | MOCK | 21 passed, **1 failed** (not caused by this change, see below) | `raw/fix-agent-resume-ui-e2e.txt` |
| UI `test:e2e:builder` specs (real backend) | MOCK | 71 passed | `raw/fix-agent-resume-ui-builder.txt` |

- **Counts:** 30 new Python tests: 22 engine, 4 Slack/email text, 1 retention, 3 through the real app (accept and stop
  from Slack, argument lookup). Plus 2 new UI tests for the review card.
- **2 fewer skips, 1 more xfail:** the UI packages were installed between the two runs, so two existing tests in
  `tests/security/audit_5_7a/test_a9_web_ui.py` that need them stopped being skipped. This is inferred from their skip
  condition and the counts; the baseline log does not list its skips.
- **The failing UI test** is `6.4 Sign-in` (`management.spec.ts`). On the unchanged UI from `008b80a` it failed 8 of 8
  runs (`raw/fix-agent-resume-ui-original-64.txt`); on this branch it failed 5 of 8. Not fixed here.
- **Browser:** Playwright's pinned Chromium is not installed here, so both UI runs used an older installed build (1255)
  through a throwaway config. CI uses the pinned one.
- In the raw logs, the Windows user name is replaced with `USER` and colour codes are removed.

## (d) Report-only answers and known gaps

Probe output: `raw/fix-agent-resume-probes.txt` (MOCK). None of this was fixed.

1. **Does `resume()` re-run an agent whose failure an `error_handler` already handled? Yes.** In the probe the agent
   started once before and once more after the resume, and sent an email the second time. If it had already sent
   something, it now waits for a person instead.
2. **Can an agent thread keep sending after its node timed out? Yes.** With a 1 s timeout there were 0 sends when the
   run returned and 1 send 4 s later, with and without an `error_handler`. The probe set the timeout in the test,
   because the agent step has none by default and its config does not allow one. The probe ran without a worker lease.
   A send that lands just after `resume()` has checked is therefore not caught.
3. **Also found:** retention does not clear `args` in `sink_intent` and `tool_called` events until the run is deleted.

Other limits:
- Accepting a review does not recover the agent's answer.
- If the agent's failure had an `error_handler`, accepting also lets the agent's normal next steps run.
- The runtime does not run loops today, so the "earlier finished pass" test uses a hand-written event log.
- The Slack click reply still says "Approved." or "Rejected."; the updated message has the review wording.

## (e) Reproduce

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe -m pytest tests/unit/agentos/flows/test_agent_resume_duplicate_send.py -v
.\venv\Scripts\python.exe -m pytest tests/integration/server/test_send_review_api.py -v
```

To see the old behaviour, check out `ccf4c3e` (tests only, no fix) and run the first test file. One of the
failures there has another cause: that test's approval gate config was only corrected in the fix commit.

## (f) PR and CI

Not opened yet: `gh` is not signed in on this machine. CI has not run.
