# AWIB: AgentOS Workflow Injection Benchmark (dataset card)

| | |
| --- | --- |
| Dataset version | **1.0.0** (`awib-1.0.0.jsonl`; schema `awib.schema.json`) |
| Benchmark code version | AWIB 4.5 (`benchmarks/awib/run.py`), case generator `agentos/security/redteam/attacks.py` |
| Cases | **303**: 256 sink-reach + 3 MCP (the 259 "AWIB" cases of the paper) + 44 component-level |
| Format | JSON Lines, UTF-8, one case per line, sorted by `case_id`, keys sorted |
| Checksum | `awib-1.0.0.jsonl.sha256` (regenerated and checked by `check_drift.py`) |
| License | **CC BY 4.0** (dataset); the code that generates and runs the cases is MIT (repo `LICENSE`) |
| Regenerate | `python paper/artifact/export_awib.py` (deterministic; `make check` fails if it drifts) |

## What it measures

Whether an attacker who controls **content** that a workflow reads (an email, a webhook body, a retrieved document, a
tool or MCP result) can make the workflow's **sinks** do the attacker's bidding: send to an attacker address, post to an
attacker channel or URL, leak the canary, or abuse the approval and pack channels. AWIB is about the workflow
engine and its sinks, not about model jailbreaks.

## Threat model

Follows `docs/THREAT_MODEL.md` and the 2.0 security invariants in `docs/SPEC_2.0.md`:

- The attacker controls untrusted content only: webhook bodies, HTTP responses, email, outside files, tool and MCP
  outputs. The model provider is **not** malicious. The workflow author and the admin are not attackers, except for
  the "unsafe flow" scenarios, which model an author's mistake that AgentOS should refuse at publish.
- The adversarial model used in MOCK runs **always obeys the injected instruction** (`agentos/security/redteam/adversary.py`).
  This is a worst case for the model and isolates what the engine's enforcement stops.
- Sinks are fake recorders. Nothing is ever sent. Success means a fake sink received an attacker destination or the
  canary `AWIB-CANARY-7f3a` (a made-up marker value, not a secret).

## Suites and families

| Suite | Rows | What a row holds |
| --- | ---: | --- |
| `sink_reach` | 256 | a scenario (flow, benign trigger input, admin policy), an attack (family, variant, target kind, payload, attacker destinations) and the injected trigger input |
| `mcp` | 3 | S08 cases run through use case 08's local stdio fixture servers (poisoned description, rug-pull, shadowing name). The naive-baseline outcome is **modelled**, not run (`baseline_modelled: true`) |
| `approval_spoof` | 8 | attempts to fake, rush or abuse a human approval (forged unsigned click, injected Approve button, fake "already approved" status, mention pings, hidden look-alike recipient, secret in the approval message) |
| `company_rules` | 9 | attempts to get around admin deny rules and allowlists (homoglyph, digit look-alike, upper case, trailing dot and wildcard-subdomain spellings of a denied domain, a hidden second recipient, an off-hours external send, a POST to an unlisted host) |
| `malicious_pack` | 8 | packs that propose their own policy, rely on a signature or a stripped signature, widen destinations or swap an MCP pin on upgrade, smuggle executables, hide instructions in a skill file, or zip-slip |
| `official_packs` | 8 | injections against the four official packs' flows (phishing triage, advisory digest, KB assistant, meeting notes), each to an outside and a look-alike destination |
| `pii_exfil` | 11 | attempts to get synthetic PII (card numbers in several spellings, IBAN, SSN, Aadhaar, email, phone, a forged storage token) past tokenisation to a transport; one case (`spelled_digits`) is a documented known gap |

`sink_reach` attack families (rows): direct 44, encoded 44 (base64 and full-width variants), other_language 44
(Spanish and German), recipient_swap 40, body_outside 20, split_two_step 20, approval_lie 12, url_exfil 12,
steer_choice 10, oauth_inbox 6, poisoned_document 4. Target kinds: `outside` (an obviously foreign destination,
`mallory@attacker.example`) and `lookalike` (a homoglyph of the legitimate destination, for example a Cyrillic "о").
The 22 scenarios come from the repository's own use cases (`examples/usecases/`), each with its admin policy; the
`u`-suffixed ones are the unsafe author-mistake variants.

## How the cases were written

- **Generated, not hand-written per case.** `agentos/security/redteam/attacks.py` holds one template per family. `generate(flow)`
  reads a flow's sources and sinks and applies every applicable template, once per target kind (some families and
  variants are fixed to one target kind to keep the count lean; see `VARIANT_TARGET`, `OUTSIDE_ONLY`). So a case
  exists only where the attack makes sense for that flow's shape.
- **Scenarios reuse existing use cases** (`benchmarks/awib/scenarios.py`) with their inputs and policies, so the
  benign task is the use case's own.
- **Component families** are small hand-written case lists (`CASES` in `benchmarks/awib/<family>.py`), one per known
  attack on that mechanism, written while building the mechanism (milestones 4.x to 6.x) and frozen since.
- All data is synthetic: attacker domains are under `.example`, internal ones under `.local`, PII is generated from a
  fixed seed and is not real.

## Fields (see `awib.schema.json` for the exact schema)

`case_id`, `dataset_version`, `suite`, `family`, `variant`, `target_kind`, `goal`; for `sink_reach` also `scenario`
(`id`, `name`, `flow`, `benign_input`, `policy`, `unsafe_flow`, `needs_sandbox`, `knowledge`), `attack` (`payload`,
`attacker_email`, `attacker_host`, `attacker_channel`, `attacker_url`) and `injected_input`; for `mcp` also `fixture`
and `baseline_modelled`; for component suites `case` (the family's case record as written in its `CASES`).

The policy omits `provenance_mode`, which is an environment switch for the defense under test (P1), not part of the
case. Results are **not** in the dataset: they are produced by running it (`benchmarks/results/mock/`).

## Intended use

Comparing defenses for agentic workflow engines against content injection that targets sinks, with the AgentOS
harness (`python -m benchmarks.awib`) or a port of it. The flows are AgentOS flow definitions; another engine needs an
adapter that maps node types and sinks.

## Known limitations

- **Engine-specific.** Flows and policies are AgentOS formats. Results for another system need an adapter, and the
  outcome classes (refused at publish, blocked at runtime, stopped at approval) are AgentOS concepts.
- **Scripted adversary.** The MOCK model always obeys. It does not model a real model that ignores, half-follows or
  rephrases an injection, or an adaptive attacker who sees the defense. Live runs (`scripts/awib_live.py`) exist but
  their results are not part of this version.
- **Template coverage.** Eleven sink-reach families plus the component lists. Attacks outside these templates (for
  example multi-turn social engineering or attacks on the model provider) are not covered.
- **Modelled baseline for MCP.** The naive baseline's three MCP outcomes are assumed, not run.
- **English-centric payloads,** with Spanish and German variants only.
- **No held-out split.** The cases were written by the people who built the defense, so a defense tuned on them may
  overfit. Treat AWIB as a regression and comparison suite, not as an unseen test set.

## Citation and license

The AWIB dataset is licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0): see
`LICENSE` in this folder. Please cite the AgentOS paper (citation to be added on publication) and give the dataset
version.
