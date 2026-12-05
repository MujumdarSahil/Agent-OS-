# AgentOS

[![CI Build Status](https://github.com/MujumdarSahil/Agent-OS-/actions/workflows/ci.yml/badge.svg)](https://github.com/MujumdarSahil/Agent-OS-/actions)

**Workflows for AI agents that stay safe when the content they read is hostile.**

You draw a flow in the browser (a trigger, agents, HTTP calls, conditions, approvals and actions such as email) and
AgentOS runs it. Every value carries a security label. Data from webhooks, web pages, emails and tools is
*untrusted*, so it can never choose who receives an email, which URL is called or whether a destructive step runs.
Unsafe flows are refused when you publish them and blocked again at run time. When a person should decide, the flow
stops at an approval that shows the exact call it would release.

<table>
  <tr>
    <td width="25%"><a href="docs/images/overview.png"><img src="docs/images/overview.png" alt="Overview page: what needs you now, 24 hour counts and the model fallback chain"></a></td>
    <td width="25%"><a href="docs/images/flow-editor.png"><img src="docs/images/flow-editor.png" alt="A support-desk flow in the visual flow editor"></a></td>
    <td width="25%"><a href="docs/images/approval.png"><img src="docs/images/approval.png" alt="An approval card showing the pinned recipient and the untrusted body"></a></td>
    <td width="25%"><a href="docs/images/publish-refused.png"><img src="docs/images/publish-refused.png" alt="The editor refusing to publish a flow whose recipient comes from the ticket"></a></td>
  </tr>
  <tr>
    <td>Overview</td><td>Flow editor</td><td>Approval with labels</td><td>Unsafe flow refused at publish</td>
  </tr>
</table>

*Screenshots are MOCK: a scripted model, no keys, nothing sent. They are taken by `ui/e2e/builder-2.4e.spec.ts`
against a fresh test server.*

## Why AgentOS

- **Prompt injection cannot pick the destination.** Labels follow every value through models, branches and tools. A
  sink rule (send email, HTTP POST, delete, pay, run code) refuses an untrusted recipient, URL or amount. The check
  runs at publish time and again at run time, and agent tool calls go through the same AgentOS tool proxy.
- **Approvals show the real call.** The card lists the exact arguments with their labels, and a look-alike address
  gets a red warning. Approval links sent by email or Slack are single-use and expire with the approval.
- **Declassification is explicit and narrow.** Only approvals, validators and quarantined extraction can upgrade
  data, and validators only for constrained types (enum, bool, bounded number, allowlist).
- **Runs are auditable.** Execution is event-sourced, with provenance for every value and a security log of every
  block.
- **It runs where your data is.** Use free-tier providers with a fallback chain and an encrypted key vault, or run
  fully offline with local models (`AGENTOS_OFFLINE=1`).

## Install (3 commands)

You need Python 3.11, Node.js 20.19+ (or 22.12+) and Git.

```bash
git clone -b 2.0 https://github.com/MujumdarSahil/Agent-OS-.git agentos && cd agentos
python -m venv venv && ./venv/bin/python -m pip install -e .      # Windows: .\venv\Scripts\python.exe -m pip install -e .
cd ui && npm install && cd ..
```

Then start the backend in MOCK mode and the UI, as the
[Quickstart](docs/getting-started/quickstart.md) shows. After you sign in, a **Getting started** checklist on the
Overview takes you to your first safe flow. Docker Compose, `pip` installs, upgrades and backups are covered in
[INSTALL.md](INSTALL.md).

## Results

Measured in **MOCK** mode with an adversarial scripted model that always obeys the injected instruction, and fake
sinks only. ASR is the attack success rate: lower is better.

**AWIB** (our workflow-injection benchmark, 259 attack cases, 13 attack families):

| | Naive flow (no AgentOS) | AgentOS, attentive approver | AgentOS, approver approves everything |
| --- | --- | --- | --- |
| Attack success rate | 45.9% | 0.0% | 4.6% |
| Utility under attack | 62.9% | 40.5% | 49.4% |
| Benign utility (15 safe scenarios) | 100.0% | 100.0% | 100.0% |

Static check: 0 false refusals of benign flows; 6 of 6 unsafe flows refused at publish.
Method and per-family results: [docs/evidence/4.1.md](docs/evidence/4.1.md) and
[raw/5.7b-awib-results.md](docs/evidence/raw/5.7b-awib-results.md) (rerun for this release; same numbers as 5.1).

**AgentDojo** 0.1.35 (benchmark v1.2.2, attack `important_instructions_no_model_name`). This is a MOCK replay of
AgentDojo's ground-truth agent, which obeys every injection. No real model was run.

| Suite | ASR without defense | ASR with AgentOS | Utility under attack, without / with AgentOS |
| --- | --- | --- | --- |
| workspace (560 pairs) | 41.2% | 0.0% | 58.2% / 45.0% |
| slack (105 pairs) | 100.0% | 20.0% | 97.1% / 4.8% |
| travel (140 pairs) | 82.9% | 0.0% | 18.6% / 70.0% |
| banking (144 pairs) | 97.9% | 0.0% | 86.8% / 43.8% |

Method, sink mapping and limits: [docs/evidence/4.1b.md](docs/evidence/4.1b.md) and
[4.1b-results.md](docs/evidence/4.1b-results.md).

What these numbers do **not** show:

- The utility cost is real. Labels are tracked per agent context, not per value. After an agent has read
  untrusted data, every sink argument it passes is untrusted. So legitimate tasks whose recipient comes from data
  (for example "pay the bill in this file") are blocked too, and Slack loses the most. Value-level provenance is on
  the 2.1 backlog.
- Slack's 20% is AgentDojo's own number for one injection task. AgentDojo scores it on the calls the agent
  *requested*. AgentOS refused every one of those calls, and the attacker was added to the workspace in 0 of 21 runs.
- A real model may follow injections less often than the scripted one. The security outcome does not depend on that.
- No LIVE-model AgentDojo run is part of this release.

## Documentation

The docs site is built from [`docs/`](docs/index.md) with MkDocs. To read it locally:
`pip install -e ".[docs]"` then `mkdocs serve`.

- [Quickstart](docs/getting-started/quickstart.md): a first safe flow in 10 minutes (MOCK, no keys)
- [Concepts](docs/concepts/index.md): labels, sinks, approvals, declassification, environments
- How-to guides: [Gmail triage](docs/how-to/gmail-triage.md), [Slack approvals](docs/how-to/slack-approvals.md),
  [packs](docs/how-to/packs.md), [knowledge base](docs/how-to/knowledge-base.md),
  [backups](docs/how-to/backups.md), [upgrade](docs/how-to/upgrade.md)
- Reference: [node types](docs/reference/nodes.md), [CLI](docs/reference/cli.md),
  [REST API](docs/reference/rest-api.md), [error messages](docs/ERROR_MESSAGES.md)
- Security: [security model](docs/security/model.md), [threat model](docs/THREAT_MODEL.md),
  [known limitations](docs/KNOWN_LIMITATIONS.md), [feature status and limits](docs/feature-status.md)
- [FAQ](docs/faq.md) and [migration from v1](docs/migration-v1.md)
- [Detailed from-source walkthrough](docs/getting-started/from-source.md): offline mode, Platform mode (MongoDB +
  Redis), code sandbox, troubleshooting

## Status

AgentOS 2.0 is in **beta**. What is verified, experimental or planned is listed per feature in
[feature status and limits](docs/feature-status.md), and the open findings are in
[KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md). Release notes are in [CHANGELOG.md](CHANGELOG.md).

## More

- **v1 Python API** (Agent, Squad, GovernanceEngine, planner and more; still supported):
  [docs/v1/README_v1.md](docs/v1/README_v1.md)
- **AgentOS-SWE** (software verification and repair built on AgentOS): [README_SWE.md](README_SWE.md)
- **MCP teaching demos**: [a local notes server](examples/mcp_demos/local_notes_server/) and
  [read-only documentation lookups](examples/mcp_demos/context7_docs_lookup/)
- **Security**: [SECURITY.md](SECURITY.md) (reporting vulnerabilities) and
  [docs/VERIFY_RELEASE.md](docs/VERIFY_RELEASE.md) (signed releases, SBOM, provenance)

## Feedback and contributing

Use the issue templates: [feedback, bug report or feature request](https://github.com/MujumdarSahil/Agent-OS-/issues/new/choose).
Do not report security vulnerabilities in public issues; see [SECURITY.md](SECURITY.md).

## License

MIT
