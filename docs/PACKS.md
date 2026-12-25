# Packs v2 and the SKILL.md importer (AgentOS 2.0, milestone 5.3)

A pack is a ready-made workflow: flows, prompt templates, knowledge-base seed documents, flow tests, and the list of
what it needs (secrets by name, OAuth connections, model capabilities, MCP servers, policy proposals). The experience
is **install → add your keys → connect accounts → choose models → run its tests → publish through the normal gate**.

> **A signature proves who published a pack, not that it is safe.** Nothing from a pack is trusted or enabled until
> an admin approves it. Design decisions and threat model: [docs/evidence/5.3.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/5.3.md).
> Verified in MOCK only (see the evidence report); use case: [examples/usecases/21-packs](https://github.com/MujumdarSahil/Agent-OS-/tree/2.0/examples/usecases/21-packs).

## What an install can and cannot do

| An install CAN | An install CANNOT |
|---|---|
| add flows as **drafts** (never published, never in production) | publish a flow or deploy it to an environment |
| add prompt templates (stored with the pack id, always untrusted text) | mark anything trusted |
| create a knowledge base with the seed documents (UNTRUSTED; confidentiality chosen in the install dialog) | change an existing knowledge base's confidentiality |
| store policy proposals as **pending** | activate an allowlist, internal domain, Slack channel, HTTP host or trusted-tool flag |
| register MCP servers **disabled** (admin review + hash pin on the MCP page) | start an MCP server or approve its tools |
| add the pack's flow tests | run anything outside test mode |
| (setup wizard) store the secrets you type in the vault | read or export any secret |

Each policy proposal needs its own admin approval (audited). Approved entries are merged over the admin YAML base into
the live policy; the YAML file is never rewritten.

## Who may do what

| Action | Role |
|---|---|
| preview, install a pack signed by a **trusted** publisher, setup wizard, upgrade, export, import a skill | builder |
| install / upgrade an **unsigned** or **unknown-key** pack (explicit confirmation required) | admin |
| approve / reject policy proposals | admin |
| add / remove trusted publisher keys | admin |
| uninstall a pack whose policy entries were approved | admin (builder otherwise) |
| a pack with an **invalid** signature (manifest edited after signing) | nobody |

## Format (`.agentpack`, schema `agentpack/2`)

A zip with:

- `manifest.json`: `schema`, `id`, `name`, `version` (semver), `publisher`, `description`, `license`,
  `min_agentos_version`, lists `flows`, `templates`, `kb_docs`, `flowtests`, `policy_proposals`, `required_secrets`
  (names + description), `required_connections` (provider + scopes), `model_requirements` (per flow node:
  `tool-calling`, `local-only`, `local-only ok`, ...), `mcp_servers` (command or URL + sha256 pin), and `files`: the
  sha256 and size of **every** file;
- the files it lists (JSON, Markdown, text only);
- optionally `signature.json`: Ed25519 over the canonical manifest (sorted keys, no extra whitespace, UTF-8).

**No executable files** (`.py`, `.js`, `.sh`, `.exe`, shebangs, binary headers ...). Custom code only runs through
the sandboxed `python_exec` agent tool (python_exec is never a flow step), and any code in a flow is shown in the preview.

The reader refuses, with a specific error code: absolute paths, `..`, backslashes, symlinks and special files,
duplicate or case-colliding names, too many files, files or totals above the caps, zip bombs (compression ratio),
files not listed in the manifest, listed files that are missing, and any hash mismatch.

v1 packs (`agentos pack inspect` / `verify`) stay readable. `agentos pack install` for v1 still works but is
deprecated: a v1 pack may contain Python tools that run with the agent's permissions.

## Install, upgrade, uninstall

1. **Preview** (Packs page, or `POST /api/v2/packs/preview` with the zip as the body): signature state, every flow's
   sinks and destinations, the static analyzer result **under the current policy and with the pack's proposals**
   (a flow that passes only with its own proposals is shown *blocked under the current policy*), templates and seed
   documents with instruction-smuggling findings, proposals as a diff against the current policy, what it needs.
2. **Install** (`POST /api/v2/packs/install`): drafts, templates, seed documents, pending proposals, disabled MCP
   servers. Unsigned / unknown-key: admin + `confirm_unverified=true`.
3. **Setup wizard** (`GET /api/v2/packs/{id}/models`, `POST /api/v2/packs/{id}/setup`): secrets into the vault,
   connections for the required providers, a model per node that satisfies the capability **and** T-13 (a node that
   may see secret data is offered local models only), then the pack's flow tests in test mode.
4. **Upgrade** (`POST /api/v2/packs/{id}/upgrade`): a diff per item. A new sink, destination, scope, policy proposal,
   MCP server or pin, model capability or code change **widens** permissions and must be re-approved
   (`reapprove=<item key>` for each); unchanged approved items stay approved; new proposals are pending.
5. **Uninstall** (`GET .../uninstall-preview`, `DELETE /api/v2/packs/{id}`): removes the drafts (a flow with published
   versions is kept), templates, flow tests and pending proposals, **deactivates** approved entries (the preview says
   whether the same allowance stays in effect from another source); MCP servers are disabled; run history stays.

## Signing and the trust store

```powershell
agentos pack keygen --out D:\keys\acme          # refuses a folder inside the repo or ~/.agentos
agentos pack build .\my-pack --output my-pack.agentpack
agentos pack sign my-pack.agentpack --key D:\keys\acme\pack_signing_key.pem
agentos pack verify my-pack.agentpack --trusted-key D:\keys\acme\pack_signing_key.pub
agentos pack inspect my-pack.agentpack
```

An admin adds the publisher's public key (`pack_signing_key.pub`, base64) on the Packs page or with
`POST /api/v2/pack-trust`. Removing a key makes its packs "signed by unknown key" again. The fingerprint shown is
always computed from the key that verified the signature.

## Writing a pack

A source folder with `manifest.json` (without `files`; `agentos pack build` computes the hashes) and the listed files:

```
my-pack/
  manifest.json
  flows/triage.json           # a flow as the API stores it; an llm/agent node may set config.template_id
  templates/triage.md         #   to a template path: its text goes into system_prompt (llm) or backstory (agent)
  kb/faq.md
  flowtests/triage.json       # {"cases": [ ...flow test cases... ]}
```

Use `POST /api/v2/packs/export` to turn an existing flow into a pack: vault references become `required_secrets`
(names only, the vault is never read), OAuth connections become `required_connections`, and the policy entries the
flow needs become proposals.

## Pack secrets

A pack only ever reads its own secrets:

- the setup wizard stores a secret as `pack.<pack id>.<NAME>` and installing rewrites the pack's flows to that name, so
  a pack never reads (or replaces) a vault entry of the same plain name;
- names AgentOS uses itself are refused at preview, install and setup: `slack_approvals.*`, `oauth.*`, `sso.*`,
  `scim.*`, `kms.*`, `notify.*`, `smtp.*`, `pii.*`, `wh_key_*`, `pack.*` and every LLM provider key name
  (`agentos/security/reserved_secrets.py`). A pack whose flow reads a secret it does not declare is refused too;
- a builder can set a secret once. Replacing an existing one needs an admin ("already set").

Packs installed before this change are migrated at server start: existing values are **copied** to the new names and
the draft flows are updated; the old entries are never changed or deleted. Reserved names are not copied. Flow
versions that were already **published** keep reading the old name until the flow is published again.

## Importing an Agent Skill (SKILL.md)

Upload a zipped skill folder (`SKILL.md` with YAML frontmatter `name` and `description`, then Markdown instructions;
optional `scripts/`, `references/`, `assets/`) on the Packs page or with `POST /api/v2/packs/import-skill`. Nothing is
fetched from URLs and nothing is executed. The result is an **unsigned pack draft** that goes through the same preview
and install path:

- the instructions become a prompt template for one agent node; the text is third-party content and is scanned for
  KB poisoning signals and **instruction smuggling** (zero-width / bidi characters, HTML comments, encoded blobs,
  "ignore previous", "send / forward / upload ... to ..."): every hit is shown with its file and line;
- `references/` and `assets/` text files become UNTRUSTED knowledge-base seed documents (other assets are listed as
  skipped);
- `scripts/*.py` become **disabled** nodes: a disconnected agent node whose only tool is the sandboxed `python_exec`
  (python_exec is an agent tool, never a flow step), with the code shown;
  shell and other scripts are listed as not convertible;
- capabilities the text mentions (email, Slack, HTTP fetch, file read/write, shell, Python, calculator) become
  proposed tools on the agent node with their normal sink rules; anything else (browser, database, git, payments ...)
  is listed as **not supported**, never guessed.

## Known gaps (5.3)

See the evidence report for the full list. In short: a `trusted_tool` proposal can be approved but has no runtime
effect yet (2.0 has no trusted-tool flag; every tool output is untrusted); the MCP binary sha256 pin is recorded and
compared on upgrade but not yet checked against the binary at launch; Slack channel proposals can only mark an
existing admin-configured channel internal.
