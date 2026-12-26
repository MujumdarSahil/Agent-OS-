# Install a pack

A **pack** is a ready-made workflow: flows, prompt templates, knowledge-base seed documents, flow tests, and the
policy it would need (proposed, never applied automatically). Verified in **MOCK** mode only.

## Steps

1. **Packs** page → **Official** gallery (or upload an `.agentpack` file).
2. **Preview.** Before anything is installed you see the signature state, every sink and destination each flow can
   reach, and the static security check under your *current* policy and under the proposed policy.
3. **Install.** Flows arrive as **drafts**. Policy proposals (for example "treat `corp.local` as internal", "allow
   `mail-gateway.corp.local`") arrive as **pending**. MCP servers arrive disabled.
4. **Setup wizard.** Add the secrets the pack names (stored in the vault), link connections if needed, and pick a model
   for each step that needs one.
5. **Admin approves proposals** one by one in the wizard. Nothing is trusted until then.
6. **Run the pack's tests** from the flow's **Tests** tab, then **Publish** through the normal security check.

## What a pack can never do

- Activate its own policy, allowlists or trusted-tool flags.
- Publish a flow, or skip the static check.
- Run scripts on install. An upgrade that widens permissions (a new sink, destination or scope) needs re-approval.

A signature proves **who** published a pack, not that it is safe; that is why every install goes through preview,
pending proposals and the normal publish gate.

## Official packs

`phishing-triage`, `kb-assistant`, `security-advisory-digest`, `meeting-notes-to-tasks`, `soc-alert-triage`. What each needs:
[Official packs (details)](../OFFICIAL_PACKS.md). Format, signing, upgrades and Agent Skills import:
[Packs format (details)](../PACKS.md).

!!! note "The CLI `agentos pack install` is the deprecated v1 installer"
    v2 packs install through the server (the Packs page or `POST /api/v2/packs/install`), so every safety step
    above applies. See the [CLI reference](../reference/cli.md).
