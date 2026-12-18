# Remote approvals: Slack and email (AgentOS 2.0, milestone 5.2)

Approvals can be decided from Slack or from an email link. Every decision still goes through the **same server-side
decide function** as the AgentOS UI: your role, the flow's approver rules, separation of duties, test-run guard,
expiry, the look-alike confirmation and the audit log all apply. Slack and email are only ways to *reach* that
function; they never decide by themselves. Design and threat model: [evidence/5.2.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/5.2.md).

Status: implemented and tested against local fakes only (MOCK). Not yet verified against a real Slack workspace,
Gmail or Outlook account; see "Known gaps".

## What an approver sees

- **AgentOS** (always): Work > Approvals, unchanged. Each card shows where the request was also sent and, after the
  decision, by whom and from which channel (`ui`, `slack`, `email`).
- **Slack**: a message in an internal channel with flow, version, environment, node, action, every argument with its
  labels (trusted/untrusted, confidentiality, provenance), look-alike warnings and expiry, plus Approve / Reject.
  Untrusted text is escaped and shown in a code block, so it cannot ping `@channel`, mention users, create links or
  look like a status line. **Secret** values are never sent (`[secret, view in AgentOS]`); **confidential** values are
  redacted unless the flow allows them for Slack. After a decision the message is replaced (who, when, result) and the
  buttons disappear; later clicks get "Already decided by X".
- **Email**: the same content (HTML escaped + plain text, no remote images) and a link to the AgentOS approval page.
  There is **no approve-by-reply** and **no one-click approve link**. The link opens a page that needs a normal login
  as an allowed approver; the decision is the normal CSRF-protected decide. A forwarded email therefore grants nothing.

## Set up Slack

1. **Create a Slack app** (api.slack.com/apps) in your workspace.
   - OAuth scopes (bot): `chat:write`, `channels:read`.
   - For "Sign in with Slack" (users linking themselves): enable OpenID Connect; scope `openid`.
   - Redirect URL: the AgentOS callback shown in Settings > Connections
     (`<AGENTOS_PUBLIC_URL>/api/v2/oauth/callback`, or the loopback address for local installs).
2. In AgentOS, **Settings > Connections** (admin): add the Slack provider app (client id + secret), then connect it
   with purpose `send` (this is the bot token AgentOS posts with; it lives in the vault).
3. **Settings > Notification channels** (admin): add a Slack channel with delivery **connection**, the connection from
   step 2, the Slack channel id (`C...`), and tick **internal**. Approval requests are refused for webhook channels and
   for channels not marked internal.
4. **Settings > Integrations** (admin): choose the Slack app, then pick ONE interactivity transport:
   - **HTTP** (server reachable from the internet): set `AGENTOS_PUBLIC_URL` to your https URL, paste the app's
     **Signing secret** (write-only, stored in the vault), and set the Slack app's Interactivity Request URL to
     `<AGENTOS_PUBLIC_URL>/api/v2/integrations/slack/interactions`. Requests are verified with the v0 HMAC-SHA256
     signature (constant-time), must be less than 5 minutes old, and each signed request is accepted once (replay
     cache shared by all workers). Body cap 64 KiB.
     Setting `AGENTOS_PUBLIC_URL` switches AgentOS into **server mode** (6.6-pre, INSTALL.md section 3a): the Slack
     request must arrive with that host (directly, or as `X-Forwarded-Host` from an `AGENTOS_TRUSTED_PROXIES` peer);
     any other host is refused with 400 before the signature is checked.
   - **Socket Mode** (local-first installs, no public URL): enable Socket Mode in the Slack app, create an app-level
     token with `connections:write`, paste it in Settings > Integrations (write-only, vault) and tick Socket Mode.
     AgentOS opens an outbound WebSocket only, reconnects with backoff, and uses the same handler as HTTP.
     Socket Mode runs only in the API process, never in `agentos worker` processes.
   - Optional: restrict to your workspace ids (`allowed_team_ids`).
5. **Link users**: each approver opens Settings > Integrations > **Link my Slack account** (Sign in with Slack; AgentOS
   keeps no Slack token), or an admin maps Slack user ids to AgentOS users there. A Slack user who is not linked gets an
   ephemeral "not linked" reply and nothing is decided. Unlinking takes effect at the next click.
6. **Per flow** (flow editor > **Approvals**): choose the Slack channel, who may approve (specific users and/or every
   approver / admin; empty = anyone with the approve permission, as before 5.2), the expiry (default 24 h) and whether
   confidential values may be shown.

## Set up email

1. Settings > Notification channels: an email channel via SMTP (host must pass the SMTP allowlist) or via a 5.1
   Gmail / Outlook connection.
2. An admin sets an **email address on each approver's user** (users without one cannot be recipients).
3. Flow editor > Approvals: choose the email channel and the recipients. Recipients must be AgentOS users who may
   approve that flow; external addresses are not possible. Rules are checked on save and again at send time.
4. Each recipient gets their own single-use 128-bit reference, stored only as a SHA-256 hash. The link is
   `<base URL>/approvals/r#<reference>`: the reference is in the URL **fragment**, which browsers never send to a
   server (it cannot appear in access logs, proxies or `Referer`). It expires with the approval and is closed as soon
   as anyone decides.

## Offline mode

Slack interactions (HTTP and Socket Mode), Slack posts and Gmail / Outlook sends are refused (public endpoints). SMTP
to an allowlisted private host still works. The approval is always still decidable in AgentOS.

## Audit

`approval.decide` entries carry `channel` (`ui`, `slack`, `email`) and the approval version; refused remote attempts
are audited with a reason (`unlinked`, `role`, `not_allowed_for_flow`, `expired`, `already_decided`, `test_run`,
`stale_version`). Also: `approval.requested`, `approval.settings.update`, `slack.link`, `slack.unlink`,
`slack.config.update`, `slack.interaction.refused`. No signature, token, reference or Slack payload is ever audited.

## Known gaps

See the "Known gaps" section of [evidence/5.2.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/5.2.md).
