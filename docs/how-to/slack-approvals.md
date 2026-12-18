# Slack approvals

Goal: approval requests from a flow appear in an internal Slack channel with Approve / Reject buttons, and only
linked AgentOS approvers can decide.

!!! warning "Verification status"
    Implemented and tested against **local fakes only (MOCK)**. Not yet verified against a real Slack workspace.

## Steps (admin)

1. **Create a Slack app** in your workspace with bot scopes `chat:write` and `channels:read`; enable OpenID Connect
   (scope `openid`) if users should link themselves. Register the redirect URL shown in **Settings → Connections**.
2. **Settings → Connections:** add the Slack provider app (client id + secret, stored in the vault) and connect it
   with purpose **send**.
3. **Settings → Notification channels:** add a Slack channel with delivery **connection**, the channel id (`C...`),
   and tick **internal**. Requests are refused for webhook channels and channels not marked internal.
4. **Settings → Integrations:** choose the Slack app and one interactivity transport:
    - **HTTP** if the server is reachable from the internet: set `AGENTOS_PUBLIC_URL`, paste the signing secret
      (write-only), and point the Slack app's Interactivity Request URL at
      `<AGENTOS_PUBLIC_URL>/api/v2/integrations/slack/interactions`.
    - **Socket Mode** for local installs without a public URL: paste an app-level token with `connections:write`.
5. **Link approvers:** each approver uses **Link my Slack account**, or an admin maps Slack user ids to AgentOS users.
   An unlinked Slack user gets a "not linked" reply and nothing is decided.
6. **Per flow:** flow editor → **Approvals** → choose the channel, who may approve and the expiry.

## What is protected

- Every click goes through the same server-side decision as the AgentOS UI: role, per-flow approvers, separation of
  duties, expiry, look-alike confirmation, audit.
- Requests from Slack are signature-checked (HMAC, less than 5 minutes old, each accepted once).
- Untrusted values are shown in an escaped code block, so they cannot ping `@channel` or look like a status line.
  `secret` values are never posted.

Full details, email approvals and the audit events: [Remote approvals (details)](../APPROVALS.md).
