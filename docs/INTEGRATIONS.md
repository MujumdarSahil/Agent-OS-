# Integrations: OAuth connections (AgentOS 2.0, milestone 5.1)

Connect Gmail, Outlook, a Slack app or GitHub **once**, then use the connection from flows through the same sink and
trigger rules as SMTP and Slack webhooks. You register **your own** app at each provider (AgentOS ships no shared
client id), and AgentOS stores the client secret and every token **encrypted in the vault**. Tokens never appear in
the UI, API responses, run state, events, logs, audit entries, telemetry or backups (the vault entries in a backup
stay encrypted).

Design and threat model: [docs/evidence/5.1.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/5.1.md).

| Provider | Status in this build | What it does |
|---|---|---|
| Google (Gmail) | **Implemented, tested against a local fake provider** (MOCK); not yet run against Google itself | `send_email` via the Gmail API; Gmail inbox trigger |
| Slack app | **Implemented, tested against a local fake provider** (MOCK); not yet run against Slack itself | `send_slack` via `chat.postMessage` (bot token) |
| Microsoft 365 | **Implemented, tested against a local fake provider** (MOCK); not yet run against Microsoft itself | Outlook send via Graph `sendMail`; Outlook inbox trigger (Graph delta; attachments are not fetched yet) |
| GitHub | **Implemented, tested against a local fake provider** (MOCK); not yet run against GitHub itself | `github_issue` sink (issue or comment) to admin-allowlisted repositories |
| Generic OAuth2 | **Implemented, tested against a local fake provider** (MOCK) | `http_request` with `auth: {connection: ...}` |

## 0. GitHub repositories and generic APIs (admin configuration)

`github_issue` writes only to repositories listed in `agentos.config.yaml`, each with the connection to use:

```yaml
security:
  github_repos:
    acme/support: {connection: conn_0123456789abcdef, internal: false}   # public: untrusted text refused
    acme/internal-notes: {connection: conn_0123456789abcdef, internal: true}
```

The repository must be pinned (or otherwise trusted) in the flow and match an entry exactly. Look-alikes such as
`acme/supp0rt` or a Cyrillic `о` are refused, and the refusal names the repository they imitate. A generic OAuth2 API
is called only by an `http_request` node with a **pinned** URL whose host is on `security.http_allowlist`. Its
provider URLs must be https and pass the network guard (no private addresses).

## 1. The redirect URI

AgentOS uses exactly one redirect URI and never accepts one from a request:

- Local (default): `http://127.0.0.1:<port>/api/v2/oauth/callback` (port = `AGENTOS_PORT`, default 8000), e.g.
  `http://127.0.0.1:8000/api/v2/oauth/callback`.
- Server: set `AGENTOS_PUBLIC_URL=https://agentos.example.com` (must be `https://`; the server refuses to start
  otherwise). The redirect URI is then `https://agentos.example.com/api/v2/oauth/callback`. This also switches on
  server mode (INSTALL.md section 3a): the callback must reach AgentOS with that host (directly or as
  `X-Forwarded-Host` from a trusted proxy). The Host of the request that starts the connection never changes the
  redirect URI (Host-header poisoning test: `tests/integration/server/test_server_mode_6_6pre.py`).
- Loopback test: `AGENTOS_PUBLIC_URL=http://127.0.0.1:8000` (or `http://localhost:...`) is accepted; any other
  `http://` public URL is refused.

**Settings > Connections** shows the exact value to register. Register it character for character.

## 2. Google (Gmail)

1. Open the Google Cloud console, create (or pick) a project, and enable the **Gmail API**.
2. Configure the **OAuth consent screen** (internal for a Workspace org, or external with test users).
3. Under **Credentials**, create an **OAuth client ID** of type **Web application**.
4. Add the redirect URI from section 1 under **Authorized redirect URIs**.
5. Copy the client ID and client secret into **Settings > Connections > Provider app** (provider: Google). The
   secret is write-only.

Scopes AgentOS requests, per connection purpose (minimal; send and read are separate):

| Purpose | Scopes requested | Required back |
|---|---|---|
| send | `openid email https://www.googleapis.com/auth/gmail.send` | `gmail.send` |
| read | `openid email https://www.googleapis.com/auth/gmail.readonly` | `gmail.readonly` |
| send and read | both of the above | both |

`openid email` only identifies the account. AgentOS asks for offline access (a refresh token) and never uses
`include_granted_scopes`. If the user unticks a scope on the consent screen, the connection is saved as
**insufficient scopes** and cannot be used until it is re-authorized.

## 3. Slack app

1. Create an app at the Slack API site (from scratch) in your workspace.
2. **OAuth & Permissions > Redirect URLs**: add the redirect URI from section 1. Slack requires https for redirect
   URLs; for a local test use the `AGENTOS_PUBLIC_URL` of an https deployment or tunnel.
3. **Bot Token Scopes**: `chat:write`, `channels:read` (nothing else).
4. Optional: enable **token rotation**. AgentOS then refreshes the bot token before it expires.
5. Copy the client ID and client secret into **Settings > Connections > Provider app** (provider: Slack app).
6. After connecting, invite the bot to the channel (`/invite @your-app`) and create a **Notification channel** of
   type Slack with delivery **Slack app (OAuth connection)** and the Slack channel id (`C...`). The `internal` flag
   and the look-alike checks apply exactly as for webhooks.

## 4. Microsoft 365 (Entra ID)

1. In the Entra admin center, **App registrations > New registration**. Supported account types: **this
   organizational directory only** (single tenant) unless you really need multi-tenant.
2. **Redirect URI**: platform **Web**, the URI from section 1.
3. **Certificates & secrets**: new client secret (note its expiry).
4. **API permissions** (Microsoft Graph, delegated): `User.Read` and, per purpose, `Mail.Send` and/or `Mail.Read`.
   `offline_access` is requested so AgentOS can refresh.
5. In AgentOS, create the provider app with your **tenant id or domain**. `common` is accepted only if you type it
   explicitly (multi-tenant).

Microsoft has no per-token revocation endpoint: **Disconnect** deletes the tokens in AgentOS, and you also remove the
grant under *My Apps* or the enterprise application in Entra.

## 5. GitHub

1. **Settings > Developer settings > OAuth Apps > New OAuth App** (or a GitHub App with user tokens).
2. **Authorization callback URL**: the URI from section 1.
3. Copy the client ID and a generated client secret into AgentOS (provider: GitHub).
4. Scope: `public_repo` by default. An admin may choose `repo` (private repositories) on the provider app.
5. Flows may only write to repositories on the policy allowlist (`github_repos`).

## 6. Using a connection

- **Email**: Connect > Notification channels > Email, delivery **Gmail / Outlook (OAuth connection)**. From is the
  connected account. Every rule of the email channel (allowed recipient domains, use for flows, staging mapping,
  header and size checks) and every flow rule (recipient labels, look-alike detection, pinned arguments) applies
  unchanged. Staging, draft, manual and test runs never send through the connection.
- **Slack**: section 3, step 6.
- **Inbox trigger**: add an **inbox_trigger** node, pick a connection with purpose *read* or *send and read*, and set
  the confidentiality of incoming mail and the attachment cap (default 5 MB, max 10). Each new message starts one
  run. Its content is **UNTRUSTED**: anyone can email you, so an email cannot choose a recipient, a URL or a tool
  argument. The first poll only records the current position (no backfill).
- **Who may use a connection**: its creator, users an admin shared it with, and admins. Publishing a flow that names a
  connection is refused for anyone else.
- **Offline mode**: providers are public endpoints, so every OAuth call is refused with a clear message.
  `agentos doctor` lists connections by name and status only.

## 7. Troubleshooting

| Message after Connect | Meaning |
|---|---|
| `state_wrong_session` | The callback reached a different browser or login session than the one that started it. Start again in one browser. |
| `state_expired` | More than 10 minutes passed. Start again. |
| `state_unknown` | The authorization was already used (or never issued). Start again. |
| `exchange_failed` | Wrong client secret, or the redirect URI registered at the provider differs from AgentOS's. |
| `insufficient_scopes` | Not every permission was granted. Re-authorize and accept all requested permissions. |
| status **needs re-authorization** | The refresh token was revoked or expired at the provider. An alert `oauth_reauth_required` was raised. Re-authorize. |
