# Phishing Triage (`phishing-triage`)

## What it does
Implements the AgentOS SPEC phishing-triage reference workflow:
1. Ingests an untrusted email payload via `webhook_trigger` (`inbox`).
2. Runs `quarantined_extraction` (`extract`) to produce strictly constrained fields (`verdict`, `sender_domain_trusted`, `needs_block`, `ticket_ref`), falling back to `suspicious` / `needs_block: false` on malformed output.
3. Summarizes indicators using `templates/triage.md` (`summarize`, untrusted).
4. Routes non-benign messages through `ticket_approval` before emailing `soc@corp.local` (`create_ticket`), and routes `phishing` + `needs_block` messages through `block_approval` before calling `POST https://mail-gateway.corp.local/api/blocks` (`block_sender`). Suspicious content never reaches any sink unapproved.

> **Note on `inbox_trigger`:** `required_connections` lists Gmail (`gmail.readonly`) and Microsoft 365 (`Mail.Read`), but 5.3 `PackService.setup()` does not yet auto-bind an OAuth connection ID onto an `inbox_trigger` node. To poll a live mailbox directly, switch `inbox` to `inbox_trigger` and bind your connected `conn_<id>` in the flow editor after setup.

## Required secrets, connections, and policy proposals
- **Secrets:** `MAIL_GATEWAY_TOKEN` (vault credential sent in `X-Api-Key` to `mail-gateway.corp.local`).
- **Connections & scopes:** optional `google` (`gmail.readonly`) or `microsoft` (`Mail.Read`).
- **Policy proposals (pending until admin approval):**
  - `internal_domain`: `corp.local`
  - `http_allowlist`: `mail-gateway.corp.local`

## Models
- `phishing_triage.summarize`: any enabled model (`local-only ok`).

## What needs approval
- **Admin approval at install/setup:** both policy proposals (`corp.local`, `mail-gateway.corp.local`).
- **Human approval at runtime:** `ticket_approval` (before `create_ticket`) and `block_approval` (before `block_sender`).
