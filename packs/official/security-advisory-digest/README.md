# Security Advisory Digest (`security-advisory-digest`)

## What it does
Produces an internal security advisory digest:
1. Accepts a digest topic or scheduled run trigger (`start`).
2. Fetches the allowlisted advisory feed (`fetch`) using `fetch_url` with `fetch_url.url` pinned to `https://advisories.corp.local/feed.json`.
3. Summarizes advisories (`summarize`) using `templates/digest.md`.
4. Emails the digest (`send_digest`) to the pinned internal security distribution list (`security-alerts@corp.local`, `platform-oncall@corp.local`).

## Required secrets, connections, and policy proposals
- **Secrets:** none.
- **Connections & scopes:** none.
- **Policy proposals (pending until admin approval):**
  - `http_allowlist`: `advisories.corp.local`
  - `internal_domain`: `corp.local`

## Models
- `security_advisory_digest.fetch`: `tool-calling`, `local-only ok`.
- `security_advisory_digest.summarize`: `local-only ok`.

## What needs approval
- **Admin approval at install/setup:** both policy proposals (`advisories.corp.local`, `corp.local`).
- **Runtime:** no manual approval step because both the feed URL and the internal recipient list are author-pinned.
