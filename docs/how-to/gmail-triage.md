# Gmail phishing triage

Goal: every new message in a Gmail inbox (for example `phishing-reports@`) is classified, and suspicious ones open a
ticket for the security team after a human approves. Built from the official `phishing-triage` pack.

!!! warning "Verification status"
    The pack and the Gmail connection are tested against a **local fake OAuth provider and fake senders (MOCK)**.
    They have **not** been run against Google itself yet. See [OAuth connections (details)](../INTEGRATIONS.md).

## 1. Connect Gmail (admin)

1. In the Google Cloud console create an OAuth client of type **Web application** and enable the Gmail API.
2. Register the redirect URI shown in **Settings → Connections** exactly (local default
   `http://127.0.0.1:8000/api/v2/oauth/callback`).
3. **Settings → Connections → Provider app**: paste the client ID and secret (the secret is write-only and stored in
   the vault).
4. Connect with purpose **read** (scope `gmail.readonly`). Send and read are separate connections.

## 2. Install the pack

**Packs → Official → Phishing Triage → Preview → Install** (see [Install a pack](packs.md)). In the setup wizard:

- add `MAIL_GATEWAY_TOKEN` (vault) if you want the sender-blocking step,
- optionally link the Gmail **read** connection so the flow starts from an **inbox trigger**,
- approve the proposals `internal_domain: corp.local` and `http_allowlist: mail-gateway.corp.local` (use your own
  domain and gateway),
- pick a model for the summarise step (a local model is fine).

## 3. What the flow does, and why it is safe

1. The inbox trigger starts one run per new message. The whole message is **untrusted**.
2. A **quarantined extraction** step reads it and may output only constrained fields: `verdict`
   (enum), `sender_domain_trusted` (bool), `needs_block` (bool), `ticket_ref`. Invalid output falls back to
   `suspicious`. See [Declassification](../concepts/declassification.md).
3. A summary of indicators is written from a template. It stays untrusted.
4. Opening a SOC ticket (`send_email` to a pinned internal address) and blocking the sender (`http_request` to the
   allowlisted gateway) each wait at their **own approval**.

An attacker who writes the email can at most push the verdict one way or the other. They cannot change who gets
the ticket, which URL is called, or skip the approvals.

## 4. Try it without Gmail

The pack's use case runs the same flow with a webhook and fake senders, no keys:

```bash
AGENTOS_MOCK_LLM=1 python examples/usecases/22-pack-phishing-triage/run.py
```

On Windows PowerShell set `$env:AGENTOS_MOCK_LLM="1"` first, then run the script with `.\venv\Scripts\python.exe`.
