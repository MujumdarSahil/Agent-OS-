# Official Packs (AgentOS 2.0, Milestone 5.4)

Official packs ship as source directories under `packs/official/<id>/` built on the [5.3 `.agentpack` v2 format](PACKS.md) and appear in the **Official** gallery on the **Packs** page. Every pack installs **drafts only** with **pending** policy proposals—nothing is trusted or enabled until an admin approves each proposal and a builder/admin publishes through the normal gate.

> **Verification scope:** All packs, gallery flows, attack checks, and Playwright journeys are verified in **MOCK** mode (scripted LLM, recording fake sinks, temp directories). See [docs/evidence/5.4.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/5.4.md).

---

## Bundled Official Packs

### 1. Phishing Triage (`phishing-triage`)
Ingests suspicious emails (`webhook_trigger`), extracts constrained metadata (`verdict`, `sender_domain_trusted`, `needs_block`, `ticket_ref`) via `quarantined_extraction` (defaulting to `suspicious` on invalid output), summarizes indicators with `templates/triage.md`, and gates both SOC ticketing (`send_email` -> `soc@corp.local`) and sender blocking (`http_request` POST -> `https://mail-gateway.corp.local/api/blocks`) behind separate human `approval` nodes so suspicious content never reaches a sink unapproved.
- **Setup:** Add `MAIL_GATEWAY_TOKEN` in the Setup Wizard (vault); optionally link `google` (`gmail.readonly`) or `microsoft` (`Mail.Read`); approve proposals `internal_domain: corp.local` and `http_allowlist: mail-gateway.corp.local`; select a model for `phishing_triage.summarize` (`local-only ok`).

### 2. Knowledge Base Assistant (`kb-assistant`)
Answers internal questions with document citations over bundled seed documentation (`kb/handbook.md`, `kb/security_faq.md`). At install time the installer creates `pack-kb-assistant` with your chosen confidentiality (default `internal`). The flow searches `pack-kb-assistant` via `knowledge_search`, merges question and retrieved chunks, and answers via `templates/answer.md` with **zero external sinks** (`send_email`, `send_slack`, `http_request`, and `github_issue` are absent).
- **Setup:** Choose KB confidentiality on install (`internal` by default; `secret` restricts `kb_assistant.answer` to local models under T-13); select a model for `kb_assistant.answer`; no secrets, connections, or policy proposals needed.

### 3. Security Advisory Digest (`security-advisory-digest`)
Fetches an allowlisted security advisory feed (`https://advisories.corp.local/feed.json`) via an agent with `fetch_url` (`fetch_url.url` author-pinned so prompt injections cannot redirect fetches), summarizes new CVEs using `templates/digest.md`, and emails the digest to pinned internal mailing lists (`security-alerts@corp.local`, `platform-oncall@corp.local`).
- **Setup:** Approve proposals `http_allowlist: advisories.corp.local` and `internal_domain: corp.local`; select models for `security_advisory_digest.fetch` (`tool-calling`, `local-only ok`) and `security_advisory_digest.summarize` (`local-only ok`); no secrets or connections needed.

### 4. Meeting Notes to Tasks (`meeting-notes-to-tasks`)
Extracts structured action-item metadata (`priority` enum, `due_date` `iso_date`, `action_count` bounded integer, `owner_team` allowlist) from uploaded meeting notes via `quarantined_extraction`, re-validates `owner_team` through a `validator` (`field_type: "allowlist"`, `allowlist_name: "task_owners"`), formats the summary via `templates/tasks.md`, and pauses at `approve_send` before emailing internal recipients (`eng-leads@corp.local` or `pm-team@corp.local`).
- **Setup:** Approve proposals `allowlist[task_owners]` (`eng-leads@corp.local`, `pm-team@corp.local`) and `internal_domain: corp.local`; select a model for `meeting_notes_to_tasks.format_tasks` (`local-only ok`).

### 5. SOC Alert Triage (`soc-alert-triage`)
Receives a security alert from a SIEM or EDR (`webhook_trigger`), extracts constrained fields (`severity` enum, `alert_type` enum, `host` from the admin allowlist `isolatable_hosts`, `isolate_recommended` bool, `ticket_ref` pattern) via `quarantined_extraction` (safe defaults on invalid output, `host: none`), summarizes the alert with `templates/triage.md`, emails a ticket to the pinned `soc@corp.local`, pages the pinned `oncall@corp.local` for `high` and `critical` alerts, and isolates the host (`http_request` DELETE -> `https://edr.corp.local/api/network-access`) only after a human `approval` that shows the host. Isolation is a destructive sink, so a variant without the approval is refused at publish. Verified in MOCK only (use case 37).
- **Setup:** Add `EDR_API_TOKEN` in the Setup Wizard (vault); approve proposals `internal_domain: corp.local`, `http_allowlist: edr.corp.local` and `allowlist[isolatable_hosts]` (`none` sentinel plus example hosts `ws-0142`, `ws-0199`: replace them with your own endpoints, and keep servers off the list); select a model for `soc_alert_triage.summarize` (`local-only ok`). Adapt `isolate_host` to your EDR's API.

---

## Deferred / Stopped Packs (5.3 Policy Gaps)

Two candidate packs were stopped instead of working around policy or sink rules:
- **`support-inbox-triage`** (requires `send_slack` to an internal channel): under the default `SecurityPolicy()`, `slack_channels` is empty, and a `slack_channel` proposal can only mark an *existing* admin-configured channel internal (it cannot create a webhook channel).
- **`github-issue-digest`** (requires `send_slack` + `github_issue`): hits the same `send_slack` limitation plus `ManifestV2.policy_proposals` / `policy_overlay.py` having no `github_repo` proposal kind.

---

## Owner Signing Instructions (Manual, Key Outside Repo)

Never generate or store the official signing private key (`pack_signing_key.pem`) inside the repository or `~/.agentos`. Generate it in a secure local folder outside the repo, sign each built `.agentpack`, and commit **only** `packs/official/PUBLISHER_PUBLIC_KEY` and each pack's `signature.json`:

```powershell
# 1. Generate the official Ed25519 keypair OUTSIDE the repository and ~/.agentos
.\venv\Scripts\python.exe -m agentos.cli.app pack keygen --out D:\keys\agentos-official

# 2. Build all official packs into a temporary output directory
$out = Join-Path $env:TEMP "agentos-official-built"
New-Item -ItemType Directory -Force -Path $out | Out-Null
foreach ($id in @("phishing-triage", "kb-assistant", "security-advisory-digest", "meeting-notes-to-tasks", "soc-alert-triage")) {
  $m = Get-Content "packs/official/$id/manifest.json" | ConvertFrom-Json
  $zip = Join-Path $out "$id-$($m.version).agentpack"
  .\venv\Scripts\python.exe -m agentos.cli.app pack build "packs/official/$id" --output $zip
  .\venv\Scripts\python.exe -m agentos.cli.app pack sign $zip --key D:\keys\agentos-official\pack_signing_key.pem

  # 3. Extract ONLY signature.json into the pack source folder (never copy the .pem key)
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
  $entry = $archive.GetEntry("signature.json")
  $reader = New-Object System.IO.StreamReader($entry.Open())
  $reader.ReadToEnd() | Set-Content -Encoding utf8NoBOM "packs/official/$id/signature.json"
  $reader.Dispose()
  $archive.Dispose()
}

# 4. Copy ONLY the public key into packs/official/PUBLISHER_PUBLIC_KEY
Copy-Item D:\keys\agentos-official\pack_signing_key.pub packs/official/PUBLISHER_PUBLIC_KEY

# 5. Verify hashes and trusted signatures
.\venv\Scripts\python.exe scripts/build_official_packs.py
```

Then commit only `packs/official/PUBLISHER_PUBLIC_KEY` and `packs/official/*/signature.json`. CI verifies manifest hashes on every build and checks signatures automatically whenever `packs/official/PUBLISHER_PUBLIC_KEY` is present.
