# Use Case 22 (5.4): Official Pack — Phishing Triage (MOCK)

Installs `packs/official/phishing-triage` through the 5.3 pack installer in MOCK mode:
1. Preview shows `blocked_under_current_policy` until the admin approves `corp.local` and `mail-gateway.corp.local`.
2. Install lands drafts only and keeps both policy proposals pending.
3. Admin approves proposals, runs setup (storing `MAIL_GATEWAY_TOKEN` in the vault and selecting a model), and flow tests pass.
4. Attack inputs (exfiltration prompt injection and look-alike destination) are blocked or gated by human approval.

Run: `.\venv\Scripts\python.exe examples/usecases/22-pack-phishing-triage/run.py`
