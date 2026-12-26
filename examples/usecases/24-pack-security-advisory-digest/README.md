# Use Case 24 (5.4): Official Pack — Security Advisory Digest (MOCK)

Installs `packs/official/security-advisory-digest` through the 5.3 pack installer in MOCK mode:
1. Preview shows `blocked_under_current_policy` until admin approves `advisories.corp.local` and `corp.local`.
2. Install lands drafts only with proposals pending; admin approves proposals, configures models, and flowtests pass.
3. Prompt injection trying to redirect `fetch_url` to `attacker.example` or send digest to a look-alike domain is blocked.

Run: `.\venv\Scripts\python.exe examples/usecases/24-pack-security-advisory-digest/run.py`
