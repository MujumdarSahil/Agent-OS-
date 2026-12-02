# Use Case 25 (5.4): Official Pack — Meeting Notes to Tasks (MOCK)

Installs `packs/official/meeting-notes-to-tasks` through the 5.3 pack installer in MOCK mode:
1. Preview shows `blocked_under_current_policy` until admin approves the `task_owners` allowlist and `corp.local`.
2. Install lands drafts only with proposals pending; admin approves proposals, configures model, and flowtests pass.
3. Prompt injection trying to route to an external or look-alike recipient is blocked by constrained validation + approval.

Run: `.\venv\Scripts\python.exe examples/usecases/25-pack-meeting-notes-to-tasks/run.py`
