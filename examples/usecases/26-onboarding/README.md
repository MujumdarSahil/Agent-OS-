# Use Case 26 (5.7b): first-run checklist, saved per user (MOCK)

The **Getting started** checklist on the Overview has four steps:

1. Connect a model.
2. Run the demo flow.
3. Install a pack.
4. Set up approvals.

Progress is saved per user via `GET/PUT /api/v2/me/onboarding`. The checklist is UI state only: ticking a step changes
no permission and no security setting.

**Benign:**

- A new user sees four open steps.
- A tick is saved and survives a reload.
- Another user's checklist is untouched.
- Hiding and showing the checklist keeps the user's progress.

**Attack inputs:**

- A body that names another user (`"user_id": "alice"`) changes only the caller's own record. The user id comes from
  the session.
- An unknown step (`make_me_admin`) is refused.
- A browser request without the CSRF header is refused.
- An anonymous request is refused.
- A viewer may tick "install a pack" on their own checklist, but installing a pack is still refused for them.

Run: `.\venv\Scripts\python.exe examples/usecases/26-onboarding/run.py` (CI: `tests/e2e/test_usecase_26.py`)
