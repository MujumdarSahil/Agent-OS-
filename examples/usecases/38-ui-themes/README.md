# Use Case 38: UI themes, saved per user (MOCK)

Each user picks a theme (Classic or Red Ops) and an effects level in **Settings > Appearance**. The choice is saved on
the server with `GET/PUT /api/v2/me/preferences`. A theme changes how AgentOS looks. It never changes a label, a check,
a permission or an API response. See [the how-to](../../../docs/how-to/themes.md).

**Benign:**

- A new user starts with Classic.
- A user sets Red Ops and gets it back on the next visit.
- Another user still sees Classic.

**Attack inputs:**

- A body that names another user (`"user_id": ...`) is refused. In the query string it is ignored. The user id always
  comes from the session.
- An unknown theme id, here with CSS inside, is refused and not echoed back.
- An oversized payload is refused before it is parsed.
- Requests without the CSRF header, without a login, or with the legacy local token cannot save a theme.

Run: `.\venv\Scripts\python.exe examples/usecases/38-ui-themes/run.py` (CI: `tests/e2e/test_usecase_38.py`)
