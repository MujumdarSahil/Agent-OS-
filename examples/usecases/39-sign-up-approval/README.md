# Use Case 39: admin sign-in with a password, and sign-up with admin approval (MOCK)

The admin signs in with a username and password (two-step sign-in is optional unless an admin requires it). When an
admin turns sign-up on, people can request an account from the sign-in page. A request has **no access** until an
admin approves it and picks its role. See [the how-to](../../../docs/how-to/users-and-sign-up.md).

**Benign:**

- The admin signs in with username + password only.
- The admin turns sign-up on; a person requests an account.
- The admin approves it as a builder; that person signs in with exactly that role.
- A rejected request is deleted.

**Attack inputs:**

- A sign-up while sign-up is off.
- A sign-up that tries to choose its own role, or its own email (the address approval links are sent to).
- The pending account trying to sign in or call the API.
- A non-admin trying to approve the request (as admin).
- Switching the request on with the edit route instead of approving it.
- A burst of sign-ups from one address (rate limited).

All refused; nothing gains access. Sign-up, approval, rejection and the policy change are audited.

Run: `.\venv\Scripts\python.exe examples/usecases/39-sign-up-approval/run.py` (CI: `tests/e2e/test_usecase_39.py`)
