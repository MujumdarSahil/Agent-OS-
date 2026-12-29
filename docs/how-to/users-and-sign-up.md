# Users, sign-up and sign-in

Goal: sign in as the admin, let other people get an account, and decide what each person may do.

!!! note "Verification status"
    Beta. Tested in **MOCK** mode through the real app and in a real browser (Playwright), in
    [use case 39](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/39-sign-up-approval/README.md).

| What | Who can do it |
| --- | --- |
| Sign in, change your own password, turn MFA on for yourself | Every user |
| Create users, approve or reject sign-up requests, change roles, turn sign-up on or off, require MFA for admins | Admin of the `default` workspace |

Works in Standalone and Platform.

## Sign in as the admin

`agentos init` creates your admin account (or the first-run **Set up AgentOS** page does, if you start from source).
Open the address the server prints (for example <http://127.0.0.1:8000>) and sign in with that **username and
password**. No authenticator app is needed: two-step sign-in (MFA) is optional unless an admin requires it (see
below).

## Roles

| Role | Can |
| --- | --- |
| **Viewer** | Read dashboards, flows, runs, metrics and alerts. |
| **Approver** | Viewer, plus approve or reject runs that wait for approval. |
| **Builder** | Viewer, plus create, publish and run flows, agents and squads. |
| **Admin** | Everything, including users, keys, security rules and settings. |

Give people the smallest role they need. Roles can also differ per workspace (see [Workspaces](workspaces.md)).

## Add a user yourself

**Settings → Users** → fill in username, display name, role and a password (12+ characters) → **Create user**. Tell
the person their password; they can change it under **Settings → Your account**.

## Let people request an account (sign-up)

Sign-up is **off** by default. To turn it on:

1. **Settings → Sign-up and sign-in** → tick **Allow people to request an account**.
2. The sign-in page now shows **New here? Create an account**.
3. A person fills in a username, an optional display name and a password, and clicks **Request account**. They see
   "Request sent. An admin must approve your account before you can sign in."
4. Until you approve it, the account has **no access at all**. Signing in shows "Your account is waiting for an
   admin to approve it".
5. In **Settings → Users** the request appears under **Waiting for approval**. Pick the **Role to give** and click
   **Approve**, or click **Reject** to delete the request (the username becomes free again).

What a sign-up can **not** do:

- choose its own role: every request starts with no access, and you pick the role when you approve it;
- set an email address: the email of a user is where approval links are sent, so only an admin sets it
  (**Settings → Users**, after approving);
- be turned into a normal account with **Enable**: approve or reject it instead.

Limits: 5 sign-up requests per IP address per hour, and at most 50 requests waiting at once. Every request,
approval and rejection is in the audit log (`user.signup`, `user.approve`, `user.reject`). Turning sign-up off keeps
the requests that are already waiting.

## Two-step sign-in (MFA)

- **For yourself:** **Settings → Two-step sign-in (MFA)** → **Set up an authenticator app** → add the key to an app
  such as Google Authenticator or Microsoft Authenticator → enter the 6-digit code → **Turn on**. Save the 10 recovery
  codes; each works once.
- **Require it for all admins:** **Settings → Sign-up and sign-in** → tick **Require two-step sign-in (MFA) for
  admins**. Admins without MFA set it up at their next sign-in. Recommended as soon as AgentOS is reachable by other
  people or from a network.
- **On a server:** set `AGENTOS_REQUIRE_ADMIN_MFA=1` in the server's environment. Then admins must use MFA and the
  switch cannot be turned off in the UI.
- **Break-glass accounts** (password sign-in while single sign-on is on) always need MFA; see
  [Enterprise sign-in](enterprise-sign-in.md).
- **Lost phone:** use a recovery code, or ask another admin to click **Reset MFA** in **Settings → Users**.

## Minimal example (API)

```http
PUT /api/v2/access/policy
Authorization: Bearer <your-admin-api-token>
Content-Type: application/json

{"allow_signup": true}
```

```http
POST /api/v2/users/<user-id>/approve
Authorization: Bearer <your-admin-api-token>
Content-Type: application/json

{"role": "builder"}
```

`GET /api/v2/users` lists sign-up requests with `"pending": true`; `POST /api/v2/users/<user-id>/reject` deletes one.

## Check it works

Run use case 39 (MOCK, no keys, about 20 seconds):

```powershell
$env:AGENTOS_MOCK_LLM = "1"
.\venv\Scripts\python.exe examples\usecases\39-sign-up-approval\run.py
```

It prints `PASS` when: the admin signs in with a password only, sign-up is refused while off, a request has no access,
a request cannot pick its role or email, the approved user signs in with the chosen role, and a rejected request is
gone.

## Limits

- MFA uses authenticator apps (TOTP) only; no security keys or passkeys yet.
- No email verification for sign-up requests (there is no email field, by design).
- The sign-up rate limit is kept in memory per server process (like the login rate limit).
- See also [Known limitations](../KNOWN_LIMITATIONS.md) ("Admin MFA is optional by default").
