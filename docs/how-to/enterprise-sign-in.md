# Enterprise sign-in: SSO, SAML, SCIM and MFA

Goal: let people sign in with your company's identity provider (IdP), get their role from its groups, be removed
automatically when they leave, and protect password sign-in with a second factor.

!!! warning "Verification status"
    Beta. Tested in **MOCK** mode against **fake identity providers** that the tests run themselves. Not yet verified
    against a real Microsoft Entra, Okta or Google tenant.

## Who can use it

| Task | Who |
| --- | --- |
| Set up SSO, SAML, SCIM and break-glass accounts | Admin of the `default` workspace |
| Turn on MFA for your own account | Every user with a password |

Works in Standalone and Platform. OIDC and SAML need the `sso` extra; SCIM and MFA do not.

## Before you start

1. Install the extra. The package on PyPI is `agentos-secure` (see [Install](../getting-started/install.md)):

    ```powershell
    pip install --pre "agentos-secure[sso]"
    ```

2. Set the address users open, so that the callback URLs are right (see [Server mode](server-mode.md)):

    ```powershell
    $env:AGENTOS_PUBLIC_URL = "https://<your-host>"
    ```

3. **Prepare an emergency account.** While SSO is on, only *break-glass* accounts can sign in with a password, and always
   with MFA. In **Settings → Users** find your admin and click **Break-glass: off**, so that it reads
   **Break-glass: on**. **Allow break-glass password sign-in** on the SSO card must stay ticked (it is by default).
   Without such an account, an IdP outage locks you out.

## Set up OpenID Connect (OIDC)

All fields are on the **Settings → Single sign-on** card.

1. Register an application at your provider with the address shown as **Redirect URI to register at the provider**.
2. Fill in **Issuer (https://)** and **Client ID**. Change **Groups claim** if your provider does not use `groups`.
3. Enter the client secret in **New client secret** and click **Store secret**. It goes to the encrypted vault and is
   not shown again.
4. Under **Group to role** click **Add rule** for each group, for example `<your-admin-group>` → Admin. Names must match
   exactly, including upper and lower case.
5. Leave **Default role** at **None (refuse)** unless everyone in the company may enter.
6. Choose how accounts appear:
    - **Create accounts on first sign-in**, or
    - **Link to an existing account by verified email**.
7. Tick **Sign in with OpenID Connect** and click **Save**.

## Set up SAML 2.0

1. At your provider, register the **Assertion consumer service URL** shown on the card.
2. Fill in **IdP entity ID**, **IdP sign-in URL (https://)**, **AgentOS (SP) entity ID**, **Groups attribute** and
   **Email attribute**, and paste the **IdP signing certificate** (the public certificate only).
3. Set the group rules as above, tick **Sign in with SAML 2.0** and click **Save**.

The provider must sign every assertion with SHA-256. SAML accounts are not linked by email.

## Provision users with SCIM

1. On the same card, under **SCIM provisioning**, enter a token name and click **Create token**. Copy the token now: it
   is shown once.
2. At your provider, enter `https://<your-host>/api/v2/scim/v2` as the base URL and the token as the bearer token.

Deactivating a user at the provider disables the account and ends its sessions and API tokens. SCIM only manages users
it created itself. It never sets a role: roles come from your group rules. A user who
matches none, when there is no default role, stays disabled.

If you use local mode instead of `AGENTOS_PUBLIC_URL`, add the public name to `AGENTOS_PUBLIC_HOSTS` so that the provider can
reach SCIM.

## Use MFA (authenticator app)

- **Admins who sign in with a password:** MFA is optional by default. When an admin ticks **Require two-step sign-in
  (MFA) for admins** (**Settings → Sign-up and sign-in**), or the server sets `AGENTOS_REQUIRE_ADMIN_MFA=1`, admins
  set it up at their next sign-in: add the shown key to an authenticator app, enter the code, and click
  **Turn on MFA and sign in**. See [Users, sign-up and sign-in](users-and-sign-up.md).
- **Everyone else:** **Settings → Two-step sign-in (MFA)** → **Set up an authenticator app** → enter the code →
  **Turn on**.
- **Save the 10 recovery codes.** Each works once and they are shown only once. **New recovery codes** replaces them.
- **Lost phone:** use a recovery code, or ask an admin to click **Reset MFA** in **Settings → Users**.

Ten wrong codes within 15 minutes lock MFA for that user until the window passes.

## Minimal example

The smallest OIDC setup, through the API. Set the client secret in the UI: this route refuses API tokens.

```http
PUT /api/v2/sso/config
Authorization: Bearer <your-api-token>
Content-Type: application/json

{
  "oidc": {"enabled": true, "issuer": "https://<your-issuer>", "client_id": "<your-client-id>"},
  "role_rules": [{"group": "<your-admin-group>", "role": "admin"}],
  "jit_create": true
}
```

## Check that it works

1. Keep your admin session open. In a private browser window open AgentOS: the sign-in page shows the SSO button.
2. Sign in as a test user, then check the role in **Settings → Users**.
3. **Govern → Audit log** shows `auth.sso_login`. A failed attempt is recorded with its reason.
4. Sign in once with the break-glass account. It is audited as `auth.break_glass_login`.
5. Run the scripted examples (MOCK, need the `sso` extra), from the repository root:

    ```powershell
    .\venv\Scripts\python.exe examples\usecases\30-sso\run.py
    ```

    ```powershell
    .\venv\Scripts\python.exe examples\usecases\31-saml-scim\run.py
    ```

## Limits

- One OIDC and one SAML provider per instance, and at most 50 group rules.
- Group rules set roles in the `default` [workspace](workspaces.md) only. Other workspaces manage members themselves.
- The role is recalculated at each sign-in, so a group change counts from the next sign-in on.
- **SAML:** sign-in starts from AgentOS only. No single logout, no encrypted assertions, no metadata import, and requests
  to the provider are not signed.
- **SCIM:** only `eq` filters; no bulk operations or sorting. At most 10 active tokens.
- **MFA:** authenticator apps only, no security keys or passkeys.
- Without the `sso` extra the sign-in routes answer 501. Password sign-in keeps working while SSO is off.

General security limits: [Known limitations](../KNOWN_LIMITATIONS.md). Examples:
[use case 30](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/30-sso/README.md) (OIDC, MFA) and
[use case 31](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/31-saml-scim/README.md) (SAML, SCIM).
Test evidence: [6.4](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/6.4.md).
