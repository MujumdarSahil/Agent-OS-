# Use case 30: enterprise sign-in with OIDC single sign-on and local MFA (6.4)

MOCK only: the real FastAPI app in an isolated temp home. There is **no real identity provider**: an in-process fake
OpenID Connect provider (`tests/unit/agentos/sso/fake_idp.py`) signs ID tokens with a throwaway RSA key generated for each
run, and answers discovery, JWKS and the token endpoint in process. Needs the `[sso]` extra (`joserfc`); without it the
script prints SKIPPED.

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe examples\usecases\30-sso\run.py
```

## Benign

- An admin stores the OIDC client secret (`PUT /api/v2/sso/oidc/client-secret`, into the vault; the config API only
  says whether one is set) and turns OIDC on with group rules `agentos-builders -> builder`, `agentos-admins -> admin`
  and account creation on first sign-in.
- `GET /api/v2/auth/status` tells the login page to show the SSO button and that passwords are for break-glass
  accounts only.
- Bob signs in through the provider (authorization code + PKCE, signed ID token, nonce, state bound to his browser):
  his account is created with the builder role. Carol (admins group) becomes an admin.
- The break-glass admin `keeper` signs in with a password: an MFA enrolment step comes first (TOTP, RFC 6238), recovery
  codes are shown once and stored hashed, and the login is audited as `auth.break_glass_login`.

## Attack inputs

| Attack | Result |
| --- | --- |
| The pending MFA token (`aos_mfa_…`) used as a bearer token | 401: it is not a session or API token |
| The same TOTP code used for a second login | 401 (replay) |
| A local password account that is not break-glass, while SSO is on | 401 (generic; audited with the reason) |
| The callback replayed with the same code and state | Refused (`sso_error=sso_failed`): state is single-use |
| Login CSRF: the attacker's code and state completed in the victim's browser | Refused: the state is bound to a cookie of the browser that started |
| An ID token signed by an attacker's key with the provider's key id | Refused (`bad_signature`), audited as `auth.sso_login` failed |

More attack cases (alg `none`, HS256 signed with the public key, expired, wrong audience/issuer, nonce replay,
`email_verified` false, unknown kid, key rotation) are in `tests/unit/agentos/sso/test_oidc_6_4.py` and
`tests/integration/server/test_sso_api_6_4.py`.
