# Use case 31: SAML 2.0 single sign-on and SCIM 2.0 provisioning (6.4)

MOCK only: the real FastAPI app in an isolated temp home. There is **no real identity provider**: an in-process fake
SAML IdP (`tests/unit/agentos/sso/fake_saml_idp.py`) builds responses and signs assertions with a throwaway RSA key made for
each run, through python3-saml / xmlsec (no hand-written signature code). The IdP's SCIM client is the script itself,
calling the SCIM API with a SCIM token. Needs the `[sso]` extra (`python3-saml`, `xmlsec`, `defusedxml`); without it
the script prints SKIPPED.

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe examples\usecases\31-saml-scim\run.py
```

## Benign

- An admin turns SAML on (IdP entity id, sign-in URL, the IdP's public signing certificate, the AgentOS SP entity id)
  with group rules `agentos-builders -> builder`, `agentos-admins -> admin`. The settings show the ACS URL to register
  at the IdP.
- The admin creates a SCIM token for the IdP (`POST /api/v2/sso/scim/tokens`). It is shown once; only its SHA-256 is
  stored and the token list never contains it.
- The IdP provisions Erin (`POST /api/v2/scim/v2/Users`) and adds her to the builders group (`POST .../Groups`): she
  becomes an enabled builder. Her SCIM body asked for `roles: admin`; that is ignored.
- Erin signs in with SAML (SP-initiated: AuthnRequest, signed assertion, request bound to her browser) and lands on her
  SCIM-provisioned account.
- The IdP adds her to the admins group: she becomes admin. The IdP deactivates her (`PATCH active "False"`, as Entra ID
  sends it): her browser session and her API token are refused on the very next request.

## Attack inputs

| Attack | Result |
| --- | --- |
| SCIM body with `roles: admin` | Ignored; roles come only from the admin's group rules (no rule: user stays disabled) |
| SCIM `PATCH active=false` on the local break-glass admin | 404: SCIM only sees users it provisioned |
| SCIM with no token, a guessed token, an AgentOS admin API token | 401 (SCIM error schema, `WWW-Authenticate`) |
| A revoked SCIM token | 401 at once |
| Assertion signed by an attacker's key | Refused (`saml_bad_signature`), audited |
| Signature wrapping: unsigned evil assertion next to the signed one | Refused (exactly one, signed, assertion) |
| XXE: `<!DOCTYPE>` with an external entity | Refused before parsing (`saml_dtd_forbidden`, defusedxml) |
| Replayed SAML response | Refused: the AuthnRequest is single use and assertion IDs are cached until NotOnOrAfter |
| Login CSRF: a response for a login started in the attacker's browser, posted from the victim's | Refused (`saml_wrong_browser`) |

More cases (unsigned assertion, signed message around an unsigned assertion, SHA-1, the signed assertion moved into
Extensions, same-ID wrapping, comment injection in the NameID, wrong audience / recipient / destination / issuer,
missing audience / recipient / NotOnOrAfter, expired and not-yet-valid assertions, unsolicited responses, transient
NameIDs; SCIM filters, pagination, uniqueness, group renames and deletes, the last-admin guard, AGENTOS_PUBLIC_HOSTS)
are in `tests/unit/agentos/sso/test_saml_6_4.py` and `tests/integration/server/test_saml_scim_api_6_4.py`.
