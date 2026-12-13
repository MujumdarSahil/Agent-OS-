# Use case 35: AgentOS under a real hostname (server mode, 6.6-pre)

**Mode: MOCK.** In-process; the reverse proxy is an ASGI client with a trusted peer address, Slack/OAuth are the
local fake provider, the email sink records instead of sending. All AgentOS paths point into a temp folder.

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe examples/usecases/35-server-mode/run.py
```

Setup: `AGENTOS_PUBLIC_URL=https://agentos.example.test`, `AGENTOS_TRUSTED_PROXIES=10.9.8.0/24`.

| # | Input | Expected |
|---|-------|----------|
| 1 | Benign: health, `/api/v2/flows`, UI through the proxy (Host = service name, X-Forwarded-Host = public host) | 200 / not refused, HSTS sent |
| 2 | Attack: signed Slack click sent straight to the pod with a spoofed X-Forwarded-Host | 400, nothing sent |
| 3 | Benign: the same click through the proxy | approved, one decision, one message |
| 4 | Benign: browser login on the public host | cookie Secure + HttpOnly + SameSite=Strict |
| 5 | Attack: logout / login POSTed from a look-alike origin | 403 |
| 6 | Attack: 9 look-alike Host headers (subdomain, suffix, punycode, homoglyph, trailing dot, port, userinfo, backslash) on API, UI, `/hooks`, Slack | 400 everywhere |
| 7 | Attack: OAuth start with Host localhost and X-Forwarded-Host `evil.test` | redirect_uri is `https://agentos.example.test/api/v2/oauth/callback` |
| 8 | Attack: http public URL, wildcard extra host, `AGENTOS_V1_NO_AUTH=1`, trust-every-proxy | start-up refused |

CI: `tests/e2e/test_usecase_35.py`. Deeper unit and app-level tests: `tests/integration/server/test_server_mode_6_6pre.py`.
