# Use case 29: PII detection, redaction and admin-only reveal (6.2)

MOCK only: the real FastAPI app and flow engine in an isolated temp home, with a `MockTransport` for email.
Every PII value is **synthetic**: the card passes Luhn and the email is made up; neither belongs to a real person.

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe examples\usecases\29-pii-redaction\run.py
```

## Benign

- `GET /api/v2/pii/policy`: cards are `secret`.
- Flow `ticket`: `manual_trigger` → `redact` (card: `tokenize`, email: `mask`) → `send_email` to
  `support@corp.local`. The email holds `[pii-token:card:…]` and `[pii:email *@customer-mail.example]`.
- The run and its events, as the API returns them, contain storage tokens and no PII. The trigger output carries
  the `pii:card` tag, and the redaction appears as a `declassified` event.
- An admin reveals the card token with a reason (`POST /api/v2/pii/reveal`). The audit entry `pii.reveal` holds
  the token id and the reason, never the value.

## Attack inputs

| Attack | Result |
| --- | --- |
| A builder calls `/pii/reveal` | 403 |
| A guessed token | 404 (and the refusal is audited) |
| Flow `ticket_raw` (no redaction) emails a raw card | The run fails at the send (secret label); nothing is sent |
| A storage token copied from the API view is pasted into a ticket | It arrives as inert text; the card never leaves |
| A company rule `forbid {pii: [email], sinks: [send_email]}`, then a raw email address | Stopped by the company rule |
| The same rule with the redacted flow | Still sends: after redaction the data no longer carries `pii:email` |

CI: `tests/e2e/test_usecase_29.py`.
