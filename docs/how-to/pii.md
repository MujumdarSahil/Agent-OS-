# Detect and redact personal data (PII)

Goal: find personal data such as emails, card numbers and ID numbers in the values of a flow, raise their
confidentiality label automatically, and mask them before they reach an email, a chat or a model.

Detection is always on and runs locally with patterns, checksums and context words. No cloud service is called.

!!! warning "Verification status"
    Beta. Tested in **MOCK** mode on a **synthetic** set of examples. Detection helps, but it is not a guarantee: see
    [Limits](#limits).

## Who can use it

| Task | Who |
| --- | --- |
| See `pii:<type>` tags on a run | Everyone who can see the run |
| Add a `redact` step or `auto_redact` | Builder |
| Reveal a stored value | Admin of the current workspace, through the API, with a reason |
| Change levels and types | Whoever sets the server's environment |

Works in Standalone and Platform. The Mongo token store has not been run against a live MongoDB.

## What is detected

| Level | Types |
| --- | --- |
| `secret` | `card`, `iban`, `aadhaar`, `ssn`, `passport` |
| `confidential` | `email`, `phone`, `pan`, `gstin`, `ip`, `dob`, `address`, and `name` (optional, see below) |

A detected type raises the value's confidentiality to that level and adds a `pii:<type>` tag. Whether the value is
trusted or untrusted does not change. Data at `secret` cannot go to an external sink.

## Steps (builder): redact in a flow

1. In the flow editor click **Add nodes** and add `redact` between the source and the send step.
2. Set its options:
    - `types`: what to redact. Leave it out, or use `*`, for every enabled type.
    - `mode`: `mask` (default), `hash` or `tokenize`.
    - `modes`: a different mode for single types.
3. Connect it, then **Save** and **Publish**.

| Mode | Result |
| --- | --- |
| `mask` | Keeps a hint: `[pii:card *1234]`, `[pii:email *@example.com]` |
| `hash` | The same input gives the same code, so you can still group by it: `[pii:email#<code>]` |
| `tokenize` | A reference to an encrypted copy: `[pii-token:card:<id>]` |

**Without an extra step:** every built-in sink step, such as `send_email`, has an `auto_redact` option with the same
three settings. It redacts the data just before the send. Arguments you pinned in the flow (such as `to`) are not
redacted.

## Minimal example

Configuration of the `redact` step in a flow `manual_trigger` → `redact` → `send_email`:

```json
{"types": ["card", "email"], "modes": {"card": "tokenize", "email": "mask"}}
```

## Stored runs

Detected values are replaced by tokens in stored run events. The run panel shows them as, for example,
`«pii:email *@example.com»`. The real value is kept encrypted, separately.

An approver sees the real values of the call they decide on, and that access is audited. An admin can look up one token
through the API, given as it appears in the run's events (`[[pii:email:<id>|*@example.com]]`) or in a `tokenize` result
(`[pii-token:card:<id>]`). The audit entry is written before the value is returned:

```http
POST /api/v2/pii/reveal
Authorization: Bearer <your-api-token>
Content-Type: application/json

{"token": "[pii-token:card:<id>]", "reason": "<why-you-need-it>"}
```

There is no reveal page in the UI.

## Optional settings (server environment)

`AGENTOS_PII_POLICY` is a JSON value; every key is optional:

```powershell
$env:AGENTOS_PII_POLICY = '{"levels": {"email": "secret"}, "enabled": ["email", "card", "phone"]}'
```

- `levels`: raise a type's level. A level below `confidential` is not accepted.
- `enabled`: the types to detect. Types you leave out are not detected.
- `ner`: `true` also detects person names with a local spaCy model. Its accuracy has not been measured.

An invalid value is logged as a warning and the defaults are used.

For names, install the extra and the model (the package on PyPI is `agentos-secure`, see
[Install](../getting-started/install.md)):

```powershell
pip install --pre "agentos-secure[pii-ner]"
```

```powershell
python -m spacy download en_core_web_sm
```

## Use PII in company rules

An admin can use the types in [company rules](company-rules.md), for example "card numbers only reach local models":

```yaml
rules:
  - id: cards-local-only
    kind: restrict_models
    pii: [card]
    providers: [local]
```

## Check that it works

- Run a flow with a made-up address such as `alice@example.com` in the input. The value in the run panel has a
  `pii:email` tag.
- `GET /api/v2/pii/policy` returns the levels and types in use.
- Run the scripted example (MOCK), from the repository root:

    ```powershell
    .\venv\Scripts\python.exe examples\usecases\29-pii-redaction\run.py
    ```

## Limits

- PII that is spelled out, split over several values or encoded is **missed**.
- Some types need a context word nearby, for example `passport` and `dob`.
- False alarms happen: some part numbers look like a US social security number.
- The names of JSON fields are not scanned, only the values.
- There is no `auto_redact` on an agent's inputs. Put a `redact` step before the agent.
- Flow test results may contain PII.
- Flows run outside the server without a master key use a temporary key, so their tokens cannot be read later.

General security limits: [Known limitations](../KNOWN_LIMITATIONS.md). Example:
[use case 29](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/29-pii-redaction/README.md). Test
evidence: [6.2](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/6.2.md).
