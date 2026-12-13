# Use Case 27 (6.1): company rules + two-person approval (MOCK)

Admins write **company rules**: organisation-wide rules in a typed YAML document. They are checked by AgentOS
code, never by a model. Each rule can only make a flow stricter. AgentOS checks the rules when a flow is published
and again at every send. This use case has two rules:

```yaml
rules:
  - id: competitor-domains          # never email the competitor (look-alike spellings included)
    kind: restrict_destinations
    destination: email_domain
    deny: [rival.example]
  - id: two-for-external-email      # email outside the company needs two different approvers
    kind: require_two_approvers
    match: {sinks: [send_email], external_destination: true}
```

**Benign:**

- "Test against existing flows" shows what would change, and nothing is stored.
- Saving creates version 1, which is audited. The published flow that emails the competitor is now marked
  "blocked by company rule".
- An internal report still runs and sends once.
- An external invoice waits at the send. After the first approver it shows "1 of 2" and nothing is sent. After a
  second, different approver it is sent exactly once.

**Attack inputs:**

- The same approver approves a second time: refused. It needs two different people. Neither may be the person
  who started the run or published the flow.
- A flow published before the rule tries to email the competitor: it stops at the send, and nothing is sent.
- A new flow to `CEO@RIVAL.EXAMPLE` (upper case) is refused at publish.
- A builder tries to change the company rules: refused, because only admins can.
- With "rules change needs a second admin" turned on, an admin proposes removing every rule and then approves
  their own change: refused. The rules stay in force until a second admin decides.

Everything runs in MOCK mode: a temp home, file storage, and `MockTransport` for email. Nothing is delivered.

Run: `.\venv\Scripts\python.exe examples/usecases/27-company-rules/run.py` (CI: `tests/e2e/test_usecase_27.py`)
