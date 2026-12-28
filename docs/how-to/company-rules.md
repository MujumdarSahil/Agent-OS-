# Company rules and two-person approval

Goal: write organisation-wide rules once ("never email the competitor", "a POST to an outside host needs approval")
and have AgentOS apply them to every flow of the workspace. The rules are checked by code, never by a model, and they
can only make flows **stricter**. An approval can also ask for two or more different people.

!!! warning "Verification status"
    Beta. Tested in **MOCK** mode (scripted model, fake senders). The two-person path over email links has no dedicated
    test.

## Who can use it

| Task | Who |
| --- | --- |
| Read the rules and their history | Everyone signed in |
| Validate, test, save, approve or reject a rules version | Admin of the current workspace |
| Set `required_approvers` on an approval step | Builder |
| Put users into groups | Admin of the `default` workspace |

Works in Standalone and Platform. Each [workspace](workspaces.md) has its own rules.

## Steps (admin): add a rule

1. Open **Govern → Company rules**.
2. Click **Start from an example**, or type your own YAML (see below).
3. Click **Validate**. A mistake is shown with its reason; unknown keys are refused.
4. Click **Test against existing flows**. The table lists each published version that would change: **Now**,
   **With these rules** and **Why**.
5. Write the reason in **Why (saved in the audit log)** and click **Save new version**.

Saving re-checks the published flows. Newly violating ones are listed under **Published flows blocked by company
rules**: their runs stop at the blocked step and nothing is sent.

## Minimal example

```yaml
schema_version: 1
timezone: Europe/Berlin
rules:
  - id: competitor-domains
    kind: restrict_destinations
    destination: email_domain
    description: Never email the competitor
    deny: [rival.example]
  - id: two-for-external-email
    kind: require_two_approvers
    description: Email outside the company needs two different approvers
    match: {sinks: [send_email], external_destination: true}
```

## Rule kinds

| `kind` | What it does | Main fields |
| --- | --- | --- |
| `forbid` | The matching call never runs | `match` |
| `require_approval` | The matching call waits for one approval | `match` |
| `require_two_approvers` | The matching call waits for two different people | `match`, `different_groups` |
| `restrict_models` | Matching data may only reach the listed model providers (`local` = any local provider) | `min_confidentiality` and/or `pii`, `providers` |
| `restrict_destinations` | Deny list, or "only these" list. `*.suffix` wildcards work; look-alikes of a denied entry are denied too | `destination`: `email_domain`, `http_host`, `slack_channel` or `github_repo`; `deny`, `allow_only` |
| `time_window` | Outside the window, external sends wait for one approval | `days`, `start`, `end` |

Fields of `match` (all that you give must hold; an empty `match` means every sink):

- `sinks`: node or tool types, such as `send_email`.
- `side_effects`: `external_send`, `write`, `destructive`.
- `min_confidentiality`: `public`, `internal`, `confidential`, `secret`.
- `untrusted_only`: only when untrusted data reaches the sink.
- `methods`: HTTP methods of `http_request`.
- `external_destination`: the destination is not internal or allowlisted.
- `amount`: a numeric argument over a limit, for example `{arg: amount, gt: 1000}`.
- `pii`: [PII types](pii.md), or `"*"` for any.

## Steps: two-person approval

1. **Per flow (builder):** in the flow editor select the `approval` step, set `required_approvers` (1 to 5) and, if you
   want, tick `different_groups`. Save and publish.
2. **Or for every flow (admin):** use a `require_two_approvers` rule as in the example.
3. **For `different_groups`:** give each approver a group. There is no field for this in the UI; use the API:

    ```http
    PUT /api/v2/users/<user-id>
    Authorization: Bearer <your-api-token>
    Content-Type: application/json

    {"groups": ["finance"]}
    ```

The approval card then shows how many of the needed approvals are in. The person who started the run and the person who
published the flow version cannot approve, nobody can approve twice, and any one reject ends it.

## Require a second admin for rule changes

Add `rules_change_approval: true` to the document. This needs at least two active admins. A new version then waits under
**Waiting for a second admin** until another admin clicks **Approve** or **Reject**. The proposer cannot approve it.

## Check that it works

- **History** shows the new version as active, and **Govern → Audit log** has an entry for the change.
- Publish a flow that sends email to an address at the denied domain: publishing is refused with the rule's id.
- Run the scripted example (MOCK), from the repository root:

    ```powershell
    .\venv\Scripts\python.exe examples/usecases/27-company-rules/run.py
    ```

## Limits

- Only the publisher counts as the flow's author. The last person who edited the draft is not excluded.
- An agent's tool call that a rule holds for approval **fails**: an agent cannot wait in the middle of a call.
- A flow with its own approval step and a company rule on the same send asks twice.
- `amount` reads a numeric argument by name. No payment sink ships yet.
- The re-check after saving covers at most 2,000 published versions. The check at run time always applies.
- At most 200 rules and 64 KiB per document. YAML anchors, aliases and tags are refused.
- The audit entry holds a hash of the change, not the changed text.

General security limits: [Known limitations](../KNOWN_LIMITATIONS.md). Example:
[use case 27](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/27-company-rules/README.md). Test
evidence: [6.1](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/6.1.md).
