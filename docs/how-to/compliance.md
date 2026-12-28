# Data map, compliance report, retention and erasure

Goal: answer an auditor's questions from AgentOS itself: where data goes, who approved what, how long it is kept, and
how one person's data is removed. Everything is generated locally, without a cloud service.

!!! warning "Evidence, not a certification"
    Beta. The report collects evidence and maps it to SOC 2, ISO 27001 Annex A, GDPR Art. 30 and India's DPDP Act. It
    does not make you compliant and is not legal advice. Tested in **MOCK** mode.

## Who can use it

**Admin of the current workspace only.** The pages are hidden from other roles and the API refuses them. Works in
Standalone and Platform.

## See where data goes

1. Open **Govern → Data map**.
2. Pick one flow, or keep **All published flows (org-wide)**. This covers the current [workspace](workspaces.md).
3. Read each row: the flow, its sources and labels, the destination, the models on the way and the approvals.
4. Click **Export JSON** or **Export CSV** to save it.

The map comes from the published flow definitions, not from past runs. PII found while a flow runs is therefore not
listed.

## Create the report

1. Open **Govern → Compliance**, tab **Report**.
2. Set **Period start** and **Period end**, then click **Refresh report**.
3. Click **Download PDF** or **Download HTML**.

It contains the flows in production, approvals, blocked attempts by rule, policy and user changes, the result of the
audit log check, recorded backups, and a snapshot of the security settings without secrets.

## Set how long data is kept

1. Open the **Retention** tab.
2. Set the days for each kind of data:

    | Field | Default |
    | --- | --- |
    | **Run data (days)** (inputs, outputs, errors, events) | 90 |
    | **Runs metadata (days)** | 90 |
    | **Inbox messages (days)** | 90 |
    | **KB documents (days)** | Keep forever |

3. For one flow, choose it under **Per-Flow Retention Overrides**, enter the days and click **Add / update override**.
4. Keep **Scheduled sweep enabled** ticked and click **Save policy**. An override only counts once you have saved.
5. Optional: click **Run sweep now**.

!!! danger "Deletion is permanent"
    The sweep deletes data that is older than the limits. Make a [backup](backups.md) first if you are unsure.

The scheduled sweep runs every hour by default. Audit log entries are never deleted.

## Erase one person's data

1. Open the **Right to erasure** tab.
2. Enter an email address, phone number or customer ID (3 to 320 characters) and click **Find occurrences**.
3. Check the list. Nothing has been changed yet.
4. Tick **I confirm permanent deletion/redaction of these N item(s).** and click **Confirm & erase**.

AgentOS searches runs, inbox messages, knowledge bases, pack data and stored [PII tokens](pii.md). Matching knowledge
documents are deleted and matching values in runs are replaced by `[ERASED]`. The audit log keeps a hash of what you
typed, never the text itself.

## Minimal example (API)

```http
GET /api/v2/compliance/report?since=2026-10-01&until=2026-12-31&format=pdf
Authorization: Bearer <your-api-token>
```

`format` can be `json`, `html` or `pdf`. The other routes are in the
[details page](../COMPLIANCE.md).

## Check that it works

- The report's **Audit chain status** shows the result of the audit log check.
- After a sweep, the **Retention** tab shows how many items were deleted, and **Govern → Audit log** has a
  `retention.sweep` entry.
- After an erasure, **Find occurrences** with the same text finds nothing in the searched stores.
- Run the scripted example (MOCK), from the repository root:

    ```powershell
    .\venv\Scripts\python.exe examples/usecases/28-compliance/run.py
    ```

## Limits

- **Old backups are not changed.** Restoring one brings erased data back. Delete old archives yourself.
- Erasure looks for the text you enter. A person mentioned in another way is not found.
- Data already sent to a model provider, an inbox or a chat is outside AgentOS and is not erased.
- The PII column of the data map does not show types detected at run time.

General security limits: [Known limitations](../KNOWN_LIMITATIONS.md). Details:
[Compliance](../COMPLIANCE.md). Example:
[use case 28](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/28-compliance/README.md). Test
evidence: [6.3](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/6.3.md).
