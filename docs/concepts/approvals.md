# Approvals

An **approval** step pauses the run and asks a person to release the next call. The card shows the **exact values**
the call will use, each with its label, so the approver sees which parts came from outside.

![Diagram: an untrusted draft reaches an approval card; approve runs the shown call once, reject sends nothing](../assets/diagrams/approvals.svg)

## What an approver sees

- The flow, version, environment, node and action.
- Every argument with `trusted` / `UNTRUSTED`, its confidentiality and where it came from. Untrusted text is shown
  as plain, escaped text, so it cannot fake buttons or status lines.
- A red warning for look-alike recipients (for example a Cyrillic letter in a domain), which needs an extra
  confirmation.

## What an approval does and does not do

- **Approve these values** releases that one call with exactly the values shown. If anything changed after the card
  was shown, the decision is refused.
- **Reject** stops the run; nothing is sent.
- An approval does **not** make untrusted data trusted for the rest of the flow. It releases one call.

## Who may approve

Roles decide who can approve (approver, builder, admin). Per flow you can restrict approvers further, set an expiry
(default 24 h), and turn on separation of duties (whoever published a version cannot approve its runs).

## Approving from Slack or email

Approval requests can also be posted to an internal Slack channel or emailed to approvers. Deciding there goes
through the same server-side checks as the UI; email never approves by reply or one-click link. Setup:
[Slack approvals](../how-to/slack-approvals.md) and [Remote approvals (details)](../APPROVALS.md).
