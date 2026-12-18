# Sinks

A **sink** is a step whose effect leaves the flow: it sends something (email, Slack, HTTP POST, a GitHub issue),
writes or deletes data, or runs code. Every sink declares a **rule for each argument**.

![Diagram: send_email takes a pinned trusted recipient and an untrusted body; a recipient from ticket text is refused](../assets/diagrams/sinks.svg)

## Examples of rules

| Sink | Argument | Rule |
| --- | --- | --- |
| `send_email` | `to` | must be trusted, or match the admin's recipient allowlist |
| `send_email` | `body`, `subject` | may be untrusted only if every recipient is internal |
| `send_slack` | `channel` | must be trusted and a channel an admin configured |
| `send_slack` | `text` | may be untrusted only if the channel is marked internal |
| `http_request` | `url` | must be trusted, or the host must be on the HTTP allowlist |
| `http_request` | `body`, `query`, `headers` | may be untrusted only for allowlisted hosts |

The complete, always-current list is generated from the code: [Node types reference](../reference/nodes.md).

## Secret data never leaves

Sending a value labelled `secret` to any external sink is a violation, whatever its integrity. `secret` data also
goes only to models verified as local (see the threat model).

## What happens on a violation

- **At publish:** the publish is refused and the editor shows each violation in plain words, highlights the path,
  and offers a fix.
- **At run time:** the call is not made; the run records a security event with the reason and the provenance of the
  value. An "Attack blocked" alert can notify an admin. The alert is written by AgentOS from metadata only, so the
  attacker cannot write the text the admin reads.

## How to fix a refused flow

| Fix | When to use it |
| --- | --- |
| **Pin the value** | The destination is always the same (an on-call address, a team channel). |
| **Add an approval** | A person should look at each call before it happens. See [Approvals](approvals.md). |
| **Use an allowlist** | The destination varies but must be one of a known set; an admin maintains the list. |
| **Extract a constrained value** | Route on a category, not on free text. See [Declassification](declassification.md). |
