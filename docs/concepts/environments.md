# Environments

Each flow has a **draft** you edit, immutable **published versions**, and two environments, **staging** and
**production**, that each point to one published version.

![Diagram: draft is published with a check and change note, deployed to staging where sends are simulated, then promoted to production after the check runs again](../assets/diagrams/environments.svg)

## Rules

- **Publish** runs the static security check and needs a short change note. It creates a version; by default new
  flows deploy it to staging only.
- **Staging is safe by default.** In staging and draft runs, email and Slack sends are simulated and labelled as
  such in the run panel, unless an admin maps staging to specific test channels.
- **Promote and roll back** run the static check again against the **current** policy, so a version that was safe
  under an old policy cannot be promoted if the policy got stricter. Optional per flow: a test gate (warn or block)
  and a "second person" rule (who published a version cannot promote it to production). Every promote and rollback
  is audited.
- **Webhooks and schedules** are bound to an environment and run the version it points to *when the run starts*.
  A later promote never changes a run that already started.
- **Compare** two versions: security-relevant changes come first (sink added, recipient or host changed, approval
  removed, validator loosened, new untrusted-to-sink path).

## Who can do what

Viewers see versions, environments and diffs; builders publish and promote or roll back staging; admins do
production, the environment settings and trigger bindings.

CLI: `agentos flows versions | diff | promote | rollback` (see the [CLI reference](../reference/cli.md)).
