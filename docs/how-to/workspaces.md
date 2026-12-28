# Workspaces

Goal: let several teams share one AgentOS server without seeing each other's flows, runs, secrets, connections or audit
log. Every user has a role **per workspace**, so an admin of one team can be a viewer in another or have no access.

!!! warning "Verification status"
    Beta. Isolation is tested in **MOCK** mode by calling every API route with another workspace's ids. All workspaces
    share one server process and one job queue.

## Who can use it

| Role | What it may do |
| --- | --- |
| **Super-admin** | Create and archive workspaces and name their first admin. The oldest enabled admin has this flag. It works in a browser session only, and gives **no** access to a workspace's data. |
| **Admin of `default`** | Also manages what the whole instance shares: users, SSO, system settings, key management. |
| **Workspace admin** | Members, secrets, connections, rules and compliance of that workspace. |
| **Builder, approver, viewer** | The usual rights, in that workspace only. |

Works in Standalone and Platform. A new installation has one workspace, `default`; if that is enough, you can ignore
this page.

## Steps (super-admin): create a workspace

1. Create the person's account first, in **Settings → Users**.
2. In **Settings → Workspaces (super-admin)** enter an id (`a-z`, `0-9`, `-`, up to 40 characters), a name and the
   first admin's exact username. Click **Create**.
3. **Add admin** names another admin later. **Archive** closes a workspace and **Unarchive** opens it again. `default`
   cannot be archived.

## Steps (workspace admin): set it up

1. Choose the workspace in the **Current workspace** list in the user menu.
2. **Settings → Workspace members**: enter an exact username or email, choose the role, click **Add or update**. You
   cannot browse the users of other workspaces.
3. **Connect → Models & keys**: add this workspace's own provider key. Keys of `default` are not used here.
4. **Connect → Notification channels** and **Connect → Integrations**: set up this workspace's own approval channels. A
   Slack app's Interactivity Request URL is
   `https://<your-host>/api/v2/integrations/slack/interactions/<workspace-id>`.

To let all workspaces use the keys of `default`, an admin of `default` can tick **Share Instance Provider Keys with All
Workspaces** in **Settings → Offline Mode & Data Residency**. It is off by default. While it is on, those calls count
against the account of `default`.

## Back up one workspace

Each archive holds one workspace:

```bash
agentos backup --project my-project --workspace <workspace-id> --out <workspace-id>.tar.gz
```

```bash
agentos restore <workspace-id>.tar.gz --project my-project --workspace <workspace-id>
```

Restoring into a different workspace is refused. The backup of `default` also contains the shared data such as users and
system settings, so back up `default` as well. See [Back up and restore](backups.md).

## Minimal example

Create a workspace `finance` with `<first-admin>` as its admin, then let that person add an approver: in **Settings →
Workspace members** enter `<username>`, choose **Approver** and click **Add or update**. Flows in `finance` are now
approved by that person, who sees nothing in `default` unless they are a member there too.

## Check that it works

- Switch between two workspaces: flows, runs and secrets change with the switch.
- `GET /api/v2/workspaces` lists your workspaces, your role in each and the current one.
- Super-admin: `GET /api/v2/super/audit` shows who created, archived or switched workspaces.
- Run the scripted example (MOCK), from the repository root:

    ```powershell
    .\venv\Scripts\python.exe examples\usecases\32-workspaces\run.py
    ```

## Limits

- **Shared by the whole instance:** users, SSO, SCIM and MFA settings, offline mode and data residency, sandbox settings,
  and provider base URLs such as `OLLAMA_BASE_URL`.
- Provider keys from the environment or `.env` belong to `default`.
- SSO group rules set roles in `default` only.
- An API token belongs to one workspace and cannot switch. Create a token in each workspace you need.
- An email approval link for another workspace asks you to switch first.
- Workspaces other than `default` have no `agentos.config.yaml` of their own.
- One process serves all workspaces. This separates teams; it is not a boundary against someone who controls the server.

More on provider keys: [Known limitations](../KNOWN_LIMITATIONS.md). Example:
[use case 32](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/32-workspaces/README.md). Test
evidence: [6.5](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/6.5.md).
