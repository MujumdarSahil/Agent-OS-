# Migration from v1

AgentOS 2.0 adds the flow engine, security labels, users and roles, the vault and the React UI. **The v1 public API
keeps working**: `Agent`, `Squad`, `GovernanceEngine`, `TaskRouter`, `Planner`, `UMBAdapter`, `PROVIDER_REGISTRY`,
`LLMClient`, `SQLiteCheckpointStore`, `RunManager` methods, the CLI commands `run`, `validate`, `new-project` and
`pack`, and the `/api/*` REST routes.

## What moved

| v1 | 2.0 | Action |
| --- | --- | --- |
| `agentos.server.*` | `agentos_server.*` | Old imports still work through a shim that emits a `DeprecationWarning`. Update imports when convenient. |
| `agentos/frontend` | `ui/` | Only relevant if you built the UI yourself. |
| Provider keys in `.env` | Encrypted vault | `agentos import` moves them for you (below). |
| One shared API token (`#token=` link) | User accounts with roles | The old token still works as the **legacy local token** (admin). Create users, then give scripts personal API tokens. |
| v1 `.agentpack` via `agentos pack install` | v2 packs via the server | The v1 installer is deprecated because v1 packs can carry Python tools. See [Install a pack](how-to/packs.md). |

## Steps

1. **Back up** the v1 project folder (copy it; v1 had no `agentos backup`).
2. **Install 2.0** ([Install, upgrade, backup](getting-started/install.md)).
3. **Import the v1 project** into 2.0 storage. Provider keys from the project's `.env` go into the encrypted vault
   (use `--no-env` to skip them):

    ```bash
    agentos import ./my-v1-project --to file --dir ./my-2.0-project
    ```

    For Platform mode use `--to mongo` with `AGENTOS_MONGO_URI` set in the environment.

4. **Create the first admin** (`agentos users create-admin`, or the setup page), then accounts for other people.
5. **Check the instance:** `agentos doctor --project ./my-2.0-project`.
6. Your v1 Python code keeps running. To get label-checked workflows, rebuild the important automations as flows
   in the visual builder (or **Describe it**) and publish them through the security check.

The v1 Python API and features are documented in the repository:
[README_v1.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/v1/README_v1.md). Stability guarantees:
[API stability](API_STABILITY.md).
