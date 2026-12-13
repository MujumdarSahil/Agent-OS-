# Use case 32: workspaces, several customers on one AgentOS (6.5)

MOCK only: the real FastAPI app in an isolated temp home (File storage, no network). Threat model:
[docs/evidence/6.5.md](../../../docs/evidence/6.5.md).

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe examples\usecases\32-workspaces\run.py
```

CI runs it through `tests/e2e/test_usecase_32.py`.

## Benign

- The first setup admin is the instance super-admin. From a browser session they create workspace `acme` (first admin
  Alice) and `globex` (first admin Bob). Both creations are written to the instance audit log, whose hash chain
  verifies.
- Bob's API token is bound to `globex`: he stores a flow and a vault secret there. Alice's token is bound to `acme`.
- Carol is a viewer in `acme` and a builder in `globex`. `GET /api/v2/workspaces` lists both with her role in each;
  she switches her session explicitly (`POST /api/v2/auth/workspace`, audited) and each workspace shows only its own
  flows.
- `globex` is backed up on its own; the signed archive manifest says `"workspace_id": "globex"`.

## Attack inputs

| Attack | Result |
| --- | --- |
| Alice's acme token reads, lists and runs globex's flow; lists the vault | 404 / not listed / same answer as an unknown flow id; globex's secret name and value never appear |
| Alice's API token asks to switch workspace | refused (a token is bound to one workspace) |
| Alice's browser session switches to globex (not a member) | 404 `Workspace not found` (same as an unknown workspace) |
| Bob (admin of globex) lists the instance's users | 403: users, SSO, legacy token, sandbox and system settings need admin in `default` |
| The super-admin calls `/api/v2/super/*` with an API token | 403: super-admin works from a browser session only |
| globex's backup is restored into acme | refused before anything is written (`restore never crosses workspaces`) |
| Slack interactivity for a workspace that does not exist | 404, the same answer as "not configured" |
| The token of an archived workspace | 401 on the next request |

The full route-by-route canary sweep is `tests/integration/server/test_workspace_isolation_6_5.py`.
