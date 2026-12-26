"""6.5 workspaces: several teams or customers on one AgentOS, strictly isolated.

- ``ids``: workspace id rules; ``DEFAULT_WORKSPACE``.
- ``context``: the workspace bound to the current task (fail closed when none).
- ``keys``: per-workspace keys derived from the master key (HKDF-SHA256).
- ``root``: ``StorageRoot`` (one Storage per workspace) and the instance-wide workspace registry.
- ``scoped``: ``WorkspaceScoped`` per-workspace service proxies used by the server's state.
Mongo enforcement lives in ``agentos.storage.mongo.workspace``; File enforcement in ``agentos.storage.file``.
"""

from agentos.security.workspaces.context import (
    CrossWorkspaceError,
    NoWorkspaceContext,
    bind_workspace,
    current_workspace,
    current_workspace_or_none,
    reset_workspace,
    set_workspace,
    unbound,
)
from agentos.security.workspaces.ids import DEFAULT_WORKSPACE, InvalidWorkspaceId, validate_workspace_id

__all__ = [
    "CrossWorkspaceError", "DEFAULT_WORKSPACE", "InvalidWorkspaceId", "NoWorkspaceContext", "bind_workspace",
    "current_workspace", "current_workspace_or_none", "reset_workspace", "set_workspace", "unbound",
    "validate_workspace_id",
]
