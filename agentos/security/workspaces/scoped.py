"""6.5: per-workspace services behind one name.

``WorkspaceScoped(factory)`` builds one instance per workspace (lazily, cached) and forwards every attribute read to
the instance of the workspace bound to the current task. With no workspace bound it raises ``NoWorkspaceContext``:
the server's state objects (``app.state.storage``, ``app.state.vault``, ``app.state.audit`` ...) cannot be used
without choosing a workspace first, and there is no instance that spans workspaces.

Setting a public attribute on the proxy:
- with a workspace bound: sets it on that workspace's instance only (a value read from one workspace can never be
  copied into another this way);
- with no workspace bound (server wiring at start-up): configures every instance, current and future. Only
  workspace-independent values (or other ``WorkspaceScoped`` proxies) may be wired this way.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List

from agentos.security.workspaces.context import current_workspace
from agentos.security.workspaces.ids import validate_workspace_id


class WorkspaceScoped:
    __slots__ = ("_ws_factory", "_ws_cache", "_ws_overrides", "_ws_name")

    def __init__(self, factory: Callable[[str], Any], name: str = "service") -> None:
        object.__setattr__(self, "_ws_factory", factory)
        object.__setattr__(self, "_ws_cache", {})
        object.__setattr__(self, "_ws_overrides", {})
        object.__setattr__(self, "_ws_name", name)

    def for_workspace(self, workspace_id: str) -> Any:
        cache: Dict[str, Any] = self._ws_cache
        inst = cache.get(workspace_id)
        if inst is None:
            inst = self._ws_factory(validate_workspace_id(workspace_id))
            for k, v in self._ws_overrides.items():
                setattr(inst, k, v)
            cache[workspace_id] = inst
        return inst

    def current(self) -> Any:
        return self.for_workspace(current_workspace())

    def instances(self) -> List[tuple[str, Any]]:
        """(workspace id, instance) of every workspace built so far (shutdown, broadcast configuration)."""
        return list(self._ws_cache.items())

    def forget(self, workspace_id: str) -> None:
        self._ws_cache.pop(workspace_id, None)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.current(), name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name.startswith("_ws_"):
            object.__setattr__(self, name, value)
            return
        from agentos.security.workspaces.context import current_workspace_or_none

        ws = current_workspace_or_none()
        if ws is not None:
            setattr(self.for_workspace(ws), name, value)
            return
        self._ws_overrides[name] = value
        for inst in self._ws_cache.values():
            setattr(inst, name, value)

    def __repr__(self) -> str:
        return f"WorkspaceScoped({self._ws_name}, built={sorted(self._ws_cache)})"


def is_scoped(obj: Any) -> bool:
    return isinstance(obj, WorkspaceScoped)


def resolve(obj: Any) -> Any:
    """The current workspace's instance of a scoped proxy; anything else unchanged."""
    return obj.current() if isinstance(obj, WorkspaceScoped) else obj
