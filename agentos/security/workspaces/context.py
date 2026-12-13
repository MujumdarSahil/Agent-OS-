"""6.5: the current workspace of this task (request, worker job, scheduler pass).

There is no default: reading the current workspace when none is bound raises ``NoWorkspaceContext``, so a code path
that forgot to bind one fails closed instead of reading every workspace. The value lives in a ``ContextVar``: tasks
started inside a bound block inherit it, tasks started at server start-up do not (they bind per job).
"""

from __future__ import annotations

import contextlib
from contextvars import ContextVar
from typing import Iterator, Optional

from agentos.security.workspaces.ids import validate_workspace_id

_CURRENT: ContextVar[Optional[str]] = ContextVar("agentos_workspace", default=None)


class NoWorkspaceContext(RuntimeError):
    """Workspace data was requested but no workspace is bound to this task (fail closed)."""


class CrossWorkspaceError(RuntimeError):
    """A document, key or job of one workspace reached code bound to another workspace."""


def current_workspace() -> str:
    ws = _CURRENT.get()
    if ws is None:
        raise NoWorkspaceContext("no workspace is bound to this task (workspace data needs an explicit workspace)")
    return ws


def current_workspace_or_none() -> Optional[str]:
    """For logging and diagnostics only; never use the result to pick data."""
    return _CURRENT.get()


def set_workspace(workspace_id: str):
    """Bind ``workspace_id`` for the rest of this task; returns the token for ``reset_workspace``."""
    return _CURRENT.set(validate_workspace_id(workspace_id))


def reset_workspace(token) -> None:
    _CURRENT.reset(token)


@contextlib.contextmanager
def bind_workspace(workspace_id: str) -> Iterator[str]:
    """``with bind_workspace("acme"):`` everything inside reads and writes workspace ``acme`` only."""
    token = set_workspace(workspace_id)
    try:
        yield workspace_id
    finally:
        _CURRENT.reset(token)


@contextlib.contextmanager
def unbound() -> Iterator[None]:
    """No workspace inside (tests of the fail-closed paths; system code that must not touch workspace data)."""
    token = _CURRENT.set(None)
    try:
        yield
    finally:
        _CURRENT.reset(token)
