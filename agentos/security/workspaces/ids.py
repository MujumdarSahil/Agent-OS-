"""6.5: workspace ids.

A workspace id is short, lower-case and path-safe (it names a folder in the File backend and is part of every Mongo
key), so it is validated everywhere it enters the system.
"""

from __future__ import annotations

import re

DEFAULT_WORKSPACE = "default"
WORKSPACE_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")


class InvalidWorkspaceId(ValueError):
    """A workspace id that is not ``[a-z0-9][a-z0-9-]{0,39}``."""


def validate_workspace_id(value: object) -> str:
    if not isinstance(value, str) or not WORKSPACE_ID_RE.fullmatch(value):
        raise InvalidWorkspaceId(f"invalid workspace id: {value!r} (expected [a-z0-9][a-z0-9-]{{0,39}})")
    return value
