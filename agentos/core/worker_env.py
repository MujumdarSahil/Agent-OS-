"""6.6-pre: start-up requirements of a standalone flow worker (pure; no server imports).

Used by the CLI (``agentos worker``, before it starts the worker process) and by ``agentos_server.worker``.
"""
from __future__ import annotations

import os
from typing import Mapping, Optional


class WorkerStartError(RuntimeError):
    """The standalone worker refuses to start (configuration)."""


def require_shared_backends(env: Optional[Mapping[str, str]] = None) -> None:
    """Owner decision 6.6-pre: a separate worker process needs the shared queue (Redis) and Mongo storage."""
    env = os.environ if env is None else env
    missing = []
    if not (env.get("AGENTOS_REDIS_URI") or env.get("AGENTOS_REDIS_URL")):
        missing.append("AGENTOS_REDIS_URI (an in-process queue cannot be shared with the API process)")
    if not env.get("AGENTOS_MONGO_URI"):
        missing.append("AGENTOS_MONGO_URI (file storage is not safe across processes)")
    if missing:
        raise WorkerStartError("agentos worker refuses to start: set " + " and ".join(missing))
