"""
Opt-in in-process flow worker (Standalone mode).

Without a worker, runs enqueued by ``POST /api/v2/flows/{id}/runs`` stay ``queued``.
Setting ``AGENTOS_INPROCESS_WORKER=1`` starts one :class:`FlowWorker` loop inside the
server process for the app's lifespan. It is OFF by default.

- Uses the app's queue, storage and ``security_policy``.
- Uses ``app.state.transport_registry`` when configured. Otherwise it installs a
  ``MockTransport`` for ``send_email`` (nothing is delivered) and logs that clearly. The same
  registry is set on ``app.state`` so approval-resumed sinks use the same transport.
- Stopped and awaited on shutdown; no task outlives the app.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from agentos.engine.flows.proxy import MockTransport
from agentos_server.worker import FlowWorkerLoop, new_worker_id

logger = logging.getLogger(__name__)

ENV_FLAG = "AGENTOS_INPROCESS_WORKER"


def inprocess_worker_enabled() -> bool:
    return os.environ.get(ENV_FLAG, "").strip() == "1"


class InProcessFlowWorker(FlowWorkerLoop):
    """The API's opt-in worker: the shared :class:`FlowWorkerLoop` (6.6-pre) on the app's own services."""

    def __init__(self, app: Any, idle_sleep_s: float = 0.2, lease_timeout_s: float = 30.0) -> None:
        super().__init__(app, worker_id=new_worker_id("inprocess"), idle_sleep_s=idle_sleep_s,
                         lease_timeout_s=lease_timeout_s)
        self.app = app

    def start(self) -> None:
        state = self.app.state
        registry = getattr(state, "transport_registry", None)
        if not registry:
            registry = {"send_email": MockTransport()}
            state.transport_registry = registry
            logger.warning(
                "In-process flow worker: no transport registry configured; using MockTransport "
                "for send_email (MOCK: nothing is delivered)."
            )
        super().start()
        logger.info("In-process flow worker started (%s=1).", ENV_FLAG)

    async def stop(self, grace_s: float = 10.0) -> None:
        if self._task is None:
            return
        await super().stop(grace_s)
        logger.info("In-process flow worker stopped.")
