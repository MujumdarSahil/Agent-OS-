"""6.6-pre: standalone flow worker (``agentos worker``, ``AGENTOS_ROLE=worker``).

Runs :class:`agentos.engine.flows.worker.FlowWorker` against the shared queue with the SAME bootstrap as the API server
(:mod:`agentos_server.bootstrap`: home guard, offline bootstrap first, server-mode check, key manager / KMS, vault
check, workspaces, transports, approval dispatch, sandbox). No HTTP routes, no uvicorn, no scheduler (the scheduler runs
only in the API role), no Slack Socket Mode, no notify worker, no start-up run recovery.

Shutdown (SIGTERM / SIGINT): stop leasing, wait up to ``AGENTOS_WORKER_GRACE_S`` (default 30 s) for the current job,
then cancel it; the cancelled job is released with its fencing token (``queue.release``) so another worker resumes it
from the event log. A lease that is no longer ours is never touched.
"""

# 4.4: offline mode bootstrap before any litellm/crewai/tiktoken import
import agentos.security.offline_bootstrap  # noqa: F401

import asyncio
import logging
import os
import signal
import sys
import socket
import time
import uuid
from pathlib import Path
from typing import Any, Optional

from agentos.core.worker_env import WorkerStartError, require_shared_backends  # noqa: F401  (re-exported)
from agentos.engine.flows.worker import FlowWorker

logger = logging.getLogger(__name__)

GRACE_ENV = "AGENTOS_WORKER_GRACE_S"
HEARTBEAT_ENV = "AGENTOS_WORKER_HEARTBEAT_FILE"
DEFAULT_GRACE_S = 30.0


def new_worker_id(prefix: str = "worker") -> str:
    return f"{prefix}-{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"


def grace_seconds() -> float:
    raw = (os.environ.get(GRACE_ENV) or "").strip()
    try:
        return max(0.0, float(raw)) if raw else DEFAULT_GRACE_S
    except ValueError:
        return DEFAULT_GRACE_S


def build_flow_worker(holder: Any, worker_id: str, lease_timeout_s: float = 30.0) -> FlowWorker:
    """A FlowWorker on the holder's shared services (identical for the in-process and the standalone worker)."""
    state = holder.state
    return FlowWorker(
        queue=state.queue,
        storage=state.storage,
        worker_id=worker_id,
        lease_timeout_s=lease_timeout_s,
        policy=getattr(state, "security_policy", None),
        transport_registry=state.transport_registry,
        # 2.3: {"vault": name} credential headers on http_request resolve through the app vault.
        # 6.5: resolved per call, so each job reads the vault of its own (bound) workspace
        secret_resolver=((lambda name, _v=state.vault: _v.reveal(name))
                         if getattr(state, "vault", None) is not None else None),
        # 2.5a: approved MCP tools run through the app's manager (same loop as this worker)
        mcp_manager=getattr(state, "mcp_manager", None),
        # 3.2: usage ledger, budgets and run limits
        usage=getattr(state, "usage", None),
        # 3.5: sandbox for python_exec / shell_exec / file_* (fail closed without a backend)
        sandbox=getattr(state, "sandbox", None),
        # 4.3: transports of staging / draft runs (simulated unless the admin mapped staging channels)
        staging_registry=getattr(state, "staging_registry", None),
    )


class FlowWorkerLoop:
    """Runs ``FlowWorker.run_once`` in a loop until stopped (shared by the in-process and the standalone worker)."""

    def __init__(self, holder: Any, worker_id: Optional[str] = None, idle_sleep_s: float = 0.2,
                 lease_timeout_s: float = 30.0, heartbeat_path: Optional[str] = None) -> None:
        self.holder = holder
        self.worker_id = worker_id or new_worker_id()
        self.idle_sleep_s = idle_sleep_s
        self.lease_timeout_s = lease_timeout_s
        self.heartbeat_path = Path(heartbeat_path) if heartbeat_path else None
        self._stop = asyncio.Event()
        self._task: Optional[asyncio.Task] = None
        self._beat_task: Optional[asyncio.Task] = None
        self._last_beat = 0.0
        self.worker: Optional[FlowWorker] = None
        self.processed = 0

    def start(self) -> None:
        if self.worker is None:
            self.worker = build_flow_worker(self.holder, self.worker_id, self.lease_timeout_s)
        self._stop.clear()
        self._task = asyncio.create_task(self._loop(), name=f"agentos-flow-worker-{self.worker_id}")
        if self.heartbeat_path is not None and self._beat_task is None:
            # Separate task: the file stays fresh while a long run is in progress (liveness = event loop alive).
            self._beat_task = asyncio.create_task(self._beat_loop(), name=f"agentos-worker-beat-{self.worker_id}")

    async def _beat_loop(self) -> None:
        while not self._stop.is_set():
            self._beat()
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=5)
            except asyncio.TimeoutError:
                pass

    def _beat(self) -> None:
        if self.heartbeat_path is None:
            return
        now = time.time()
        if now - self._last_beat < 4:
            return
        self._last_beat = now
        try:
            self.heartbeat_path.write_text(str(int(now)), encoding="ascii")
        except OSError as e:
            logger.warning("Worker heartbeat file not written: %s", type(e).__name__)

    async def _loop(self) -> None:
        assert self.worker is not None
        while not self._stop.is_set():
            try:
                processed = await self.worker.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:  # keep the loop alive; the run itself records its failure
                logger.exception("Flow worker %s: job processing raised", self.worker_id)
                processed = None
            if processed is None:
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=self.idle_sleep_s)
                except asyncio.TimeoutError:
                    pass
            else:
                self.processed += 1

    @property
    def busy(self) -> bool:
        return self.worker is not None and self.worker.current_job is not None

    async def stop(self, grace_s: float = 10.0) -> None:
        """Stop leasing; wait up to ``grace_s`` for the current job, then cancel it (FlowWorker releases its lease)."""
        self._stop.set()
        if self._task is None:
            return
        try:
            await asyncio.wait_for(asyncio.shield(self._task), timeout=grace_s)
        except asyncio.TimeoutError:
            job = self.worker.current_job if self.worker else None
            logger.info("Flow worker %s: grace period over; cancelling job %s", self.worker_id,
                        job.job_id if job else "-")
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
        except Exception:
            pass
        self._task = None
        if self._beat_task is not None:
            self._beat_task.cancel()
            try:
                await self._beat_task
            except (asyncio.CancelledError, Exception):
                pass
            self._beat_task = None


async def start_worker_host(project_path: str, storage: Optional[Any] = None) -> Any:
    """Build a worker host through the shared bootstrap (role ``worker``) and run its async start-up."""
    from agentos_server import bootstrap
    from agentos_server import workspace_wiring
    from agentos.legacy.bootstrap import register_builtin_components
    from agentos.security.workspaces.context import reset_workspace, set_workspace

    project_path = os.path.abspath(project_path)
    bootstrap.prepare_process(project_path, storage)
    host = bootstrap.WorkerHost()
    bootstrap.bootstrap_runtime(host, project_path, storage, role="worker")
    register_builtin_components()
    tok = set_workspace("default")
    try:
        await bootstrap.open_storage(host, project_path)
        await bootstrap.export_provider_keys(host)
        for ws in await host.state.workspaces.workspace_ids():
            await workspace_wiring.ensure_started(host, ws)
        await bootstrap.load_system_settings(host)
    finally:
        reset_workspace(tok)
    bootstrap.finish(host)
    return host


async def close_worker_host(host: Any) -> None:
    from agentos_server import workspace_wiring

    try:
        await workspace_wiring.stop_all(host)
    except Exception:
        logger.exception("Worker: stopping per-workspace services failed")
    try:
        await host.state.workspaces.close()
    except Exception:
        pass


async def run_worker(project_path: str, *, stop_event: Optional[asyncio.Event] = None,
                     grace_s: Optional[float] = None, storage: Optional[Any] = None,
                     install_signals: bool = True) -> int:
    """Main loop of ``agentos worker``: returns the number of jobs processed."""
    host = await start_worker_host(project_path, storage)
    stop_event = stop_event or asyncio.Event()
    loop_obj = FlowWorkerLoop(host, heartbeat_path=os.environ.get(HEARTBEAT_ENV) or None)
    host.state.worker_loop = loop_obj

    aloop = asyncio.get_running_loop()
    previous: dict[int, Any] = {}
    if install_signals:
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                # SIGTERM (kubelet, docker stop) and SIGINT (Ctrl+C): stop leasing, then the grace period
                previous[sig] = signal.signal(sig, lambda s, f: aloop.call_soon_threadsafe(stop_event.set))
            except (ValueError, OSError):  # not the main thread / unsupported on this platform
                pass
    loop_obj.start()
    from agentos_server import workspace_wiring
    assert loop_obj.worker is not None
    loop_obj.worker.before_job = lambda ws: workspace_wiring.ensure_started(host, ws)  # a workspace created later
    logger.info("AgentOS worker %s started (project %s); scheduler not started (API role only)",
                loop_obj.worker_id, project_path)
    try:
        await stop_event.wait()
    finally:
        await loop_obj.stop(grace_seconds() if grace_s is None else grace_s)
        for sig, handler in previous.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass
        await close_worker_host(host)
        logger.info("AgentOS worker %s stopped after %d job(s)", loop_obj.worker_id, loop_obj.processed)
    return loop_obj.processed


def main(argv: Optional[list[str]] = None) -> int:
    """``python -m agentos_server.worker`` (what ``agentos worker`` and the container entrypoint start)."""
    import argparse

    from agentos.storage.locations import resolve_project_dir
    from agentos.core.logging_config import setup_logging

    ap = argparse.ArgumentParser(prog="agentos worker", description="Standalone AgentOS flow worker (6.6-pre)")
    ap.add_argument("--project", default=None)
    ap.add_argument("--grace", type=float, default=None)
    a = ap.parse_args(argv)
    setup_logging()
    try:
        require_shared_backends()
        processed = asyncio.run(run_worker(resolve_project_dir(a.project), grace_s=a.grace))
    except WorkerStartError as e:
        print(e, file=sys.stderr)
        return 2
    except RuntimeError as e:  # server-mode, home-guard, vault, key manager or migration refusal (names only)
        print(f"Worker refused to start: {e}", file=sys.stderr)
        return 1
    print(f"Worker stopped after {processed} job(s).", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
