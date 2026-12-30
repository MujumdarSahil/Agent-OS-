"""Worker for leasing, executing, and heartbeat-renewing flow jobs."""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any, Optional

from agentos.engine.flows.engine import FlowEngine
from agentos.engine.flows.models import FlowDefinition
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.proxy import MockTransport
from agentos.engine.flows.state import RunStatus
from agentos.engine.queue.ports import QueueBackend, QueueJob
from agentos.storage.ports import FencingTokenError, Storage

logger = logging.getLogger(__name__)


class FlowWorker:
    """
    Executes flow jobs leased from a QueueBackend.
    Maintains a heartbeat task that renews the lease every lease_timeout / 3 seconds.
    Aborts immediately upon FencingTokenError if its lease has been superseded.
    """

    def __init__(
        self,
        queue: QueueBackend,
        storage: Storage,
        worker_id: Optional[str] = None,
        lease_timeout_s: float = 30.0,
        policy: Optional[SecurityPolicy] = None,
        transport_registry: Optional[dict[str, Any]] = None,
        custom_llm: Any | None = None,
        track_labels: bool = True,
        secret_resolver: Any | None = None,
        mcp_manager: Any | None = None,
        usage: Any | None = None,
        sandbox: Any | None = None,
        staging_registry: Any | None = None,
    ) -> None:
        # 4.3: builds the transports of a staging / draft run (simulated sends unless mapped); None = all simulated
        self.staging_registry = staging_registry
        self.sandbox = sandbox  # 3.5: sandbox service for the code tools (None: they refuse, fail closed)
        self.usage = usage  # 3.2: ledger, budgets, run limits (shared by every engine of this server)
        self.mcp_manager = mcp_manager  # 2.5a: runs approved MCP tools for agent nodes
        # 2.3: resolves {"vault": name} credential headers for http_request (e.g. Vault.reveal)
        self.secret_resolver = secret_resolver
        self.queue = queue
        self.storage = storage
        self.worker_id = worker_id or f"worker_{uuid.uuid4().hex[:8]}"
        self.lease_timeout_s = lease_timeout_s
        # 6.6-pre: optional async hook(workspace_id) awaited before a job of that workspace runs (the standalone worker
        # loads the workspace's policy state there); the job currently being processed (None when idle)
        self.before_job: Any | None = None
        self.current_job: Optional[QueueJob] = None
        self.policy = policy or SecurityPolicy()
        self.transport_registry = transport_registry or {"send_email": MockTransport()}
        self.custom_llm = custom_llm
        self.track_labels = track_labels

    async def run_once(self) -> Optional[str]:
        """
        Attempt to lease and process one job from the queue.
        Returns the run_id processed, or None if no job was available.
        """
        job = await self.queue.lease(self.worker_id, self.lease_timeout_s)
        if job is None:
            return None

        # 6.5: everything this job reads or writes is bound to the job's workspace. A worker built on one
        # workspace's Storage (not the server's per-workspace proxy) refuses jobs of any other workspace.
        from agentos.security.workspaces.context import bind_workspace
        from agentos.security.workspaces.scoped import is_scoped

        own = None if is_scoped(self.storage) else getattr(self.storage, "workspace_id", None)
        if own is not None and own != job.workspace_id:
            logger.error("Worker %s is bound to workspace %r; refusing job %s of workspace %r",
                         self.worker_id, own, job.job_id, job.workspace_id)
            await self.queue.fail(job.job_id, job.lease_id,  # type: ignore[arg-type]
                                  "workspace mismatch: this worker serves another workspace")
            return None
        self.current_job = job
        try:
            with bind_workspace(job.workspace_id):
                if self.before_job is not None:
                    await self.before_job(job.workspace_id)
                await self._process_job(job)
        finally:
            self.current_job = None
        return job.run_id

    async def _heartbeat_loop(self, job: QueueJob, cancel_event: asyncio.Event) -> None:
        """Renew lease every lease_timeout / 3 seconds until cancel_event is set."""
        interval = max(0.05, self.lease_timeout_s / 3.0)
        while not cancel_event.is_set():
            try:
                await asyncio.sleep(interval)
                if cancel_event.is_set():
                    break
                renewed = await self.queue.renew_lease(
                    job.job_id,
                    job.lease_id,  # type: ignore[arg-type]
                    self.lease_timeout_s,
                )
                if not renewed:
                    logger.warning(
                        "Worker %s failed to renew lease for job %s (superseded/expired)",
                        self.worker_id,
                        job.job_id,
                    )
                    break
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Error during lease renewal: %s", e)
                break

    async def _process_job(self, job: QueueJob) -> None:
        """Run or resume a flow job with heartbeat and fencing token."""
        if not job.lease_id:
            raise FencingTokenError(f"Job {job.job_id} has no active lease_id during worker execution")

        cancel_event = asyncio.Event()
        heartbeat_task = asyncio.create_task(self._heartbeat_loop(job, cancel_event))

        try:
            # 4.2: a test run is never run or resumed by a worker (fake transports only, via the test runner)
            from agentos.builder.flowtests.guard import TEST_RUN_MESSAGE, is_test_run

            run_rec = await self.storage.runs.get(job.run_id)
            if is_test_run(run_rec):
                await self.queue.fail(job.job_id, job.lease_id, TEST_RUN_MESSAGE)  # type: ignore[arg-type]
                return

            # 1. Fetch the flow version the run was started with (4.3: a draft run uses its snapshot) and the
            #    transports of its environment (staging / draft: simulated sends unless an admin mapped channels)
            if not self.storage.flows:
                raise ValueError("Storage does not have a flows repository configured")
            from agentos.engine.flows.environments import run_flow_and_registry

            flow_def, registry = await run_flow_and_registry(self.storage, run_rec, job.flow_id, job.version,
                                                             self.transport_registry, self.staging_registry)
            if flow_def is None:
                await self.queue.fail(
                    job.job_id,
                    job.lease_id,  # type: ignore[arg-type]
                    f"Flow {job.flow_id!r} v{job.version} not found in storage",
                )
                return
            flow_record = await self.storage.flows.get_version(job.flow_id, job.version) if job.version else None

            # 6.1: the active company rules of this storage, read before every job (another process may have
            # changed them). A read error fails the job (fail closed), never runs it without the rules.
            from agentos.storage.company_rules_store import refresh_policy

            await refresh_policy(self.storage, self.policy)

            # 2. Build engine configured with worker's lease_id and fencing validator
            engine = FlowEngine(
                flow=flow_def,
                storage=self.storage,
                policy=self.policy,
                transport_registry=registry,
                custom_llm=self.custom_llm,
                track_labels=self.track_labels,
                lease_id=job.lease_id,
                fencing_checker=self.queue.validate_lease,
                secret_resolver=self.secret_resolver,
                mcp_manager=self.mcp_manager,
                # hashes of the MCP tools approved when this version was published (re-checked per run)
                expected_mcp_hashes=((flow_record.analysis if flow_record else None) or {}).get("mcp_tools") or {},
                usage=self.usage,
                sandbox=self.sandbox,
            )

            # 3. Requirement 3: Decide run vs resume strictly from event log
            events = await self.storage.events.list(job.run_id, after_seq=0)
            has_started = any(e.type == "run_started" for e in events)

            if has_started:
                state = await engine.resume(job.run_id)
            else:
                state = await engine.run(run_id=job.run_id, inputs=job.inputs)

            # 4. Handle engine outcome and update queue status
            if state.status == RunStatus.WAITING:
                # Approval needed: free the worker (Requirement 4)
                await self.queue.release_for_waiting(
                    job.job_id,
                    job.lease_id,  # type: ignore[arg-type]
                    reason=(state.waiting_details or {}).get("reason") or "waiting_for_approval",
                )
            elif state.status == RunStatus.SUCCEEDED:
                await self.queue.complete(job.job_id, job.lease_id)  # type: ignore[arg-type]
            elif state.status in (RunStatus.FAILED, RunStatus.CANCELLED):
                await self.queue.fail(
                    job.job_id,
                    job.lease_id,  # type: ignore[arg-type]
                    error=state.error or "execution_failed",
                )

        except asyncio.CancelledError:
            # 6.6-pre: the worker is stopping (SIGTERM past the grace period): give the job back, fenced. If the lease
            # is no longer ours nothing changes; another worker resumes from the event log (a committed direct
            # sink is not sent again; an agent or subflow that already sent something waits for a person).
            await asyncio.shield(self._release(job))
            raise
        except FencingTokenError as fencing_err:
            # Worker lease expired or was superseded: stop execution immediately
            logger.info(
                "Worker %s lost lease for run %s: %s; stopping execution.",
                self.worker_id,
                job.run_id,
                fencing_err,
            )
        except Exception as err:
            logger.exception("Error processing flow run %s: %s", job.run_id, err)
            try:
                await self.queue.fail(
                    job.job_id,
                    job.lease_id,  # type: ignore[arg-type]
                    error=str(err),
                )
            except FencingTokenError:
                pass
        finally:
            cancel_event.set()
            heartbeat_task.cancel()
            try:
                await heartbeat_task
            except asyncio.CancelledError:
                pass

    async def _release(self, job: QueueJob) -> None:
        release = getattr(self.queue, "release", None)
        if release is None or not job.lease_id:
            return  # backends without release(): the lease expires and another worker leases the job
        try:
            await release(job.job_id, job.lease_id)
            logger.info("Worker %s released job %s (run %s) on shutdown", self.worker_id, job.job_id, job.run_id)
        except FencingTokenError:
            logger.info("Worker %s: lease of job %s already gone; nothing released", self.worker_id, job.job_id)
        except Exception as e:
            logger.warning("Worker %s could not release job %s: %s", self.worker_id, job.job_id, type(e).__name__)
