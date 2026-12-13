"""
FastAPI app factory for the AgentOS backend server.

Usage:
    from agentos_server.app import create_app
    app = create_app(project_path="/path/to/my-project")
"""

# 4.4: Early offline mode bootstrap before any litellm/crewai/tiktoken imports
import agentos.security.offline_bootstrap  # noqa: F401

import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

# Paths that are never answered with the UI (they keep their own 404s and handlers).
_NON_UI_PREFIXES = ("api", "hooks", "ws")


class SPAStaticFiles(StaticFiles):
    """2.4d-fix: built UI with a single-page-app fallback.

    A client route such as /flows/<id> (no file extension, not under /api, /hooks or /ws) is answered
    with index.html so deep links and reloads work in single-port mode. Real files are served as before;
    a missing asset (has an extension) and anything under /api, /hooks, /ws still 404. The Host and
    token checks run in SecurityMiddleware before this, unchanged.
    """

    async def get_response(self, path: str, scope):
        try:
            return await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            rel = path.replace("\\", "/").strip("/")  # StaticFiles passes an OS path (backslashes on Windows)
            first = rel.split("/", 1)[0]
            last = rel.rsplit("/", 1)[-1]
            if exc.status_code != 404 or first in _NON_UI_PREFIXES or "." in last:
                raise
            return await super().get_response("index.html", scope)

from agentos_server.run_manager import RunManager
from agentos.governance.governance_engine import GovernanceEngine

logger = logging.getLogger(__name__)


from typing import Any, Optional

# 4.2: the admin config loaders live in agentos.governance.admin_config (shared with the CLI); re-exported here.
from agentos.governance.admin_config import (  # noqa: F401,E402
    INTERNAL_DOMAINS_ENV,
    load_internal_domains,
    HTTP_ALLOWLIST_ENV,
    load_http_allowlist,
    load_github_repos,
    load_notifications_config,
    _security_section,
    load_allowlists,
    ALLOW_DECLASSIFIED_DESTRUCTIVE_ENV,
    ALLOW_EXTRACTION_DESTRUCTIVE_ENV,
    load_allow_declassified_for_destructive,
    load_separation_of_duties,
    load_allow_extraction_for_destructive,
    load_price_overrides,
)


async def _recover_runs(app: Any) -> None:
    """Startup recovery for the bound workspace: re-enqueue runs whose last state is queued/running."""
    try:
        storage = app.state.storage
        if not storage.flows:
            return
        terminal_events = {"run_succeeded", "run_failed", "run_cancelled"}
        from agentos.builder.flowtests.guard import is_test_run

        for r in await storage.runs.list(limit=1000):
            if not r.flow_id or is_test_run(r):  # 4.2: only the test runner advances test runs
                continue
            evs = await storage.events.list(r.run_id, after_seq=0)
            ev_types = [e.type for e in evs]
            if any(t in terminal_events for t in ev_types) or "run_waiting" in ev_types:
                continue
            start_ev = next((e for e in evs if e.type == "run_started"), None)
            inputs = (start_ev.data or {}).get("inputs", {}) if start_ev else r.outputs
            # 4.3: a draft run has no version (it runs its snapshot): job version 0
            ver = r.flow_version or (0 if r.environment == "draft" else 1)
            await app.state.queue.reenqueue(run_id=r.run_id, flow_id=r.flow_id, version=ver, inputs=inputs)
            logger.info("Startup recovery re-enqueued flow run %s", r.run_id)
    except Exception as e:
        logger.warning(f"Startup recovery failed: {e}")


def create_app(
    project_path: Optional[str] = None,
    storage: Optional[Any] = None,
) -> FastAPI:
    """
    Create and configure the AgentOS FastAPI application.

    Args:
        project_path: Optional absolute path to the AgentOS project directory.
        storage: Optional pre-configured Storage instance (File or Mongo).
    """
    from agentos.core.logging_config import setup_logging
    from agentos.__version__ import __version__
    setup_logging()

    if project_path is None:
        project_path = os.environ.get("AGENTOS_PROJECT", os.getcwd())
    project_path = os.path.abspath(project_path)

    # 6.6-pre: server-mode enforcement, the real-home guard and .env loading (shared with `agentos worker`)
    from agentos_server import bootstrap as _boot
    _boot.prepare_process(project_path, storage)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        from agentos.legacy.bootstrap import register_builtin_components
        register_builtin_components()
        logger.info(f"AgentOS API starting for project: {project_path}")

        # 5.5: numbered schema migrations (wraps the 4.3 environments migration).
        # Fresh empty installs stamp LATEST_VERSION; file store backs up before migrating;
        # Mongo mode refuses to start until `agentos migrate` is run.
        from agentos.security.workspaces.context import bind_workspace as _bind
        from agentos.security.workspaces.context import reset_workspace as _reset_ws
        from agentos.security.workspaces.context import set_workspace as _set_ws
        _default_tok = _set_ws("default")  # 6.5: start-up below acts in "default" unless it binds a workspace itself
        # 6.6-pre: Mongo root, keyring / KMS check, migrations, router cache (shared bootstrap)
        await _boot.open_storage(app, project_path)

        # Requirement 2: Startup recovery: find runs whose last state is queued/running (from event log)
        # and re-enqueue them. 6.5: per workspace, bound to it (the job carries that workspace).
        for _ws in await app.state.workspaces.workspace_ids():
            with _bind(_ws):
                await _recover_runs(app)

        # Start cron trigger scheduler
        if hasattr(app.state, "scheduler") and app.state.scheduler:
            # Fails startup with a clear error if schedules exist but croniter is missing.
            for _ws in await app.state.workspaces.workspace_ids():
                with _bind(_ws):
                    await app.state.scheduler.ensure_cron_support()

        # 2.4c: provider keys stored in the vault are used first (shared bootstrap)
        await _boot.export_provider_keys(app)

        # 3.3 / 6.1 / 5.3: per-workspace start-up (usage plans, alert rules, Slack channels, outbox recovery, approval
        # timers, company rules and approved packs into that workspace's policy, its notify worker).
        from agentos_server import workspace_wiring as _ww
        for _ws in await app.state.workspaces.workspace_ids():
            await _ww.ensure_started(app, _ws)
        app.state._ws_live = True  # a workspace created later is started on its first request or job

        # 5.2: Slack Socket Mode (outbound WebSocket) only when an admin enabled it; restarted on config change
        from agentos_server.approvals.socket_mode import start_socket_mode, stop_socket_mode

        async def _restart_slack_socket() -> None:
            await stop_socket_mode(app)
            await start_socket_mode(app)

        app.state.restart_slack_socket = _restart_slack_socket  # called from a request: the bound workspace only
        for _ws in await app.state.workspaces.workspace_ids():  # 6.5: one client per workspace, created bound
            with _bind(_ws):
                await start_socket_mode(app)

        # 3.5: sandbox settings, leftover containers of a crashed server, old per-run workspaces
        try:
            await app.state.sandbox.get_settings()
            import asyncio as _aio_sb

            from agentos.security.sandbox.docker_backend import sweep_leftovers
            removed = await _aio_sb.to_thread(sweep_leftovers)
            swept = await _aio_sb.to_thread(app.state.sandbox.sweep)
            if removed or swept:
                logger.info("Sandbox: removed %d leftover container(s), %d old workspace(s)", removed, swept)
        except Exception as e:
            logger.warning("Sandbox start-up check failed: %s", type(e).__name__)

        # 3.4: compute the dummy password hash for unknown-user logins in the background (equal login timing)
        import asyncio as _aio

        # Print where to log in (never the token itself)
        server_port = int(os.environ.get("AGENTOS_PORT", 8000))
        print_startup_auth_banner(app.state.api_token, server_port=server_port)

        # 3.1: startup + config entries (best effort: the server still starts if the audit store is down,
        # but every audited admin action then fails closed with 503)
        from agentos_server.audit_support import audit_shutdown, audit_startup
        mode = "platform" if getattr(app.state.storage, "backend", "file") == "mongo" else "standalone"
        await audit_startup(app, project_path, mode, __version__)

        # 4.4: system settings (offline mode, data residency, trusted local model servers)
        await _boot.load_system_settings(app)
        _reset_ws(_default_tok)  # nothing below (nor any task it starts) inherits a workspace

        # Opt-in in-process flow worker (Standalone): AGENTOS_INPROCESS_WORKER=1 (binds each job's workspace)
        from agentos_server.inprocess_worker import InProcessFlowWorker, inprocess_worker_enabled
        app.state.inprocess_worker = None
        if inprocess_worker_enabled() and os.environ.get("AGENTOS_EXTERNAL_WORKERS", "").strip() == "1":
            logger.info("AGENTOS_EXTERNAL_WORKERS=1: separate `agentos worker` processes run flows; the in-process "
                        "worker stays off")
        elif inprocess_worker_enabled():
            app.state.inprocess_worker = InProcessFlowWorker(app)
            app.state.inprocess_worker.start()
        if hasattr(app.state, "scheduler") and app.state.scheduler:
            app.state.scheduler.start()
        app.state.access_warm_task = _aio.create_task(app.state.access.warm())

        # offline start-up self-check + 3.6b OpenTelemetry (shared bootstrap)
        _boot.finish(app)

        yield
        with _bind("default"):
            await audit_shutdown(app, mode, __version__)
        # Stop the in-process worker before storage is closed
        if getattr(app.state, "inprocess_worker", None) is not None:
            await app.state.inprocess_worker.stop()
            app.state.inprocess_worker = None
        # 5.2: stop the Slack Socket Mode client (no leftover task)
        await stop_socket_mode(app, all_workspaces=True)
        # 3.3 / 2.5a: every workspace's notification worker and MCP server child processes (no orphans)
        app.state._ws_live = False
        await _ww.stop_all(app)
        # Stop scheduler
        if hasattr(app.state, "scheduler") and app.state.scheduler:
            try:
                await app.state.scheduler.stop()
            except Exception:
                pass
        # Close mongo client if present
        try:
            await app.state.workspaces.close()
        except Exception:
            pass
        logger.info("AgentOS API shutting down.")

    app = FastAPI(
        title="AgentOS API",
        description="REST API for the AgentOS multi-agent framework",
        version=__version__,
        lifespan=lifespan,
    )

    # -----------------------------------------------------------------------
    # CORS — only in dev mode (`agentos serve --dev` sets AGENTOS_DEV=1): allow the Vite dev server (5173) / 3000.
    # 5.7a F07: outside dev mode no cross-origin reads at all. The built UI is same-origin and the Vite dev server
    # proxies /api, so credentialed CORS for other local ports only let any page on those ports read the API.
    # -----------------------------------------------------------------------
    if os.environ.get("AGENTOS_DEV") == "1":
        app.add_middleware(
            CORSMiddleware,
            allow_origins=[
                "http://localhost:5173",
                "http://127.0.0.1:5173",
                "http://localhost:3000",
                "http://127.0.0.1:3000",
            ],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    # -----------------------------------------------------------------------
    # App state — shared between all requests
    # -----------------------------------------------------------------------
    app.state.project_path = project_path
    gov = GovernanceEngine()
    gov.initialize_security_policies()
    app.state.governance = gov
    app.state.run_manager = RunManager(governance=gov)
    app.state.failed_providers = set()

    # 6.6-pre: storage root, key manager / KMS, PII log filter, queue, per-workspace services, vault check, scheduler
    # (API role only), access / MFA / SSO, transports, OAuth, approval dispatch, sandbox: ONE shared bootstrap
    # (agentos_server/bootstrap.py), also used by `agentos worker`.
    _boot.bootstrap_runtime(app, project_path, storage, role="api")

    # Local API token
    from agentos_server.auth import get_or_create_api_token, print_startup_auth_banner, SecurityMiddleware
    api_token = get_or_create_api_token()
    app.state.api_token = api_token

    # -----------------------------------------------------------------------
    # Security Middleware: Host header validation & Token Authentication (HTTP & WS)
    # -----------------------------------------------------------------------
    # 6.5: inside the auth middleware: every request is bound to the workspace of its principal before any handler
    # touches app.state.storage (or any other per-workspace service).
    from agentos_server.workspace_wiring import WorkspaceMiddleware
    from agentos.security.workspaces.context import NoWorkspaceContext

    @app.exception_handler(NoWorkspaceContext)
    async def _no_workspace(_request: Any, _exc: NoWorkspaceContext) -> Any:
        # 6.5: a logged-in user with no active membership reached workspace data: refused, nothing read or written
        from fastapi.responses import JSONResponse

        return JSONResponse(status_code=409, content={"detail": "You are not a member of any active workspace"})

    from agentos.security.kms import KeyUnavailableError as _KeyUnavailable

    @app.exception_handler(_KeyUnavailable)
    async def _key_unavailable(_request: Any, exc: _KeyUnavailable) -> Any:
        # 6.6a: fail closed when a data key cannot be obtained (KMS down, permission revoked, wrong key id). The body
        # names no provider detail; the log names provider, key id, scope and code (never key material).
        from fastapi.responses import JSONResponse

        logger.error("Key manager unavailable: provider=%s key_id=%s scope=%s code=%s",
                     exc.provider, exc.key_id, exc.scope, exc.code)
        return JSONResponse(status_code=503, content={"detail": "Key manager unavailable"})

    app.add_middleware(WorkspaceMiddleware)
    app.add_middleware(SecurityMiddleware, api_token=api_token)
    # 5.7a F09: CSP (frame-ancestors 'none'), X-Frame-Options, nosniff, Referrer-Policy on every HTTP response.
    # Added last = outermost, so responses refused by the auth middleware (401/403) carry them too.
    from agentos_server.security_headers import SecurityHeadersMiddleware

    app.add_middleware(SecurityHeadersMiddleware)

    # -----------------------------------------------------------------------
    # Register API routes
    # -----------------------------------------------------------------------
    from agentos_server.routes.health import router as health_router
    from agentos_server.routes.agents import router as agents_router
    from agentos_server.routes.tools import router as tools_router
    from agentos_server.routes.crews import router as crews_router
    from agentos_server.routes.missions import router as missions_router
    from agentos_server.routes.runs import router as runs_router
    from agentos_server.routes.checkpoints import router as checkpoints_router
    from agentos_server.routes.builder import router as builder_router
    from agentos_server.routes.mcp_plugins import router as mcp_router
    from agentos_server.routes.governance import router as governance_router
    from agentos_server.routes.packaging import router as packaging_router
    from agentos_server.routes.templates import router as templates_router
    from agentos_server.routes.federation import router as federation_router
    from agentos_server.routes.providers import router as providers_router

    app.include_router(health_router, prefix="/api")
    app.include_router(agents_router, prefix="/api")
    app.include_router(tools_router, prefix="/api")
    app.include_router(crews_router, prefix="/api")
    app.include_router(missions_router, prefix="/api")
    app.include_router(runs_router, prefix="/api")
    app.include_router(checkpoints_router, prefix="/api")
    app.include_router(builder_router, prefix="/api")
    app.include_router(mcp_router, prefix="/api")
    app.include_router(governance_router, prefix="/api")
    app.include_router(packaging_router, prefix="/api")
    app.include_router(templates_router, prefix="/api")
    app.include_router(federation_router, prefix="/api")
    app.include_router(providers_router, prefix="/api")

    from agentos_server.routes_v2 import router as v2_router
    app.include_router(v2_router, prefix="/api/v2")

    from agentos_server.routes_hooks import router as hooks_router
    app.include_router(hooks_router)

    # -----------------------------------------------------------------------
    # Serve built frontend in production mode: packaged copy first (wheel
    # installs), then the ui/ build output (source checkouts).
    # -----------------------------------------------------------------------
    package_static = os.path.join(os.path.dirname(__file__), "static")
    checkout_dist = os.path.join(os.path.dirname(os.path.dirname(__file__)), "ui", "dist")
    frontend_dist = package_static if os.path.isfile(os.path.join(package_static, "index.html")) else checkout_dist
    # 2.4c: the launcher points at a freshly built ui/dist explicitly (wins over an older packaged build).
    ui_override = os.environ.get("AGENTOS_UI_DIST")
    if ui_override and os.path.isfile(os.path.join(ui_override, "index.html")):
        frontend_dist = ui_override
    if os.path.exists(frontend_dist):
        app.mount("/", SPAStaticFiles(directory=frontend_dist, html=True), name="frontend")
        logger.info(f"Serving frontend from {frontend_dist}")

    return app
