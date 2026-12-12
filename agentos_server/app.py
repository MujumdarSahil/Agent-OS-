"""
FastAPI app factory for the AgentOS backend server.

Usage:
    from agentos_server.app import create_app
    app = create_app(project_path="/path/to/my-project")
"""

# 4.4: Early offline mode bootstrap before any litellm/crewai/tiktoken imports
import agentos.core.offline_bootstrap  # noqa: F401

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
from agentos.core.governance import GovernanceEngine

logger = logging.getLogger(__name__)


from typing import Any, Optional

# 4.2: the admin config loaders live in agentos.core.admin_config (shared with the CLI); re-exported here.
from agentos.core.admin_config import (  # noqa: F401,E402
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
        from agentos.flowtests.guard import is_test_run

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

    # 3.5 (0a): with AGENTOS_FORBID_REAL_HOME=1, never start on a path inside the real ~/.agentos
    from agentos.core.home_guard import check_path, guard_enabled
    if guard_enabled():
        check_path(project_path, "project folder")
        from agentos.security.vault import default_master_key_path
        from agentos_server.auth import default_token_path
        if not os.environ.get("AGENTOS_MASTER_KEY"):
            default_master_key_path()
        if not os.environ.get("AGENTOS_API_TOKEN"):
            default_token_path()
        if storage is None:
            from agentos.storage.file import default_vault_path
            default_vault_path()
        if os.environ.get("AGENTOS_DATA_DIR"):
            check_path(os.environ["AGENTOS_DATA_DIR"], "AGENTOS_DATA_DIR")

    # Load API keys from .env (repo root first, then project directory overrides), in the one place that does
    # it. AGENTOS_SKIP_DOTENV=1 (e2e / screenshot servers): never load the developer's .env keys.
    from agentos.core.dotenv_loader import load_env_files
    load_env_files(project_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        from agentos.core.bootstrap import register_builtin_components
        register_builtin_components()
        logger.info(f"AgentOS API starting for project: {project_path}")

        # If Mongo URI is configured and storage was not explicitly provided, open Mongo storage
        mongo_uri = os.environ.get("AGENTOS_MONGO_URI")
        if mongo_uri and getattr(app.state, "_storage_explicit", False) is False:
            try:
                # 3.5 (0b): same resolver as the CLI (honours AGENTOS_MONGO_DB). 6.5: the Mongo root replaces the
                # file root; the per-workspace proxies keep their identity and rebuild on the new root.
                from agentos.core.locations import open_app_storage
                from agentos.workspaces.root import StorageRoot
                _mroot = StorageRoot.from_storage(await open_app_storage(project_path))
                from agentos_server import workspace_wiring as _ww
                _ww.install(app, _mroot)
                app.state.queue.set_storage(app.state.storage)
                from agentos.access import access_store_for
                app.state.access.store = access_store_for(_mroot.system)
                _ast = app.state.access.store  # 6.4: MFA and SSO stores follow the backend too
                app.state.mfa.mfa, app.state.mfa.used, app.state.mfa.pending = _ast.mfa, _ast.mfa_used, _ast.mfa_pending
                app.state.sso.store = _ast
                app.state.sso.vault = app.state.vault.for_workspace("default")
                app.state.sso._oidc = None
                from agentos.sandbox.store import sandbox_settings_store_for
                app.state.sandbox.settings_store = sandbox_settings_store_for(_mroot.system)
                # Use Mongo server-time leader lock in Platform mode (instance-wide lock collection)
                from agentos.triggers.scheduler import MongoLeaderLock
                if hasattr(app.state, "scheduler") and app.state.scheduler:
                    app.state.scheduler.leader_lock = MongoLeaderLock(_mroot.system.db.leader_locks)
            except Exception as e:
                # never log or raise the URI's user:password (rule 6): only the redacted form leaves this block
                import re as _re

                def _redact(text: str) -> str:
                    return _re.sub(r"(mongodb(?:\+srv)?://)[^@/\s]*@", r"\1***@", text)

                _safe_uri, _safe_err = _redact(str(mongo_uri)), _redact(str(e))
                logger.error(f"Failed to connect to Mongo at {_safe_uri}: {_safe_err}")
                raise RuntimeError(
                    f"AGENTOS_MONGO_URI is set but MongoDB is unreachable at {_safe_uri}: {_safe_err}"
                ) from None

        # 6.6a: the keyring lives in the (final) system store; reload it and, in KMS mode, unwrap "_system" and every
        # active workspace's data key now: a wrong key id, a revoked permission or an unreachable KMS stops start-up.
        _keys = getattr(app.state, "keys", None)
        if _keys is not None:
            from agentos.security.kms import KeyUnavailableError as _KUE
            from agentos.security.kms import keyring_docs_for as _keyring_docs
            _keys.docs = _keyring_docs(app.state.workspaces.system)
            await _keys.load()
            if _keys.mode == "kms":
                try:
                    _keys.check(await app.state.workspaces.workspace_ids())
                except _KUE as e:
                    raise RuntimeError(f"Key manager check failed, AgentOS will not start: {e}") from None

        # 5.5: numbered schema migrations (wraps the 4.3 environments migration).
        # Fresh empty installs stamp LATEST_VERSION; file store backs up before migrating;
        # Mongo mode refuses to start until `agentos migrate` is run.
        from agentos.workspaces.context import bind_workspace as _bind
        from agentos.workspaces.context import reset_workspace as _reset_ws
        from agentos.workspaces.context import set_workspace as _set_ws
        _default_tok = _set_ws("default")  # 6.5: start-up below acts in "default" unless it binds a workspace itself
        if getattr(app.state.storage, "location", None) or getattr(app.state.storage, "backend", None) == "mongo":
            from agentos.migrations import (
                PendingMigrationsError,
                check_migrations,
                ensure_schema_initialized,
                run_migrations,
            )

            plan = await check_migrations(app.state.storage)
            if plan.fresh_install:
                await ensure_schema_initialized(app.state.storage)
            elif plan.has_pending:
                if getattr(app.state.storage, "backend", "file") == "mongo":
                    raise PendingMigrationsError(
                        f"Pending database migrations (current version {plan.current_version}, "
                        f"latest {plan.latest_version}). Run 'agentos migrate' before starting the server."
                    )
                _, mig_res = await run_migrations(app.state.storage, auto_backup_file=True)
                if mig_res and mig_res.backup_path:
                    logger.info("Auto-backup before migration written to %s", mig_res.backup_path)
                if mig_res and mig_res.applied:
                    logger.info(
                        "Applied schema migrations v%d -> v%d (%s)",
                        mig_res.from_version,
                        mig_res.to_version,
                        ", ".join(r["name"] for r in mig_res.applied),
                    )

        # Pre-load fallback policy cache into in-memory router cache
        try:
            configs = await app.state.storage.provider_configs.list()
            from agentos.llm.router_factory import set_fallback_policy_cache
            set_fallback_policy_cache([c.model_dump() for c in configs])
        except Exception as e:
            logger.warning(f"Failed to pre-load fallback policy cache: {e}")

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

        # 2.4c: provider keys stored in the vault (named like GROQ_API_KEY) are used first. 6.5: process environment is
        # instance-wide, so only workspace "default"'s vault is exported (documented gap: other workspaces' provider
        # keys are not exported into the process environment).
        if getattr(app.state, "vault", None) is not None:
            try:
                from agentos.llm.provider_registry import export_vault_provider_keys

                loaded = await export_vault_provider_keys(app.state.vault.current())
                if loaded:
                    logger.info("Loaded provider keys from the vault: %s", ", ".join(loaded))
            except Exception as e:
                logger.warning("Could not load provider keys from the vault: %s", type(e).__name__)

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

            from agentos.sandbox.docker_backend import sweep_leftovers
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
        if getattr(app.state.storage, "system_settings", None) is not None:
            try:
                from agentos.core.system_settings import set_system_settings_cache

                sys_settings = await app.state.storage.system_settings.get()
                set_system_settings_cache(sys_settings)
            except Exception as e:
                logger.warning("Could not load system settings: %s", type(e).__name__)
        _reset_ws(_default_tok)  # nothing below (nor any task it starts) inherits a workspace

        # Opt-in in-process flow worker (Standalone): AGENTOS_INPROCESS_WORKER=1 (binds each job's workspace)
        from agentos_server.inprocess_worker import InProcessFlowWorker, inprocess_worker_enabled
        app.state.inprocess_worker = None
        if inprocess_worker_enabled():
            app.state.inprocess_worker = InProcessFlowWorker(app)
            app.state.inprocess_worker.start()
        if hasattr(app.state, "scheduler") and app.state.scheduler:
            app.state.scheduler.start()
        app.state.access_warm_task = _aio.create_task(app.state.access.warm())

        from agentos.core.offline_check import run_offline_startup_self_check
        app.state.offline_self_check = run_offline_startup_self_check()

        # 3.6b: OpenTelemetry export if configured
        from agentos.telemetry import setup_telemetry
        setup_telemetry()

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

    # 6.5: one StorageRoot per instance. Every service holding workspace data is a per-workspace proxy on app.state
    # (agentos_server/workspace_wiring.py): app.state.storage, vault, audit, usage, notify, oauth, review, retention,
    # erasure, mcp_manager, packs, security_policy. None of them can be used without a bound workspace.
    from agentos.storage.file import JsonFileMapRepository, open_file_storage
    from agentos.workspaces.root import StorageRoot
    if storage is not None:
        _root = StorageRoot.from_storage(storage)
        app.state._storage_explicit = True
    else:
        _root = StorageRoot.from_storage(open_file_storage(project_path))
        app.state._storage_explicit = False

    # Vault master key: the root of every workspace's derived keys (HKDF; see agentos/workspaces/keys.py).
    # 6.6a: keys come from the KeyManager. Local mode (default) = today's master key file; KMS mode = a data key per
    # scope wrapped by an external key, cached in memory for a short TTL, failing closed when unavailable.
    from agentos.security.kms import SYSTEM_SCOPE, KeyUnavailableError
    from agentos.security.kms.manager import key_manager_from_env
    try:
        keys = key_manager_from_env(_root.system)
    except KeyUnavailableError as e:
        raise RuntimeError(f"Key manager check failed, AgentOS will not start: {e}") from e
    except Exception as e:
        raise RuntimeError(f"Failed to load vault master key: {e}") from e
    app.state.keys = keys
    master_key = keys.handle(SYSTEM_SCOPE)  # MasterKey-compatible handle ("_system" data key)
    app.state.master_key = master_key
    from agentos.pii.scrub import install_log_filter
    install_log_filter()  # 6.2 (D9): the server's logs are scrubbed of detected PII from startup on

    # Initialize QueueBackend & NonceCache (Redis for Platform mode, InProcess for Standalone). 6.5: one queue; every
    # job carries the workspace of the task that enqueued it, and the worker binds it.
    redis_uri = os.environ.get("AGENTOS_REDIS_URI") or os.environ.get("AGENTOS_REDIS_URL")
    if redis_uri:
        import redis.asyncio as aioredis
        from agentos.queue.redis import RedisQueueBackend
        from agentos.triggers.nonce_cache import RedisNonceCache
        redis_client = aioredis.from_url(redis_uri)
        app.state.redis = redis_client
        app.state.queue = RedisQueueBackend(redis_client)
        app.state.nonce_cache = RedisNonceCache(redis_client)
    else:
        from agentos.queue.in_process import InProcessQueueBackend
        from agentos.triggers.nonce_cache import InMemoryNonceCache
        app.state.queue = InProcessQueueBackend()
        app.state.nonce_cache = InMemoryNonceCache()

    from agentos_server import workspace_wiring
    workspace_wiring.install(app, _root)
    app.state.queue.set_storage(app.state.storage)

    def _kms_event(action: str, detail: dict) -> None:
        """6.6a: key-manager events (local fallback used, new workspace key) go to the instance audit chain."""
        import asyncio as _aio
        try:
            loop = _aio.get_running_loop()
        except RuntimeError:
            return
        loop.create_task(app.state.system_audit.record(action, "keyring", str(detail.get("scope", "-")),
                                                       details=detail, actor="system", source="system"))

    keys.on_event = _kms_event

    # Fail closed on a damaged Standalone vault file (zero-filled, truncated, wrong master key):
    # never start, and never write a new empty vault over it. (vault incident 2026-11-18). 6.5: workspace "default"
    # is checked under its derived key; entries still under the raw master key (before migration 005) are accepted.
    from agentos.security.vault import VaultFileError, verify_vault_file
    from agentos.workspaces.keys import derive_master_key
    creds = _root.storage("default").credentials
    if isinstance(creds, JsonFileMapRepository):
        try:
            _dk = keys.handle("default")
            verify_vault_file(creds.path, derive_master_key(_dk, "default", "vault"), legacy=_dk)
        except VaultFileError as e:
            raise RuntimeError(f"Vault check failed, AgentOS will not start: {e}") from e

    # Initialize Cron FlowScheduler (6.5: each leader pass visits every active workspace, bound to it)
    from agentos.triggers.scheduler import FlowScheduler, InProcessLeaderLock
    app.state.scheduler = FlowScheduler(
        storage=app.state.storage,
        queue=app.state.queue,
        leader_lock=InProcessLeaderLock(),
    )

    async def _active_workspaces() -> list:
        return await app.state.workspaces.workspace_ids()

    app.state.scheduler.workspaces = _active_workspaces

    from agentos_server.audit_support import AuthFailureAggregator
    app.state.auth_failures = AuthFailureAggregator()

    # 3.4: users, sessions and API tokens: instance-wide (6.5), on the root's system handle.
    # The CSRF key is derived from the master key inside AccessService (never stored or returned).
    import asyncio as _asyncio

    from agentos.access import AccessService, access_store_for
    from agentos.access.ratelimit import LoginLimiter
    app.state.access = AccessService(access_store_for(_root.system), master_key)  # 6.6a: handle, resolved on use
    # 6.4: local MFA (TOTP secrets sealed with the master key) and SSO (config in the access settings store; IdP calls
    # through the 5.1 OAuth HTTP client: net guard, no redirects, offline refusal). The OIDC redirect URI is fixed from
    # server configuration, never from a request.
    from agentos.access.mfa import MFAService
    from agentos.access.sso.runtime import SSORuntime, compute_oidc_redirect_uri
    from agentos.oauth.http import OAuthHttp
    _astore = app.state.access.store
    app.state.mfa = MFAService(_astore.mfa, _astore.mfa_used, _astore.mfa_pending, master_key)
    # 6.5: SSO configuration is instance-wide; its client secret lives in the system vault (workspace "default",
    # under default's derived key; the API never returns it).
    app.state.sso = SSORuntime(
        app.state.access, _astore, app.state.vault.for_workspace("default"), OAuthHttp(),
        compute_oidc_redirect_uri((os.environ.get("AGENTOS_PUBLIC_URL") or "").strip() or None,
                                  int(os.environ.get("AGENTOS_PORT", 8000))))
    app.state.login_limiter = LoginLimiter()
    app.state.access_setup_lock = _asyncio.Lock()
    app.state.separation_of_duties = load_separation_of_duties(project_path)

    # 3.2 usage and 3.3 notifications are per-workspace proxies (workspace_wiring). The flow transports hold the
    # notify proxy and resolve the run's workspace at send time. A test (or an embedding app) that sets
    # app.state.transport_registry after create_app keeps its own.
    from agentos.notify.service import ChannelEmailTransport, ChannelSlackTransport
    app.state.transport_registry = {"send_email": ChannelEmailTransport(app.state.notify),
                                    "send_slack": ChannelSlackTransport(app.state.notify)}
    # 4.3: staging / draft runs: simulated sends unless an admin mapped staging channels
    from agentos.notify.service import staging_registry_factory
    app.state.staging_registry = staging_registry_factory(app.state.notify)

    # 5.1: OAuth connections. The redirect URI is fixed here from server configuration (AGENTOS_PUBLIC_URL must be
    # https; otherwise the loopback address), never from a request. Channels with delivery "connection" and inbox
    # triggers use this service; the poller runs in the scheduler leader loop.
    # 6.5: app.state.oauth is a per-workspace proxy (each workspace's connections, tokens and vault).
    from agentos.oauth.inbox import InboxPoller
    app.state.scheduler.inbox_poller = InboxPoller(app.state.storage, app.state.oauth, app.state.queue)
    # 5.1 Part B: github_issue sink (connection per allowlisted repo, chosen by the admin)
    from agentos.oauth.runtime import set_oauth_service
    set_oauth_service(app.state.oauth)  # http_request auth: {connection} (engine side)
    from agentos.oauth.github import GitHubIssueTransport
    app.state.transport_registry["github_issue"] = GitHubIssueTransport(app.state.oauth, app.state.security_policy)
    # 5.2: remote approvals. public_url = AGENTOS_PUBLIC_URL (already checked https above) for Slack interactivity
    # and approval links; the dispatcher sends approval requests to each flow's Slack / email approval channels.
    _public = (os.environ.get("AGENTOS_PUBLIC_URL") or "").strip().rstrip("/")
    app.state.public_url = _public or None
    from agentos_server.approvals.dispatch import ApprovalDispatch
    app.state.approval_dispatch = ApprovalDispatch(app)  # 5.2 D11: each workspace's notify reminds through it
    # 5.3: packs v2. Live policy = admin YAML base + APPROVED pack policy entries, applied in place on each
    # workspace's policy object (pending entries never reach it). 6.5: app.state.packs is a per-workspace proxy.

    # 3.5: sandbox for the code tools (python_exec / shell_exec / file_*). Fail closed without a backend; nothing
    # from this process (env, vault, keys) is passed into a sandbox. Settings follow the storage backend.
    from agentos.core.locations import data_dir
    from agentos.sandbox import SandboxService
    from agentos.sandbox.store import sandbox_settings_store_for
    app.state.sandbox = SandboxService(data_dir(), sandbox_settings_store_for(_root.system))

    # 3.6a review queue, 6.3 retention + erasure and 2.5a MCP servers are per-workspace proxies (workspace_wiring);
    # the scheduler's leader pass runs each workspace's retention sweep bound to it.
    app.state.scheduler.retention_runner = app.state.retention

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
    from agentos.workspaces.context import NoWorkspaceContext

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
