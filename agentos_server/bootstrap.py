"""6.6-pre: the ONE start-up bootstrap shared by the API server (``create_app``) and the standalone worker.

Everything security-relevant that a process needs before it may touch workspace data is wired here, once:
home guard, .env loading, server-mode enforcement, storage root, key manager / master key / KMS, PII log filter,
queue (Redis or in-process) + nonce cache, per-workspace services, vault file check, transports, approval dispatch,
sandbox; async: Mongo root, keyring check, migrations, provider keys from the vault, system settings (offline mode),
offline self-check, OpenTelemetry.

Roles:
- ``api``: the FastAPI server. Also builds the scheduler (cron, inbox poller, retention), MFA, SSO, the login limiter.
  **The scheduler exists only in the API role**; with several API replicas the Mongo leader lock keeps one active.
- ``worker``: ``agentos worker``. No HTTP routes, no uvicorn, no scheduler, no Socket Mode, no notify worker, no
  outbox recovery / approval timers, no start-up run recovery. Never runs migrations (refuses while any are pending).

``holder`` is the FastAPI app or a :class:`WorkerHost`; everything is set on ``holder.state``.
"""

# 4.4: offline mode bootstrap before any litellm/crewai/tiktoken import (both roles import this module first)
import agentos.security.offline_bootstrap  # noqa: F401

import logging
import os
from types import SimpleNamespace
from typing import Any, Optional

logger = logging.getLogger(__name__)

ROLES = ("api", "worker")


class WorkerHost:
    """The worker's stand-in for the FastAPI app: services live on ``.state`` exactly as on ``app.state``."""

    def __init__(self) -> None:
        self.state = SimpleNamespace()


def prepare_process(project_path: str, storage: Optional[Any] = None) -> None:
    """Checks that must pass before anything is built: server mode, the real-home guard, then .env loading."""
    # 6.6-pre: server mode (AGENTOS_PUBLIC_URL set) refuses to start when misconfigured (problems by name only)
    from agentos.cli.server_mode import enforce_server_mode

    enforce_server_mode()

    # 3.5 (0a): with AGENTOS_FORBID_REAL_HOME=1, never start on a path inside the real ~/.agentos
    from agentos.security.home_guard import check_path, guard_enabled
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
    from agentos.cli.dotenv_loader import load_env_files
    load_env_files(project_path)


def bootstrap_runtime(holder: Any, project_path: str, storage: Optional[Any] = None, role: str = "api") -> None:
    """Synchronous wiring of every shared service onto ``holder.state`` (call after :func:`prepare_process`)."""
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}")
    state = holder.state
    state.project_path = project_path
    state.role = role

    # 6.5: one StorageRoot per instance. Every service holding workspace data is a per-workspace proxy on state
    # (agentos_server/workspace_wiring.py): storage, vault, audit, usage, notify, oauth, review, retention,
    # erasure, mcp_manager, packs, security_policy. None of them can be used without a bound workspace.
    from agentos.storage.file import JsonFileMapRepository, open_file_storage
    from agentos.security.workspaces.root import StorageRoot
    if storage is not None:
        _root = StorageRoot.from_storage(storage)
        state._storage_explicit = True
    else:
        _root = StorageRoot.from_storage(open_file_storage(project_path))
        state._storage_explicit = False

    # Vault master key: the root of every workspace's derived keys (HKDF; see agentos/security/workspaces/keys.py).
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
    state.keys = keys
    master_key = keys.handle(SYSTEM_SCOPE)  # MasterKey-compatible handle ("_system" data key)
    state.master_key = master_key
    from agentos.security.pii.scrub import install_log_filter
    install_log_filter()  # 6.2 (D9): the process's logs are scrubbed of detected PII from startup on

    # Initialize QueueBackend & NonceCache (Redis for Platform mode, InProcess for Standalone). 6.5: one queue; every
    # job carries the workspace of the task that enqueued it, and the worker binds it.
    redis_uri = os.environ.get("AGENTOS_REDIS_URI") or os.environ.get("AGENTOS_REDIS_URL")
    if redis_uri:
        import redis.asyncio as aioredis
        from agentos.engine.queue.redis import RedisQueueBackend
        from agentos.engine.triggers.nonce_cache import RedisNonceCache
        redis_client = aioredis.from_url(redis_uri)
        state.redis = redis_client
        state.queue = RedisQueueBackend(redis_client)
        state.nonce_cache = RedisNonceCache(redis_client)
    else:
        from agentos.engine.queue.in_process import InProcessQueueBackend
        from agentos.engine.triggers.nonce_cache import InMemoryNonceCache
        state.queue = InProcessQueueBackend()
        state.nonce_cache = InMemoryNonceCache()

    from agentos_server import workspace_wiring
    workspace_wiring.install(holder, _root)
    state.queue.set_storage(state.storage)

    def _kms_event(action: str, detail: dict) -> None:
        """6.6a: key-manager events (local fallback used, new workspace key) go to the instance audit chain."""
        import asyncio as _aio
        try:
            loop = _aio.get_running_loop()
        except RuntimeError:
            return
        loop.create_task(state.system_audit.record(action, "keyring", str(detail.get("scope", "-")),
                                                   details=detail, actor="system", source="system"))

    keys.on_event = _kms_event

    # Fail closed on a damaged Standalone vault file (zero-filled, truncated, wrong master key):
    # never start, and never write a new empty vault over it. (vault incident 2026-11-18). 6.5: workspace "default"
    # is checked under its derived key; entries still under the raw master key (before migration 005) are accepted.
    from agentos.security.vault import VaultFileError, verify_vault_file
    from agentos.security.workspaces.keys import derive_master_key
    creds = _root.storage("default").credentials
    if isinstance(creds, JsonFileMapRepository):
        try:
            _dk = keys.handle("default")
            verify_vault_file(creds.path, derive_master_key(_dk, "default", "vault"), legacy=_dk)
        except VaultFileError as e:
            raise RuntimeError(f"Vault check failed, AgentOS will not start: {e}") from e

    state.scheduler = None
    if role == "api":
        # Initialize Cron FlowScheduler (6.5: each leader pass visits every active workspace, bound to it).
        # 6.6-pre: the API role only; workers never schedule.
        from agentos.engine.triggers.scheduler import FlowScheduler, InProcessLeaderLock
        state.scheduler = FlowScheduler(
            storage=state.storage,
            queue=state.queue,
            leader_lock=InProcessLeaderLock(),
        )

        async def _active_workspaces() -> list:
            return await state.workspaces.workspace_ids()

        state.scheduler.workspaces = _active_workspaces

        from agentos_server.audit_support import AuthFailureAggregator
        state.auth_failures = AuthFailureAggregator()

    # 3.4: users, sessions and API tokens: instance-wide (6.5), on the root's system handle. The worker needs the
    # user directory too (approval email recipients). The CSRF key is derived from the master key inside
    # AccessService (never stored or returned).
    import asyncio as _asyncio

    from agentos.security.access import AccessService, access_store_for
    state.access = AccessService(access_store_for(_root.system), master_key)  # 6.6a: handle, resolved on use
    from agentos.governance.admin_config import load_separation_of_duties
    state.separation_of_duties = load_separation_of_duties(project_path)
    if role == "api":
        # 6.4: local MFA (TOTP secrets sealed with the master key) and SSO (config in the access settings store; IdP
        # calls through the 5.1 OAuth HTTP client: net guard, no redirects, offline refusal). The OIDC redirect URI is
        # fixed from server configuration, never from a request.
        from agentos.security.access.mfa import MFAService
        from agentos.security.access.ratelimit import LoginLimiter, SignupLimiter
        from agentos.security.access.sso.runtime import SSORuntime, compute_oidc_redirect_uri
        from agentos.integrations.oauth.http import OAuthHttp
        _astore = state.access.store
        state.mfa = MFAService(_astore.mfa, _astore.mfa_used, _astore.mfa_pending, master_key)
        # 6.5: SSO configuration is instance-wide; its client secret lives in the system vault (workspace "default",
        # under default's derived key; the API never returns it).
        state.sso = SSORuntime(
            state.access, _astore, state.vault.for_workspace("default"), OAuthHttp(),
            compute_oidc_redirect_uri((os.environ.get("AGENTOS_PUBLIC_URL") or "").strip() or None,
                                      int(os.environ.get("AGENTOS_PORT", 8000))))
        state.login_limiter = LoginLimiter()
        state.signup_limiter = SignupLimiter()
        state.access_setup_lock = _asyncio.Lock()

    # 3.2 usage and 3.3 notifications are per-workspace proxies (workspace_wiring). The flow transports hold the
    # notify proxy and resolve the run's workspace at send time. A test (or an embedding app) that sets
    # state.transport_registry after the bootstrap keeps its own.
    from agentos.integrations.notify.service import ChannelEmailTransport, ChannelSlackTransport
    state.transport_registry = {"send_email": ChannelEmailTransport(state.notify),
                                "send_slack": ChannelSlackTransport(state.notify)}
    # 4.3: staging / draft runs: simulated sends unless an admin mapped staging channels
    from agentos.integrations.notify.service import staging_registry_factory
    state.staging_registry = staging_registry_factory(state.notify)

    # 5.1: OAuth connections. The redirect URI is fixed from server configuration (AGENTOS_PUBLIC_URL must be
    # https; otherwise the loopback address), never from a request. Channels with delivery "connection" and inbox
    # triggers use this service; the poller runs in the scheduler leader loop (API role).
    # 6.5: state.oauth is a per-workspace proxy (each workspace's connections, tokens and vault).
    if state.scheduler is not None:
        from agentos.integrations.oauth.inbox import InboxPoller
        state.scheduler.inbox_poller = InboxPoller(state.storage, state.oauth, state.queue)
    # 5.1 Part B: github_issue sink (connection per allowlisted repo, chosen by the admin)
    from agentos.integrations.oauth.runtime import set_oauth_service
    set_oauth_service(state.oauth)  # http_request auth: {connection} (engine side)
    from agentos.integrations.oauth.github import GitHubIssueTransport
    state.transport_registry["github_issue"] = GitHubIssueTransport(state.oauth, state.security_policy)
    # 5.2: remote approvals. public_url = AGENTOS_PUBLIC_URL (checked by server mode) for Slack interactivity
    # and approval links; the dispatcher sends approval requests to each flow's Slack / email approval channels.
    _public = (os.environ.get("AGENTOS_PUBLIC_URL") or "").strip().rstrip("/")
    state.public_url = _public or None
    from agentos_server.approvals.dispatch import ApprovalDispatch
    state.approval_dispatch = ApprovalDispatch(holder)  # 5.2 D11: each workspace's notify reminds through it

    # 3.5: sandbox for the code tools (python_exec / shell_exec / file_*). Fail closed without a backend; nothing
    # from this process (env, vault, keys) is passed into a sandbox. Settings follow the storage backend.
    from agentos.storage.locations import data_dir
    from agentos.security.sandbox import SandboxService
    from agentos.security.sandbox.store import sandbox_settings_store_for
    state.sandbox = SandboxService(data_dir(), sandbox_settings_store_for(_root.system))

    # 3.6a review queue, 6.3 retention + erasure and 2.5a MCP servers are per-workspace proxies (workspace_wiring);
    # the scheduler's leader pass runs each workspace's retention sweep bound to it.
    if state.scheduler is not None:
        state.scheduler.retention_runner = state.retention


async def open_storage(holder: Any, project_path: str) -> None:
    """Async start-up, part 1: Mongo root (when configured), keyring / KMS check, schema migrations, router cache.

    Runs bound to workspace "default" (the caller binds it).
    """
    state = holder.state
    role = getattr(state, "role", "api")

    # If Mongo URI is configured and storage was not explicitly provided, open Mongo storage
    mongo_uri = os.environ.get("AGENTOS_MONGO_URI")
    if mongo_uri and getattr(state, "_storage_explicit", False) is False:
        try:
            # 3.5 (0b): same resolver as the CLI (honours AGENTOS_MONGO_DB). 6.5: the Mongo root replaces the
            # file root; the per-workspace proxies keep their identity and rebuild on the new root.
            from agentos.storage.locations import open_app_storage
            from agentos.security.workspaces.root import StorageRoot
            _mroot = StorageRoot.from_storage(await open_app_storage(project_path))
            from agentos_server import workspace_wiring as _ww
            _ww.install(holder, _mroot)
            state.queue.set_storage(state.storage)
            from agentos.security.access import access_store_for
            state.access.store = access_store_for(_mroot.system)
            _ast = state.access.store  # 6.4: MFA and SSO stores follow the backend too
            if getattr(state, "mfa", None) is not None:
                state.mfa.mfa, state.mfa.used, state.mfa.pending = _ast.mfa, _ast.mfa_used, _ast.mfa_pending
            if getattr(state, "sso", None) is not None:
                state.sso.store = _ast
                state.sso.vault = state.vault.for_workspace("default")
                state.sso._oidc = None
            from agentos.security.sandbox.store import sandbox_settings_store_for
            state.sandbox.settings_store = sandbox_settings_store_for(_mroot.system)
            # Use Mongo server-time leader lock in Platform mode (instance-wide lock collection)
            from agentos.engine.triggers.scheduler import MongoLeaderLock
            if getattr(state, "scheduler", None):
                state.scheduler.leader_lock = MongoLeaderLock(_mroot.system.db.leader_locks)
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

    # 5.5: numbered schema migrations (wraps the 4.3 environments migration).
    # Fresh empty installs stamp LATEST_VERSION; file store backs up before migrating;
    # Mongo mode refuses to start until `agentos migrate` is run. 6.6-pre: a worker never migrates.
    # The refusals are decided BEFORE the keyring below: a server or worker that will not start because of pending
    # migrations never reads the keyring and never asks a KMS to unwrap a data key first.
    plan = None
    if getattr(state.storage, "location", None) or getattr(state.storage, "backend", None) == "mongo":
        from agentos.storage.migrations import (
            PendingMigrationsError,
            check_migrations,
            ensure_schema_initialized,
            run_migrations,
        )

        plan = await check_migrations(state.storage)
        if role == "worker" and plan.has_pending and not plan.fresh_install:
            raise PendingMigrationsError(
                f"Pending database migrations (current version {plan.current_version}, latest {plan.latest_version}). "
                "Run 'agentos migrate' first; a worker never migrates."
            )
        if (plan.has_pending and not plan.fresh_install
                and getattr(state.storage, "backend", "file") == "mongo"):
            raise PendingMigrationsError(
                f"Pending database migrations (current version {plan.current_version}, "
                f"latest {plan.latest_version}). Run 'agentos migrate' before starting the server."
            )

    # 6.6a: the keyring lives in the (final) system store; reload it and, in KMS mode, unwrap "_system" and every
    # active workspace's data key now: a wrong key id, a revoked permission or an unreachable KMS stops start-up.
    _keys = getattr(state, "keys", None)
    if _keys is not None:
        from agentos.security.kms import KeyUnavailableError as _KUE
        from agentos.security.kms import keyring_docs_for as _keyring_docs
        _keys.docs = _keyring_docs(state.workspaces.system)
        await _keys.load()
        if _keys.mode == "kms":
            try:
                _keys.check(await state.workspaces.workspace_ids())
            except _KUE as e:
                raise RuntimeError(f"Key manager check failed, AgentOS will not start: {e}") from None

    # File store: stamp a fresh install or back up and migrate (after the keyring: migration 005 re-encrypts the
    # default vault under its derived key).
    if plan is not None:
        if plan.fresh_install:
            await ensure_schema_initialized(state.storage)
        elif plan.has_pending:
            _, mig_res = await run_migrations(state.storage, auto_backup_file=True)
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
        configs = await state.storage.provider_configs.list()
        from agentos.integrations.llm.router_factory import set_fallback_policy_cache
        set_fallback_policy_cache([c.model_dump() for c in configs])
    except Exception as e:
        logger.warning(f"Failed to pre-load fallback policy cache: {e}")


async def load_provider_keys(holder: Any) -> None:
    """2.4c: provider keys stored in the vault (named like GROQ_API_KEY) are used first. F2 (2026-12-25): they stay
    per workspace in memory and are passed with each call, never written to the process environment. This loads the
    bound workspace's; ``workspace_wiring`` loads and refreshes every other one."""
    state = holder.state
    if getattr(state, "vault", None) is not None:
        try:
            from agentos.integrations.llm.provider_keys import load_workspace_keys
            from agentos.security.workspaces.context import current_workspace

            loaded = await load_workspace_keys(state.vault.current(), current_workspace())
            if loaded:
                logger.info("Loaded provider keys from the vault: %s", ", ".join(loaded))
        except Exception as e:
            logger.warning("Could not load provider keys from the vault: %s", type(e).__name__)


async def load_system_settings(holder: Any) -> None:
    """4.4: system settings (offline mode, data residency, trusted local model servers)."""
    state = holder.state
    if getattr(state.storage, "system_settings", None) is not None:
        try:
            from agentos.storage.system_settings import set_system_settings_cache

            sys_settings = await state.storage.system_settings.get()
            set_system_settings_cache(sys_settings)
        except Exception as e:
            logger.warning("Could not load system settings: %s", type(e).__name__)


def finish(holder: Any) -> None:
    """Async start-up, last part (sync): offline start-up self-check and OpenTelemetry export."""
    from agentos.security.offline_check import run_offline_startup_self_check
    holder.state.offline_self_check = run_offline_startup_self_check()

    # 3.6b: OpenTelemetry export if configured
    from agentos.governance.telemetry import setup_telemetry
    setup_telemetry()
