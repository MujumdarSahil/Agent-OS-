"""6.5: the server's per-workspace services.

Every service that holds workspace data is a ``WorkspaceScoped`` proxy on ``app.state`` (``storage``, ``vault``,
``audit``, ``usage``, ``notify``, ``oauth``, ``review``, ``retention``, ``erasure``, ``mcp_manager``, ``packs``,
``security_policy``, ``security_policy_base``). Each workspace gets its own instance, built on first use from that
workspace's Storage and keys; nothing is shared between two workspaces' instances except stateless configuration.

Instance-wide (owner decision 2026-12-09): access / MFA / SSO (identity), system settings, sandbox runtime settings,
the queue (jobs carry their workspace), the scheduler (visits each workspace in turn).

``ensure_started(app, ws)`` runs the per-workspace start-up work once (default alert rules, outbox recovery, approval
timers, company rules into the policy, the workspace's notify worker); the lifespan runs it for every active
workspace, the request middleware and the worker for a workspace created later.
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

from agentos.security.workspaces.context import bind_workspace
from agentos.security.workspaces.ids import DEFAULT_WORKSPACE
from agentos.security.workspaces.scoped import WorkspaceScoped

logger = logging.getLogger(__name__)

SCOPED = ("storage", "vault", "audit", "usage", "notify", "oauth", "review", "retention", "erasure", "mcp_manager",
          "packs", "security_policy", "security_policy_base")


def _cfg_path(app: Any, ws: str) -> Any:
    """Admin YAML of a workspace: ``default`` reads the project's (today's behaviour); any other workspace starts
    from the secure defaults (no trusted domains, no allowlists) and is configured through its own company rules and
    packs."""
    return app.state.project_path if ws == DEFAULT_WORKSPACE else None


def build_policy(app: Any, ws: str) -> Any:
    from agentos.governance.admin_config import (
        load_allow_declassified_for_destructive,
        load_allowlists,
        load_github_repos,
        load_http_allowlist,
        load_internal_domains,
    )
    from agentos.engine.flows.policy import SecurityPolicy

    path = _cfg_path(app, ws)
    if path is None:
        return SecurityPolicy()
    return SecurityPolicy(
        internal_domains=load_internal_domains(path),
        http_allowlist=load_http_allowlist(path),
        allowlists=load_allowlists(path),
        allow_declassified_for_destructive=load_allow_declassified_for_destructive(path),
        github_repos=load_github_repos(path),
    )


def install(app: Any, root: Any) -> None:
    """Point the app at ``root`` and (re)create every per-workspace proxy (nothing is built until first use)."""
    state = app.state
    state.workspaces = root
    master = state.master_key
    from agentos.governance.audit.log import system_audit_for

    # 6.5: instance chain (super-admin actions). 6.6a: the "_system" data key handle, resolved on use.
    state.system_audit = system_audit_for(root.system, master)

    def ws_key(ws: str) -> Any:
        """6.6a: the workspace's data key handle (KMS-wrapped, or today's master key in local mode)."""
        keys = getattr(state, "keys", None)
        return keys.handle(ws) if keys is not None else master

    def storage_for(ws: str) -> Any:
        return root.storage(ws)

    def vault_for(ws: str) -> Any:
        from agentos.security.vault import Vault
        from agentos.security.workspaces.keys import derive_master_key

        wk = ws_key(ws)
        return Vault(root.storage(ws).credentials, derive_master_key(wk, ws, "vault"),
                     legacy_master=wk if ws == DEFAULT_WORKSPACE else None)

    def audit_for(ws: str) -> Any:
        from agentos.governance.audit import AuditLog, audit_anchor_for, audit_store_for

        st = root.storage(ws)
        return AuditLog(audit_store_for(st), ws_key(ws), anchor=audit_anchor_for(st))

    def usage_for(ws: str) -> Any:
        from agentos.governance.admin_config import load_price_overrides
        from agentos.governance.usage import UsageContext, usage_stores_for

        ledger, settings = usage_stores_for(root.storage(ws))
        return UsageContext(ledger, settings, load_price_overrides(state.project_path))

    def notify_for(ws: str) -> Any:
        from agentos.governance.admin_config import load_notifications_config
        from agentos.integrations.notify.service import NotifyService
        from agentos.integrations.notify.store import notify_store_for

        st = root.storage(ws)
        cfg = load_notifications_config(state.project_path)
        svc = NotifyService(notify_store_for(st), state.vault.for_workspace(ws), storage=st,
                            smtp_allowlist=cfg["smtp_allowlist"], ui_base_url=cfg["ui_base_url"],
                            policy=state.security_policy.for_workspace(ws))
        oauth = state.oauth.for_workspace(ws)
        svc.oauth = oauth
        oauth.notify = svc
        dispatch = getattr(state, "approval_dispatch", None)
        if dispatch is not None:
            svc.approval_reminder = dispatch.remind  # 5.2 D11: reminders reuse the channels
        return svc

    def oauth_for(ws: str) -> Any:
        from agentos.integrations.oauth import OAuthService, compute_redirect_uri, oauth_store_for
        from agentos.integrations.oauth.tokens import TokenVault

        st = root.storage(ws)
        vault = state.vault.for_workspace(ws)
        svc = OAuthService(
            oauth_store_for(st), vault,
            redirect_uri=compute_redirect_uri(os.environ.get("AGENTOS_PUBLIC_URL") or None,
                                              int(os.environ.get("AGENTOS_PORT", 8000))),
            notify=None, audit=state.audit.for_workspace(ws),
        )
        svc.tokens = TokenVault(vault)
        if root.backend == "mongo":
            from agentos.engine.triggers.scheduler import MongoLeaderLock

            locks = root.system.db.leader_locks
            svc.lock_factory = (lambda cid, _c=locks, _w=ws: MongoLeaderLock(_c, lock_name=f"oauth_refresh:{_w}:{cid}"))
        svc.notify = state.notify._ws_cache.get(ws)  # set by notify_for when notify is built later (no cycle)
        return svc

    def review_for(ws: str) -> Any:
        from agentos.governance.review.store import review_store_for

        return review_store_for(root.storage(ws))

    def retention_for(ws: str) -> Any:
        from agentos.governance.compliance.retention import RetentionService
        from agentos.governance.compliance.store import compliance_store_for

        st = root.storage(ws)
        return RetentionService(st, compliance_store_for(st), audit_log=state.audit.for_workspace(ws))

    def erasure_for(ws: str) -> Any:
        from agentos.governance.compliance.erasure import ErasureService

        return ErasureService(root.storage(ws), audit_log=state.audit.for_workspace(ws), master_key=ws_key(ws))

    def mcp_for(ws: str) -> Any:
        from agentos.integrations.mcp.manager import MCPManager
        from agentos_server.audit_support import mcp_event_sink

        vault = state.vault.for_workspace(ws)
        policy = state.security_policy.for_workspace(ws)
        return MCPManager(project_path=state.project_path, storage=root.storage(ws),
                          secret_resolver=lambda name, _v=vault: _v.reveal(name),
                          url_allowlist=list(getattr(policy, "http_allowlist", []) or []),
                          event_sink=mcp_event_sink(app))

    def policy_for(ws: str) -> Any:
        return build_policy(app, ws)

    def packs_for(ws: str) -> Any:
        from agentos_server.packs_wiring import pack_service_for

        return pack_service_for(storage=root.storage(ws), policy=state.security_policy.for_workspace(ws),
                                notify=state.notify.for_workspace(ws), vault=state.vault.for_workspace(ws),
                                oauth=state.oauth.for_workspace(ws), usage=state.usage.for_workspace(ws),
                                sandbox=getattr(state, "sandbox", None))

    def policy_base_for(ws: str) -> Any:
        return state.packs.for_workspace(ws).base_policy

    factories = {
        "storage": storage_for, "vault": vault_for, "audit": audit_for, "usage": usage_for, "notify": notify_for,
        "oauth": oauth_for, "review": review_for, "retention": retention_for, "erasure": erasure_for,
        "mcp_manager": mcp_for, "packs": packs_for, "security_policy": policy_for,
        "security_policy_base": policy_base_for,
    }
    for name, fn in factories.items():
        existing = getattr(state, name, None)
        if isinstance(existing, WorkspaceScoped):
            # Re-pointed at a new root (Mongo opened in the lifespan): keep the proxy object every collaborator
            # already holds, drop the instances built on the old root.
            object.__setattr__(existing, "_ws_factory", fn)
            existing._ws_cache.clear()
        else:
            setattr(state, name, WorkspaceScoped(fn, name))
    state._ws_started = set()
    state._ws_start_lock = asyncio.Lock()
    state._ws_workers = {}

    def per_storage(st: Any) -> None:
        """Hooks for every workspace Storage: PII keys, queue fencing, event observers (notify, approvals)."""
        from agentos.integrations.notify.service import ObservedEvents
        from agentos.security.pii.scrub import install_log_filter
        from agentos.security.kms import DerivedKey

        ws = st.workspace_id
        wk = ws_key(ws)  # 6.6a: lazy handles, resolved on use through the data-key cache
        st._pii_master_key = DerivedKey(wk, ws, "pii")
        st._pii_legacy_key = wk if ws == DEFAULT_WORKSPACE else None
        install_log_filter()
        queue = getattr(state, "queue", None)
        if queue is not None and hasattr(st.events, "_fencing_checker"):
            st.events._fencing_checker = queue.validate_lease
        if not isinstance(st.events, ObservedEvents):
            async def _notify(ev: Any, _ws: str = ws) -> None:
                await state.notify.for_workspace(_ws).on_event(ev)

            async def _approvals(ev: Any) -> None:
                dispatch = getattr(state, "approval_dispatch", None)
                if dispatch is not None:
                    await dispatch.on_event(ev)

            st.events = ObservedEvents(ObservedEvents(st.events, _notify), _approvals)

    root.add_hook(per_storage)


def principal_workspace(scope: Any) -> str:
    """The workspace a request acts in: the one its principal is bound to (session's current workspace, or the
    PAT's workspace); requests without one (login, health, webhooks before their own binding) act in "default"."""
    principal = (scope.get("state") or {}).get("principal")
    ws = getattr(principal, "workspace_id", None)
    return ws or DEFAULT_WORKSPACE


class WorkspaceMiddleware:
    """Pure ASGI: binds the request's workspace for the whole handler (HTTP and WebSocket), unbinds after."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        principal = (scope.get("state") or {}).get("principal")
        if principal is not None and getattr(principal, "workspace_id", "x") is None:
            # 6.5: a logged-in user with no (active) membership: NO workspace is bound, so any workspace data access
            # fails closed (NoWorkspaceContext); only identity-level "self" routes can answer
            from agentos.security.workspaces.context import unbound

            with unbound():
                await self.app(scope, receive, send)
            return
        ws = principal_workspace(scope)
        app = scope.get("app")
        if app is not None and getattr(app.state, "_ws_live", False):  # only once the lifespan has started
            await ensure_started(app, ws)
            await refresh_provider_keys(app, ws)
        with bind_workspace(ws):
            await self.app(scope, receive, send)


async def ensure_started(app: Any, ws: str) -> None:
    """Per-workspace start-up work, once per workspace and process."""
    state = app.state
    started = getattr(state, "_ws_started", None)
    if started is None or ws in started:
        return
    async with state._ws_start_lock:
        if ws in started:
            return
        with bind_workspace(ws):
            await _start_workspace(app, ws)
        started.add(ws)


async def refresh_provider_keys(app: Any, ws: str) -> None:
    """F2: re-read the workspace's provider keys when they are older than ``provider_keys.MAX_AGE_S`` (another process
    may have changed them). With sharing on, "default"'s too. On a vault error the loaded keys are kept."""
    from agentos.integrations.llm import provider_keys as pk

    for w in ([ws, DEFAULT_WORKSPACE] if ws != DEFAULT_WORKSPACE and pk.sharing_enabled() else [ws]):
        if pk.is_fresh(w):
            continue
        try:
            with bind_workspace(w):
                await pk.load_workspace_keys(app.state.vault.current(), w)
        except Exception as e:
            logger.warning("Workspace %s: provider keys not refreshed: %s", w, type(e).__name__)


async def before_job(app: Any, ws: str) -> None:
    """Standalone worker, before each job: start a workspace created later, then the current sharing setting (the API
    process may have changed it) and provider keys."""
    await ensure_started(app, ws)
    try:
        from agentos.storage.system_settings import get_system_settings_cache, set_system_settings_cache

        with bind_workspace(ws):
            repo = getattr(app.state.storage, "system_settings", None)
            stored = await repo.get() if repo is not None else None
        if stored is not None:  # only this field: offline mode applies on restart
            set_system_settings_cache(get_system_settings_cache().model_copy(
                update={"share_provider_keys": stored.share_provider_keys}))
    except Exception as e:
        logger.warning("Could not re-read system settings: %s", type(e).__name__)
    await refresh_provider_keys(app, ws)


async def _start_workspace(app: Any, ws: str) -> None:
    from agentos.integrations.notify.service import NotifyWorker

    state = app.state
    notify = state.notify.current()
    try:
        await state.usage.get_settings()
    except Exception as e:
        logger.warning("Workspace %s: could not load usage settings: %s", ws, type(e).__name__)
    state.packs.current()  # builds the workspace's pack service (wraps notify.sync_policy)
    try:  # 6.5: this workspace's provider configs -> its own router cache (never another workspace's)
        from agentos.integrations.llm.router_factory import set_fallback_policy_cache

        set_fallback_policy_cache([c.model_dump() for c in await state.storage.provider_configs.list()])
    except Exception as e:
        logger.warning("Workspace %s: provider configs not loaded: %s", ws, type(e).__name__)
    try:
        from agentos.integrations.llm.provider_keys import load_workspace_keys

        await load_workspace_keys(state.vault.current(), ws)
    except Exception as e:
        logger.warning("Workspace %s: provider keys not loaded: %s", ws, type(e).__name__)
    if getattr(state, "role", "api") == "worker":
        # 6.6-pre: a standalone worker loads only what decides policy (channels into the policy, packs, company rules
        # below). Default alert rules, outbox recovery, approval timers, the notify worker and audit verification run
        # once, in the API role.
        try:
            await notify.sync_policy()
        except Exception as e:
            logger.error("Workspace %s: notification channels not loaded into the policy: %s", ws, type(e).__name__)
    else:
        try:
            await notify.ensure_default_rules()
            await notify.sync_policy()
            await notify.recover()
            await notify.reschedule_waiting()
            worker = NotifyWorker(notify)  # created while bound: the task keeps this workspace
            worker.start()
            state._ws_workers[ws] = worker
        except Exception as e:
            logger.error("Workspace %s: notifications could not start: %s", ws, type(e).__name__)
        try:
            await notify.on_audit_verify(await state.audit.verify())
        except Exception as e:
            logger.warning("Workspace %s: audit verification failed: %s", ws, type(e).__name__)
        try:  # F1: packs installed before their secrets were namespaced (copies, never deletes)
            await _migrate_pack_secrets(state)
        except Exception as e:
            logger.error("Workspace %s: pack secrets not migrated (retried at the next start): %s", ws,
                         type(e).__name__)
    try:
        from agentos.storage.company_rules_store import refresh_policy

        await refresh_policy(state.storage.current(), state.security_policy.current())
    except Exception as e:
        logger.warning("Workspace %s: company rules not loaded: %s", ws, type(e).__name__)


async def _migrate_pack_secrets(state: Any) -> None:
    log = state.audit.current()

    async def audit(action: str, target_type: str, target_id: str, *, outcome: str = "ok",
                    details: Any = None) -> None:
        await log.record(action, target_type, target_id, outcome=outcome, details=details, actor="system",
                         source="system")

    migrated = await state.packs.current().migrate_secret_names(audit)
    if migrated:
        logger.info("Pack secrets moved to their own names: %s", ", ".join(migrated))


async def stop_all(app: Any) -> None:
    state = app.state
    for ws, worker in list(getattr(state, "_ws_workers", {}).items()):
        try:
            await worker.stop()
        except Exception:
            logger.exception("Stopping the notify worker of %s failed", ws)
    state._ws_workers = {}
    mcp = getattr(state, "mcp_manager", None)
    if isinstance(mcp, WorkspaceScoped):
        for ws, mgr in mcp.instances():
            try:
                with bind_workspace(ws):
                    await mgr.stop_all("shutdown")
            except Exception:
                logger.exception("Stopping MCP servers of %s failed", ws)
