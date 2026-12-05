"""5.3: build the PackService for the app (owner decision 1A: approved pack policy over the YAML base).

``app.state.security_policy`` stays the one shared object (engine, worker, notify, GitHub transport read it). Its
YAML base is copied once here; every approve / reject / upgrade / uninstall re-applies base + approved entries in
place. Slack channel names come from the notify store: ``notify.sync_policy`` is wrapped so the overlay is re-applied
right after every channel sync (otherwise the sync would silently drop an approved "internal" mark).
"""

from __future__ import annotations

from typing import Any

from agentos.packs.policy_overlay import snapshot
from agentos.packs.service import PackContext, PackService
from agentos.packs.store import pack_store_for


def setup_packs(app: Any) -> PackService:
    state = app.state
    policy = state.security_policy
    base = snapshot(policy)
    state.security_policy_base = base
    slack_base: dict[str, bool] = dict(policy.slack_channels)

    async def test_env() -> Any:
        from agentos.flows.tool_catalog import catalog_for_storage
        from agentos.flowtests.runner import TestEnv

        vault = getattr(state, "vault", None)
        return TestEnv(storage=state.storage, policy=policy, catalog=await catalog_for_storage(state.storage),
                       usage=getattr(state, "usage", None), sandbox=getattr(state, "sandbox", None),
                       secret_resolver=vault.reveal if vault is not None else None, live_tools=False)

    oauth = getattr(state, "oauth", None)
    from agentos.__version__ import __version__

    ctx = PackContext(storage=state.storage, store=pack_store_for(state.storage), base_policy=base,
                      live_policy=policy, vault=getattr(state, "vault", None),
                      oauth_store=getattr(oauth, "store", None), test_env=test_env, agentos_version=__version__,
                      slack_base=lambda: dict(slack_base))
    svc = PackService(ctx)
    state.packs = svc

    notify = getattr(state, "notify", None)
    if notify is not None and not getattr(notify, "_packs_wrapped", False):
        original = notify.sync_policy

        async def sync_policy() -> None:
            await original()
            slack_base.clear()
            slack_base.update(policy.slack_channels)
            await svc.refresh_policy()

        notify.sync_policy = sync_policy
        notify._packs_wrapped = True
    return svc
