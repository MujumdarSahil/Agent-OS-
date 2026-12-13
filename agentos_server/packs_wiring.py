"""5.3: build the PackService (owner decision 1A: approved pack policy over the YAML base).

6.5: one PackService per workspace, over that workspace's own policy object (engine, worker, notify, GitHub transport
of that workspace read it). Its YAML base is copied once; every approve / reject / upgrade / uninstall re-applies
base + approved entries in place. Slack channel names come from the workspace's notify store: ``notify.sync_policy``
is wrapped so the overlay is re-applied right after every channel sync (otherwise the sync would silently drop an
approved "internal" mark).
"""

from __future__ import annotations

from typing import Any

from agentos.packs.policy_overlay import snapshot
from agentos.packs.service import PackContext, PackService
from agentos.packs.store import pack_store_for


def pack_service_for(*, storage: Any, policy: Any, notify: Any = None, vault: Any = None, oauth: Any = None,
                     usage: Any = None, sandbox: Any = None) -> PackService:
    """The pack service of ONE workspace: every argument is that workspace's own object."""
    base = snapshot(policy)
    slack_base: dict[str, bool] = dict(policy.slack_channels)

    async def test_env() -> Any:
        from agentos.engine.flows.tool_catalog import catalog_for_storage
        from agentos.builder.flowtests.runner import TestEnv

        return TestEnv(storage=storage, policy=policy, catalog=await catalog_for_storage(storage),
                       usage=usage, sandbox=sandbox,
                       secret_resolver=vault.reveal if vault is not None else None, live_tools=False)

    from agentos.__version__ import __version__

    ctx = PackContext(storage=storage, store=pack_store_for(storage), base_policy=base,
                      live_policy=policy, vault=vault,
                      oauth_store=getattr(oauth, "store", None), test_env=test_env, agentos_version=__version__,
                      slack_base=lambda: dict(slack_base))
    svc = PackService(ctx)
    svc.base_policy = base  # type: ignore[attr-defined]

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


def setup_packs(app: Any) -> PackService:
    """Single-workspace wiring (kept for callers that build one app over one Storage)."""
    state = app.state
    svc = pack_service_for(storage=state.storage, policy=state.security_policy, notify=getattr(state, "notify", None),
                           vault=getattr(state, "vault", None), oauth=getattr(state, "oauth", None),
                           usage=getattr(state, "usage", None), sandbox=getattr(state, "sandbox", None))
    state.security_policy_base = svc.base_policy  # type: ignore[attr-defined]
    state.packs = svc
    return svc
