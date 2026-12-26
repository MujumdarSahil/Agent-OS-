"""Security review 2026-12-25, F2: every workspace's model calls use ITS provider key (MOCK: completions are faked,
no network; every key is obviously fake). Real app, file storage, temp home, workspaces default / acme / globex."""

from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from types import SimpleNamespace as NS

import pytest

from agentos.integrations.llm import router_factory
from agentos.integrations.llm import router_llm as rl
from agentos.integrations.llm.llm_client import LLMClient
from agentos.integrations.llm.provider_registry import EMBEDDING_REGISTRY, PROVIDER_REGISTRY, AgentOSLLMError
from agentos.security.workspaces.context import bind_workspace, unbound
from agentos.storage.system_settings import SystemSettings, set_system_settings_cache
from tests.integration.server.test_workspace_isolation_6_5 import (  # noqa: F401  (fixtures)
    PASSWORD, bearer, cheap_scrypt, member_only_of, project,
)

KEY = "GROQ_API_KEY"
FAKE = {"default": "fake-key-default", "acme": "fake-key-acme", "globex": "fake-key-globex",
        "environment": "fake-key-from-env"}
NO_KEY = "no provider key configured for this workspace"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    # Blank, not deleted: a library that runs load_dotenv() later in the test would bring a developer's real .env
    # keys back into a deleted variable, but never overwrites one that is set.
    for name in {p["api_key_env"] for p in [*PROVIDER_REGISTRY, *EMBEDDING_REGISTRY] if p.get("api_key_env")}:
        monkeypatch.setenv(name, "")
    monkeypatch.setattr(router_factory, "check_ollama_reachable", lambda *a, **k: False)
    rl.reset_cooldowns()
    set_system_settings_cache(SystemSettings())
    yield
    rl.reset_cooldowns()
    set_system_settings_cache(SystemSettings())


def _who(value) -> str:
    """Whose key it is. Assertions compare these labels, so a failure can never print a key value."""
    return next((ws for ws, v in FAKE.items() if v == value), "none" if not value else "SOME OTHER KEY")


@asynccontextmanager
async def running(project, monkeypatch, keys):  # noqa: F811
    """The app with the given workspaces' keys stored through the vault API by each workspace's own admin."""
    from agentos_server.app import create_app

    app = create_app(str(project))
    svc = app.state.access
    root = await svc.create_user("root", None, "admin", PASSWORD)
    await svc.ensure_super_admin()
    for ws in ("acme", "globex"):
        await app.state.workspaces.registry.create(ws, ws, created_by="test")
    ids = {"default": root["id"], "acme": await member_only_of(app, "alice", "acme", "admin"),
           "globex": await member_only_of(app, "bob", "globex", "admin")}
    with bind_workspace("default"):
        if "default" in keys:  # present at start-up: the case the old code exported
            await app.state.vault.put(KEY, FAKE["default"])
    async with app.router.lifespan_context(app):
        cs = {}
        for ws, uid in ids.items():
            tok = (await svc.create_token(uid, f"{ws}-pat", 30, workspace_id=ws))[0]
            cs[ws] = bearer(app, tok)
        for ws in keys:
            r = await cs[ws].post("/api/v2/vault/keys", json={"name": KEY, "secret": FAKE[ws]})
            assert r.status_code == 200, r.text
        monkeypatch.setenv("AGENTOS_MOCK_LLM", "0")
        try:
            yield app, cs
        finally:
            for c in cs.values():
                await c.aclose()


@pytest.fixture
def sent(monkeypatch):
    calls: list[str] = []

    def completion(**kw):
        calls.append(_who(kw.get("api_key")))
        return NS(choices=[NS(message=NS(content="ok", tool_calls=None))],
                  usage=NS(prompt_tokens=1, completion_tokens=1, total_tokens=2))

    monkeypatch.setattr(rl, "_completion", completion)
    return calls


def _call(ws: str) -> str:
    with bind_workspace(ws):
        return rl.AgentOSRouterLLM().call("hi")


def _router_keys(ws: str) -> set:
    with bind_workspace(ws):
        return {_who(d["litellm_params"].get("api_key")) for d in LLMClient().router.model_list}


@pytest.mark.asyncio
async def test_each_workspace_uses_its_own_key(project, monkeypatch, sent):  # noqa: F811
    async with running(project, monkeypatch, ["default", "acme", "globex"]):
        for ws in ("acme", "globex", "default"):
            _call(ws)
        assert sent == ["acme", "globex", "default"]
        for ws in ("acme", "globex", "default"):  # v1 LLMClient path
            assert _router_keys(ws) == {ws}
        assert _who(os.environ.get(KEY)) == "none"  # nothing was exported


@pytest.mark.asyncio
async def test_workspace_without_a_key_is_refused_until_sharing_is_on(project, monkeypatch, sent):  # noqa: F811
    async with running(project, monkeypatch, ["default"]) as (app, cs):
        with pytest.raises((AgentOSLLMError, rl.LLMRefusedError), match=NO_KEY):
            _call("globex")
        with pytest.raises(AgentOSLLMError, match=NO_KEY):
            _router_keys("globex")
        assert sent == []
        listed = (await cs["globex"].get("/api/v2/providers")).json()
        assert not next(p for p in listed if p["api_key_env"] == KEY)["api_key_configured"]

        url = "/api/v2/system/settings"
        assert (await cs["default"].get(url)).json()["share_provider_keys"] is False
        assert (await cs["globex"].put(url, json={"share_provider_keys": True})).status_code == 403
        r = await cs["default"].put(url, json={"share_provider_keys": True})
        assert r.status_code == 200 and r.json()["share_provider_keys"] is True
        with bind_workspace("default"):
            entry = (await app.state.audit.query(action="system.settings.update"))["entries"][0]
        assert entry["details"]["changed_keys"] == ["share_provider_keys"]
        _call("globex")
        assert sent == ["default"] and _router_keys("globex") == {"default"}

        assert (await cs["default"].put(url, json={"share_provider_keys": False})).status_code == 200
        with pytest.raises((AgentOSLLMError, rl.LLMRefusedError), match=NO_KEY):
            _call("globex")


@pytest.mark.asyncio
async def test_environment_key_belongs_to_the_default_workspace(project, monkeypatch, sent):  # noqa: F811
    async with running(project, monkeypatch, []):
        monkeypatch.setenv(KEY, FAKE["environment"])
        _call("default")
        assert sent == ["environment"]
        with pytest.raises((AgentOSLLMError, rl.LLMRefusedError), match=NO_KEY):
            _call("acme")
        # a chain that names the provider anyway: still no call (LiteLLM would read the environment by itself)
        with bind_workspace("acme"):
            llm = rl.AgentOSRouterLLM(chain=[{"provider": "groq", "model": "groq/x", "api_key_env": KEY,
                                              "local": False}])
        with pytest.raises(rl.LLMRefusedError, match=NO_KEY):
            llm.call("hi")
        with unbound(), pytest.raises((AgentOSLLMError, rl.LLMRefusedError)):  # lost context: fail closed
            rl.AgentOSRouterLLM().call("hi")
        assert len(sent) == 1


@pytest.mark.asyncio
async def test_embeddings_use_the_workspace_key(project, monkeypatch):  # noqa: F811
    import litellm

    from agentos.integrations.knowledge import embeddings as emb

    seen = []
    monkeypatch.setattr(litellm, "embedding", lambda **kw: seen.append(_who(kw["api_key"])) or {
        "data": [{"embedding": [0.1, 0.2]}]})
    p = next(e for e in emb.EMBEDDING_REGISTRY if e["type"] == "cloud")
    async with running(project, monkeypatch, []) as (_app, cs):
        monkeypatch.setenv("OPENAI_API_KEY", FAKE["environment"])
        r = await cs["acme"].post("/api/v2/vault/keys", json={"name": "OPENAI_API_KEY", "secret": FAKE["acme"]})
        assert r.status_code == 200
        with bind_workspace("acme"):
            emb._call(p, ["x"], None)
        with bind_workspace("globex"), pytest.raises(emb.EmbeddingFailed, match=NO_KEY):
            emb._call(p, ["x"], None)
        assert seen == ["acme"]


@pytest.mark.asyncio
async def test_one_workspaces_bad_key_does_not_block_the_others(project, monkeypatch, sent):  # noqa: F811
    class AuthenticationError(Exception):
        pass

    ok = rl._completion

    def completion(**kw):
        if kw["api_key"] == FAKE["acme"]:
            raise AuthenticationError("invalid api key")
        return ok(**kw)

    monkeypatch.setattr(rl, "_completion", completion)
    async with running(project, monkeypatch, ["acme", "globex"]):
        with pytest.raises(rl.AllProvidersFailedError):
            _call("acme")
        assert _call("globex") == "ok"


@pytest.mark.asyncio
async def test_worker_sees_a_key_and_a_setting_changed_by_another_process(project, monkeypatch, sent):  # noqa: F811
    from agentos.integrations.llm import provider_keys as pk
    from agentos_server import workspace_wiring as ww

    async with running(project, monkeypatch, ["default"]) as (app, _cs):
        with bind_workspace("globex"):
            await app.state.vault.put(KEY, FAKE["globex"])  # not through this process's API
        monkeypatch.setattr(pk, "MAX_AGE_S", 0.0)
        await ww.before_job(app, "globex")
        _call("globex")
        with bind_workspace("default"):
            await app.state.storage.system_settings.put(SystemSettings(share_provider_keys=True))
        await ww.before_job(app, "acme")
        _call("acme")
        assert sent == ["globex", "default"]


@pytest.mark.asyncio
async def test_v1_run_thread_keeps_the_workspace(monkeypatch):
    from agentos.security.workspaces.context import current_workspace_or_none
    from agentos_server.run_manager import RunManager

    monkeypatch.setattr(RunManager, "_sync_run", staticmethod(lambda *a: str(current_workspace_or_none())))
    rm = RunManager()
    rid = rm.create_run("m")
    with bind_workspace("acme"):
        await asyncio.wait_for(rm.execute(rid, ".", "m"), 10)
    assert rm.get(rid).outputs == ["acme"]
