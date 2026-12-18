"""6.6-pre Part 2: one shared bootstrap + standalone worker.

MOCK unless marked LIVE: real app on file storage, in-process queue, MockTransport / gated test transports; nothing
leaves 127.0.0.1. The LIVE variant (Redis + Mongo, separate worker hosts each with their own clients, as separate
processes would have) runs when AGENTOS_REDIS_URI and AGENTOS_MONGO_URI are set (AGENTOS_REQUIRE_LIVE_REDIS=1 turns a
skip into a failure).

Covers docs/evidence/6.6-pre.md T10 (worker guards) and T11 (exactly-once with 1 API + 3 workers, SIGTERM mid-run).
"""

from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
import uuid
from contextlib import asynccontextmanager
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from agentos.security.access import passwords as pw
from agentos.engine.flows.proxy import MockTransport

TOKEN = "test-token-worker-6-6pre"

SIMPLE = {
    "id": "notify_flow", "name": "notify", "entrypoint": "trig",
    "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
              "send": {"id": "send", "type": "send_email", "config": {},
                       "pinned_args": {"to": "support@corp.local", "subject": "Ticket"}}},
    "edges": [{"source": "trig", "target": "send", "arg_mapping": {"body": "payload"}}],
}
GATED = {
    "id": "gated_flow", "name": "gated", "entrypoint": "trig",
    "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
              "gate": {"id": "gate", "type": "approval",
                       "config": {"prompt": "Review", "approves": {"sink_node": "send", "args": ["body"]}}},
              "send": {"id": "send", "type": "send_email", "config": {},
                       "pinned_args": {"to": "support@corp.local", "subject": "Ticket"}}},
    "edges": [{"source": "trig", "target": "gate", "arg_mapping": {"body": "payload"}},
              {"source": "gate", "target": "send", "arg_mapping": {"body": "body"}}],
}
TERMINAL = {"run_succeeded", "run_failed", "run_cancelled"}


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


def _project(tmp_path, monkeypatch, *, live: bool = False):
    monkeypatch.setenv("AGENTOS_API_TOKEN", TOKEN)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.setenv("AGENTOS_INTERNAL_DOMAINS", "corp.local")
    for k in ("AGENTOS_INPROCESS_WORKER", "AGENTOS_PUBLIC_URL", "AGENTOS_OFFLINE", "AGENTOS_EXTERNAL_WORKERS"):
        monkeypatch.delenv(k, raising=False)
    if not live:
        for k in ("AGENTOS_MONGO_URI", "AGENTOS_REDIS_URI", "AGENTOS_REDIS_URL"):
            monkeypatch.delenv(k, raising=False)
    p = tmp_path / "project"
    p.mkdir(exist_ok=True)
    (p / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return p


def _client(app) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://localhost",
                       headers={"Host": "localhost", "Authorization": f"Bearer {TOKEN}"})


async def _publish(c: AsyncClient, flow: dict) -> None:
    assert (await c.post("/api/v2/flows", json=flow)).status_code == 201
    assert (await c.post(f"/api/v2/flows/{flow['id']}/publish", json={"note": "6.6-pre"})).status_code == 200
    r = await c.post(f"/api/v2/flows/{flow['id']}/environments/production/promote", json={"version": 1})
    assert r.status_code == 200, r.text


async def _status(c: AsyncClient, fid: str, rid: str) -> str:
    return (await c.get(f"/api/v2/flows/{fid}/runs/{rid}")).json()["status"]


async def _wait(c: AsyncClient, fid: str, rid: str, status: str, timeout_s: float = 60.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout_s
    while asyncio.get_running_loop().time() < deadline:
        if await _status(c, fid, rid) == status:
            return
        await asyncio.sleep(0.05)
    raise AssertionError(f"run {rid} never reached {status} (now {await _status(c, fid, rid)})")


class GatedTransport:
    """send_email transport whose FIRST delivery blocks forever (until cancelled); later calls deliver."""

    retry_safe = True

    def __init__(self) -> None:
        self.attempts: list[str] = []
        self.delivered: list[dict[str, Any]] = []
        self.entered = asyncio.Event()

    async def asend(self, idempotency_key: str, **kwargs: Any) -> dict[str, Any]:
        self.attempts.append(idempotency_key)
        if len(self.attempts) == 1:
            self.entered.set()
            await asyncio.Event().wait()  # the stopping worker is cancelled here, mid-send
        if idempotency_key not in {d["idempotency_key"] for d in self.delivered}:
            self.delivered.append({"idempotency_key": idempotency_key, **kwargs})
        return {"status": "sent", "idempotency_key": idempotency_key}


# ------------------------------------------------------------------------------------------------ T10: guards


def test_worker_refuses_a_real_home_project(tmp_path, monkeypatch):
    from agentos.security.home_guard import RealHomeForbidden
    from agentos_server.worker import start_worker_host

    home = tmp_path / "fake-real-home"
    (home / ".agentos").mkdir(parents=True)
    monkeypatch.setenv("AGENTOS_GUARD_REAL_HOME", str(home))  # a FAKE "real home" (never the user's)
    monkeypatch.setenv("AGENTOS_FORBID_REAL_HOME", "1")
    with pytest.raises(RealHomeForbidden):
        asyncio.run(start_worker_host(str(home / ".agentos" / "workspace")))
    assert not any((home / ".agentos").iterdir())


def test_worker_runs_offline_bootstrap_like_the_api_server():
    """The worker entry imports offline_bootstrap with the same ordering as agentos_server.app.

    Known pre-existing gap (4.4, not changed here): importing any ``agentos.*`` module runs
    ``agentos/__init__`` first, which imports CrewAI/LiteLLM before offline_bootstrap executes, for
    every entry point (server, CLI, worker). This test proves parity and that the offline env is set.
    """
    code = ("import sys, os, agentos_server.worker as w; m = list(sys.modules); "
            "i = m.index('agentos.security.offline_bootstrap'); "
            "j = min(m.index(x) for x in ('agentos.engine.flows.worker', 'agentos_server.inprocess_worker') if x in m); "
            "print('OK' if i < j and os.environ.get('LITELLM_LOCAL_MODEL_COST_MAP') == 'True' "
            "and os.environ.get('CREWAI_DISABLE_TELEMETRY') == 'true' else 'BAD')")
    env = {**os.environ, "AGENTOS_FORBID_REAL_HOME": "1", "AGENTOS_OFFLINE": "1"}
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=120)
    assert out.stdout.strip().endswith("OK"), out.stdout + out.stderr


def test_worker_refuses_a_damaged_vault(tmp_path, monkeypatch):
    from agentos_server.worker import start_worker_host

    project = _project(tmp_path, monkeypatch)
    vault = tmp_path / "home" / "vault.json"
    vault.parent.mkdir()
    vault.write_bytes(b"\x00" * 4096)
    monkeypatch.setenv("AGENTOS_VAULT_PATH", str(vault))
    with pytest.raises(RuntimeError, match="Vault check failed"):
        asyncio.run(start_worker_host(str(project)))


def test_worker_refuses_misconfigured_server_mode(tmp_path, monkeypatch):
    from agentos.cli.server_mode import ServerModeError
    from agentos_server.worker import start_worker_host

    project = _project(tmp_path, monkeypatch)
    monkeypatch.setenv("AGENTOS_PUBLIC_URL", "http://agentos.example.test")
    with pytest.raises(ServerModeError):
        asyncio.run(start_worker_host(str(project)))


@pytest.mark.asyncio
async def test_worker_host_opens_the_vault_and_has_no_scheduler_or_http(tmp_path, monkeypatch):
    from agentos.security.workspaces.context import bind_workspace
    from agentos_server.worker import close_worker_host, start_worker_host

    project = _project(tmp_path, monkeypatch)
    host = await start_worker_host(str(project))
    try:
        st = host.state
        assert st.role == "worker" and st.scheduler is None
        assert not hasattr(st, "mfa") and not hasattr(st, "sso") and not hasattr(st, "login_limiter")
        assert not hasattr(host, "router") and not getattr(st, "_ws_workers", {})  # no routes, no notify worker
        with bind_workspace("default"):
            await st.vault.put("WORKER_TEST_NAME", "fake-value-6-6pre")  # obviously fake test value
            assert await st.vault.reveal("WORKER_TEST_NAME") == "fake-value-6-6pre"
        assert st.offline_self_check is not None
    finally:
        await close_worker_host(host)


def test_cli_worker_refuses_without_redis_and_mongo(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from agentos.cli.main import app

    _project(tmp_path, monkeypatch)
    r = CliRunner().invoke(app, ["worker", "--project", str(tmp_path / "project")])
    assert r.exit_code == 2
    assert "AGENTOS_REDIS_URI" in r.output and "AGENTOS_MONGO_URI" in r.output


def test_signal_stops_the_worker_and_restores_handlers(tmp_path, monkeypatch):
    from agentos_server.worker import run_worker

    project = _project(tmp_path, monkeypatch)
    before = signal.getsignal(signal.SIGTERM)

    async def main() -> int:
        task = asyncio.create_task(run_worker(str(project), grace_s=1.0))
        for _ in range(200):
            await asyncio.sleep(0.05)
            if signal.getsignal(signal.SIGTERM) is not before:
                break
        signal.raise_signal(signal.SIGTERM)  # handled by the worker: stop leasing, grace period, exit
        return await asyncio.wait_for(task, timeout=30)

    assert asyncio.run(main()) == 0
    assert signal.getsignal(signal.SIGTERM) is before


# ------------------------------------------------------------------------------------------------ T11: in-process


@asynccontextmanager
async def api_with_workers(project, n_workers: int, transport: Any):
    from agentos_server.app import create_app
    from agentos_server.worker import FlowWorkerLoop

    app = create_app(project_path=str(project))
    async with app.router.lifespan_context(app):
        assert app.state.inprocess_worker is None  # the API runs no worker here
        app.state.transport_registry = {"send_email": transport}
        loops = [FlowWorkerLoop(app, worker_id=f"w{i}", idle_sleep_s=0.02) for i in range(n_workers)]
        for lp in loops:
            lp.start()
        try:
            yield app, loops
        finally:
            for lp in loops:
                await lp.stop(5)


async def _run_fifty(c: AsyncClient, events_of) -> tuple[list[str], list[str], list[Any]]:
    simple, gated = [], []
    for i in range(40):
        r = await c.post(f"/api/v2/flows/{SIMPLE['id']}/runs", json={"inputs": {"text": f"hello {i}"}})
        assert r.status_code in (200, 201, 202), r.text
        simple.append(r.json()["run_id"])
    for i in range(10):
        r = await c.post(f"/api/v2/flows/{GATED['id']}/runs", json={"inputs": {"text": f"review {i}"}})
        gated.append(r.json()["run_id"])
    for rid in gated:
        await _wait(c, GATED["id"], rid, "waiting")
    url = "/api/v2/flows/{}/runs/{}/approve"
    answers = []
    for rid in gated:  # two approvers click at the same time
        answers.append(await asyncio.gather(*[c.post(url.format(GATED["id"], rid),
                                                      json={"node_id": "gate", "decision": True})
                                               for _ in range(2)]))
    for rid in simple:
        await _wait(c, SIMPLE["id"], rid, "succeeded")
    for rid in gated:
        await _wait(c, GATED["id"], rid, "succeeded")
    return simple, gated, answers


async def _assert_exactly_once(simple, gated, answers, events_of, delivered) -> None:
    for rid in simple + gated:
        types = [e.type for e in await events_of(rid)]
        assert types.count("run_started") == 1, (rid, types)
        assert sum(t in TERMINAL for t in types) == 1 and types.count("run_succeeded") == 1, (rid, types)
        assert types.count("sink_committed") == 1, (rid, types)
    for rid, pair in zip(gated, answers):
        decisions = [e for e in await events_of(rid) if e.type == "approval_decision"]
        assert len(decisions) == 1, rid
        codes = sorted(r.status_code for r in pair)
        assert codes[0] == 200 and codes[1] in (200, 409), codes  # the second click decides nothing
    assert len(delivered) == 50 and len({d["idempotency_key"] for d in delivered}) == 50


@pytest.mark.asyncio
async def test_one_api_three_workers_fifty_runs_exactly_once_in_process(tmp_path, monkeypatch):
    project = _project(tmp_path, monkeypatch)
    mt = MockTransport()
    async with api_with_workers(project, 3, mt) as (app, loops):
        async with _client(app) as c:
            await _publish(c, SIMPLE)
            await _publish(c, GATED)
            simple, gated, answers = await _run_fifty(c, None)

            async def events_of(rid: str) -> list:
                return await app.state.storage.events.list(rid, after_seq=0)

            await _assert_exactly_once(simple, gated, answers, events_of, mt.sent_calls)
        assert sum(lp.processed for lp in loops) >= 50, [lp.processed for lp in loops]
        assert sum(1 for lp in loops if lp.processed) >= 2, [lp.processed for lp in loops]  # shared, not one worker


@pytest.mark.asyncio
async def test_heartbeat_stays_fresh_while_a_run_is_in_progress(tmp_path, monkeypatch):
    """k8s/compose liveness reads the heartbeat file: it must not go stale during a long run."""
    from agentos_server.worker import FlowWorkerLoop

    project = _project(tmp_path, monkeypatch)
    beat = tmp_path / "beat"
    gt = GatedTransport()
    async with api_with_workers(project, 0, gt) as (app, _):
        lp = FlowWorkerLoop(app, worker_id="hb", idle_sleep_s=0.02, heartbeat_path=str(beat))
        lp.start()
        try:
            async with _client(app) as c:
                await _publish(c, SIMPLE)
                await c.post(f"/api/v2/flows/{SIMPLE['id']}/runs", json={"inputs": {"text": "hello"}})
                await asyncio.wait_for(gt.entered.wait(), timeout=30)  # job blocked in the sink
                first = beat.stat().st_mtime
                await asyncio.sleep(5.5)
                assert lp.busy and beat.stat().st_mtime > first
        finally:
            await lp.stop(grace_s=0)


@pytest.mark.asyncio
async def test_sigterm_mid_run_is_released_and_resumed_by_another_worker(tmp_path, monkeypatch):
    from agentos_server.worker import FlowWorkerLoop

    project = _project(tmp_path, monkeypatch)
    gt = GatedTransport()
    async with api_with_workers(project, 1, gt) as (app, loops):
        a = loops[0]
        async with _client(app) as c:
            await _publish(c, SIMPLE)
            r = await c.post(f"/api/v2/flows/{SIMPLE['id']}/runs", json={"inputs": {"text": "hello"}})
            rid = r.json()["run_id"]
            await asyncio.wait_for(gt.entered.wait(), timeout=30)  # worker A is inside the sink send
            job = await app.state.queue.get_job_by_run_id(rid)
            assert job.status == "leased" and job.worker_id == "w0" and job.attempts == 1
            await a.stop(grace_s=0)  # SIGTERM past the grace period: cancel + fenced release
            job = await app.state.queue.get_job_by_run_id(rid)
            assert job.status == "queued" and job.lease_id is None and job.attempts == 0
            b = FlowWorkerLoop(app, worker_id="w1", idle_sleep_s=0.02)
            b.start()
            try:
                await _wait(c, SIMPLE["id"], rid, "succeeded")
            finally:
                await b.stop(5)
            types = [e.type for e in await app.state.storage.events.list(rid, after_seq=0)]
            assert types.count("run_started") == 1 and types.count("run_succeeded") == 1, types
            assert types.count("sink_committed") == 1, types
            assert len(gt.delivered) == 1 and len(gt.attempts) == 2 and gt.attempts[0] == gt.attempts[1]


@pytest.mark.asyncio
async def test_release_is_fenced(tmp_path):
    from agentos.engine.queue.in_process import InProcessQueueBackend
    from agentos.storage.ports import FencingTokenError

    q = InProcessQueueBackend()
    await q.enqueue(run_id="r1", flow_id="f", version=1)
    job = await q.lease("a", 30)
    with pytest.raises(FencingTokenError):
        await q.release(job.job_id, "not-the-lease")
    await q.release(job.job_id, job.lease_id)
    with pytest.raises(FencingTokenError):  # already released: the old lease is gone
        await q.release(job.job_id, job.lease_id)
    again = await q.lease("b", 30)
    assert again.job_id == job.job_id and again.attempts == 1 and again.lease_id != job.lease_id


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["fakeredis", "live"])
async def test_redis_release_is_fenced(mode):
    """The Redis Lua release: only the current lease holder re-queues; attempt not counted; lost lease refused."""
    from agentos.engine.queue.redis import RedisQueueBackend
    from agentos.storage.ports import FencingTokenError

    if mode == "fakeredis":
        import fakeredis.aioredis
        client = fakeredis.aioredis.FakeRedis()
    else:  # LIVE Redis (deploy/docker/compose.redis.yml)
        uri = os.environ.get("AGENTOS_REDIS_URI") or os.environ.get("AGENTOS_REDIS_URL")
        if not uri:
            pytest.skip("LIVE Redis variant needs AGENTOS_REDIS_URI")
        import redis.asyncio as aioredis
        client = aioredis.from_url(uri)
    try:
        await client.flushdb()
        q = RedisQueueBackend(client, default_max_attempts=3)
        await q.enqueue(run_id="r1", flow_id="f", version=1)
        job = await q.lease("a", 30)
        assert job.attempts == 1
        with pytest.raises(FencingTokenError):
            await q.release(job.job_id, "not-the-lease")
        await q.release(job.job_id, job.lease_id)
        with pytest.raises(FencingTokenError):
            await q.release(job.job_id, job.lease_id)
        other = RedisQueueBackend(client, default_max_attempts=3)  # another worker process (own lease cache)
        again = await other.lease("b", 30)
        assert again.job_id == job.job_id and again.attempts == 1 and again.lease_id != job.lease_id
        with pytest.raises(FencingTokenError):  # the old holder cannot release the new lease
            await q.release(job.job_id, job.lease_id)
    finally:
        await client.flushdb()
        await client.aclose()


# ------------------------------------------------------------------------------------------------ T11: LIVE


def _live_or_skip() -> None:
    if not (os.environ.get("AGENTOS_REDIS_URI") or os.environ.get("AGENTOS_REDIS_URL")) \
            or not os.environ.get("AGENTOS_MONGO_URI"):
        if os.environ.get("AGENTOS_REQUIRE_LIVE_REDIS") == "1":
            pytest.fail("AGENTOS_REQUIRE_LIVE_REDIS=1 but AGENTOS_REDIS_URI / AGENTOS_MONGO_URI are not set")
        pytest.skip("LIVE worker test needs AGENTOS_REDIS_URI and AGENTOS_MONGO_URI (deploy/docker/compose.redis.yml, "
                    "deploy/docker/compose.mongo.yml)")


@pytest.mark.asyncio
async def test_live_one_api_three_worker_processes_redis_mongo(tmp_path, monkeypatch):
    """LIVE: Redis queue + Mongo storage; each worker is a separate worker host (own Redis and Mongo clients, own
    lease cache), exactly as separate `agentos worker` processes; the API runs no worker."""
    _live_or_skip()
    import redis.asyncio as aioredis

    from agentos_server.app import create_app
    from agentos_server.worker import FlowWorkerLoop, close_worker_host, start_worker_host

    project = _project(tmp_path, monkeypatch, live=True)
    monkeypatch.setenv("AGENTOS_MONGO_DB", f"agentos_test_66pre_{uuid.uuid4().hex[:8]}")
    uri = os.environ.get("AGENTOS_REDIS_URI") or os.environ.get("AGENTOS_REDIS_URL")
    rc = aioredis.from_url(uri)
    await rc.flushdb()
    mt = MockTransport()  # shared delivery log across the worker hosts (in this process)
    app = create_app(project_path=str(project))
    hosts: list[Any] = []
    loops: list[Any] = []
    try:
        async with app.router.lifespan_context(app):
            assert app.state.inprocess_worker is None and app.state.storage.current().backend == "mongo"
            # an approval decision resumes the run INSIDE the API process that took it (3.1 decide path), so the
            # post-approval sink uses the API's transports; record them in their own log to see who sent what
            api_mt = MockTransport()
            app.state.transport_registry = {"send_email": api_mt}
            async with _client(app) as c:
                await _publish(c, SIMPLE)
                await _publish(c, GATED)
                for i in range(3):
                    h = await start_worker_host(str(project))
                    h.state.transport_registry = {"send_email": mt}
                    hosts.append(h)
                    lp = FlowWorkerLoop(h, worker_id=f"live-w{i}", idle_sleep_s=0.05)
                    lp.start()
                    loops.append(lp)
                simple, gated, answers = await _run_fifty(c, None)

                async def events_of(rid: str) -> list:
                    return await app.state.storage.events.list(rid, after_seq=0)

                await _assert_exactly_once(simple, gated, answers, events_of, mt.sent_calls + api_mt.sent_calls)
                assert len(mt.sent_calls) == 40 and len(api_mt.sent_calls) == 10  # workers: plain runs; API: resumes
                assert sum(1 for lp in loops if lp.processed) >= 2, [lp.processed for lp in loops]
            for lp in loops:
                await lp.stop(5)
            loops.clear()
    finally:
        for lp in loops:
            await lp.stop(5)
        for h in hosts:
            await close_worker_host(h)
        await rc.flushdb()
        await rc.aclose()
        await _drop_test_databases(os.environ["AGENTOS_MONGO_DB"])


async def _drop_test_databases(prefix: str) -> None:
    """Drop the system database and every workspace database this LIVE test created (all share the prefix)."""
    from pymongo import AsyncMongoClient

    client = AsyncMongoClient(os.environ["AGENTOS_MONGO_URI"])
    try:
        for name in await client.list_database_names():
            if name.startswith(prefix):
                await client.drop_database(name)
    finally:
        await client.close()

