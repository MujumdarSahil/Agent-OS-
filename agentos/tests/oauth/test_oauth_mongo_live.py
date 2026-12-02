"""5.1 follow-up: LIVE Mongo tests for OAuth storage and the cross-worker token refresh.

LIVE: a real MongoDB from AGENTOS_MONGO_URI (docker/compose.mongo.yml), a throwaway ``agentos_test_<uuid>`` database
dropped afterwards. Skipped locally without the URI; CI's mongo-live job sets AGENTOS_REQUIRE_LIVE_MONGO=1 so a
missing or broken Mongo fails instead of skipping. The OAuth provider is still the local fake on 127.0.0.1: no real
provider is contacted.

Covers what the MOCK suite could not: the Mongo adapter of agentos/oauth/store.py (4 collections), single-use
``state`` and the ``_v`` compare-and-set under real concurrency, and two workers (two Mongo clients) refreshing one
connection through the production lock (MongoLeaderLock on ``leader_locks``, wired as in agentos_server/app.py).
"""

from __future__ import annotations

import asyncio
import time
import uuid

import pytest
import pytest_asyncio

from agentos.oauth.models import InboxCursor, OAuthApp, OAuthConnection, PendingAuth
from agentos.oauth.service import OAuthService, sha256_hex
from agentos.oauth.store import MONGO_COLLECTIONS, oauth_store_for
from agentos.security.vault import MasterKey, Vault
from agentos.storage import open_storage
from agentos.tests.oauth.conftest import REDIRECT, Clock, FakeAudit, FakeNotify, connect, make_http
from agentos.tests.oauth.fake_provider import CANARY_ACCESS, CANARY_CLIENT_SECRET, CANARY_REFRESH
from agentos.tests.test_storage_contract_1_2 import MONGO_SKIP_REASON, MONGO_URI, _mongo_unavailable
from agentos.triggers.scheduler import MongoLeaderLock

pytestmark = pytest.mark.asyncio
TOKEN_PATH = "oauth2.googleapis.com/token"
CONN_ID = "conn_0123456789abcdef"


def _db(storage):
    return storage.runs._c.database  # same handle agentos_server/app.py uses for leader_locks


@pytest_asyncio.fixture
async def two_workers():
    """Two storages = two Mongo clients (two workers) on ONE throwaway database."""
    if not MONGO_URI:
        _mongo_unavailable(MONGO_SKIP_REASON)
    db_name = f"agentos_test_{uuid.uuid4().hex[:12]}"
    try:
        a = await open_storage(backend="mongo", mongo_uri=MONGO_URI, db_name=db_name)
        b = await open_storage(backend="mongo", mongo_uri=MONGO_URI, db_name=db_name)
    except Exception as e:  # server selection timeout, auth failure, ...
        _mongo_unavailable(f"{MONGO_SKIP_REASON} ({type(e).__name__}: {e})")
    assert _db(a).name == _db(b).name == db_name != "agentos"  # never the default database
    yield a, b
    await a.close()
    await b.close()
    from pymongo import AsyncMongoClient

    client = AsyncMongoClient(MONGO_URI)
    await client.drop_database(db_name)
    await client.close()


@pytest_asyncio.fixture
async def mongo_env(two_workers, fake):
    """Worker A and worker B: own Mongo client, own OAuthService, shared master key, production lock factory."""
    key = MasterKey.generate()
    clock = Clock(time.time())
    workers = []
    for storage in two_workers:
        svc = OAuthService(oauth_store_for(storage), Vault(storage.credentials, key), redirect_uri=REDIRECT,
                           http=make_http(fake), notify=FakeNotify(), audit=FakeAudit(), clock=clock)
        svc.lock_factory = (
            lambda cid, _c=_db(storage).leader_locks: MongoLeaderLock(_c, lock_name=f"oauth_refresh:{cid}"))
        workers.append(svc)
    await workers[0].save_app(OAuthApp(id="google", provider="google", client_id="google-client",
                                       created_by="admin"), CANARY_CLIENT_SECRET, create=True)
    yield {"storage": two_workers[0], "vault": workers[0].vault, "svc": workers[0], "svc_b": workers[1],
           "fake": fake, "clock": clock}


def _conn(**kw) -> OAuthConnection:
    return OAuthConnection(id=CONN_ID, app_id="google", provider="google", name="g", purpose="send",
                           created_by="alice", **kw)


def _pending(state_hash: str, expires_ts: float) -> PendingAuth:
    return PendingAuth(id=state_hash, app_id="google", connection_id=CONN_ID, purpose="send", name="g",
                       requested_scopes=[], binding_hash="h", expires_ts=expires_ts)


async def test_oauth_store_is_mongo_and_round_trips(mongo_env):
    store = oauth_store_for(mongo_env["storage"])
    # apps: insert_if_absent is create-once
    app2 = OAuthApp(id="slack", provider="slack", client_id="slack-client", created_by="admin")
    assert await store.create_app(app2) is True
    assert await store.create_app(app2) is False
    assert type(store.apps._docs).__name__ == "MongoDocs"
    assert [a.id for a in await store.list_apps()] == ["google", "slack"]
    assert (await store.get_app("slack")).client_id == "slack-client"
    assert await store.delete_app("slack") is True and await store.get_app("slack") is None
    # connections: put / get / update / delete
    await store.put_connection(_conn(account="alice@corp.local"))
    got = await store.get_connection(CONN_ID)
    assert got.account == "alice@corp.local" and got.token_generation == 0
    upd = await store.update_connection(CONN_ID, lambda c: c.model_copy(update={"status": "needs_reauth"}))
    assert upd.status == "needs_reauth"
    assert (await store.get_connection(CONN_ID)).status == "needs_reauth"
    assert await store.update_connection(CONN_ID, lambda c: None) is None  # no-op leaves the record alone
    assert (await store.get_connection(CONN_ID)).status == "needs_reauth"
    assert await store.update_connection("conn_ffffffffffffffff", lambda c: c) is None  # unknown id
    assert [c.id for c in await store.list_connections()] == [CONN_ID]
    assert await store.delete_connection(CONN_ID) is True and await store.get_connection(CONN_ID) is None
    # pending: put, prune expired, consume once
    now = time.time()
    await store.put_pending(_pending("a" * 64, now + 600))
    await store.put_pending(_pending("b" * 64, now - 1))
    assert await store.prune_pending(now) == ["b" * 64]
    assert (await store.consume_pending("a" * 64)).connection_id == CONN_ID
    assert await store.consume_pending("a" * 64) is None
    # inbox cursors
    await store.put_cursor(InboxCursor(id="flow1:conn", connection_id=CONN_ID, flow_id="flow1", cursor="12345"))
    assert (await store.get_cursor("flow1:conn")).cursor == "12345"
    names = set(await _db(mongo_env["storage"]).list_collection_names())
    assert set(MONGO_COLLECTIONS) <= names


async def test_no_token_or_secret_in_any_mongo_oauth_document(mongo_env):
    fake = mongo_env["fake"]
    fake.next_access, fake.next_refresh = [CANARY_ACCESS], [CANARY_REFRESH]
    fake.expires_in = 100  # inside the refresh margin: the first use refreshes and takes the Mongo lock
    conn = await connect(mongo_env)
    fake.expires_in = 3600
    await mongo_env["svc"].access_token(conn.id, need="send")
    db = _db(mongo_env["storage"])
    scanned = 0
    for coll in (*MONGO_COLLECTIONS, "leader_locks"):
        for doc in await db[coll].find({}).to_list(None):
            text = repr(doc)
            scanned += 1
            for canary in (CANARY_ACCESS, CANARY_REFRESH, CANARY_CLIENT_SECRET):
                assert canary not in text, f"{coll} holds a token or secret"
    assert scanned >= 3  # app + connection + refresh lock at least
    assert await db.leader_locks.find_one({"_id": f"oauth_refresh:{conn.id}"}) is not None


async def test_state_single_use_under_concurrent_callbacks(two_workers):
    stores = [oauth_store_for(s) for s in two_workers]
    state_hash = sha256_hex("the-state")
    await stores[0].put_pending(_pending(state_hash, time.time() + 600))
    results = await asyncio.gather(*(stores[i % 2].consume_pending(state_hash) for i in range(8)))
    assert sum(r is not None for r in results) == 1
    assert await stores[1].pending.get(state_hash) is None


async def test_compare_and_set_one_writer_wins(two_workers):
    stores = [oauth_store_for(s) for s in two_workers]
    await stores[0].put_connection(_conn())

    def cas(c: OAuthConnection):
        if c.token_generation != 0:
            return None  # fenced: another writer already moved the generation
        return c.model_copy(update={"token_generation": 1})

    results = await asyncio.gather(*(stores[i % 2].update_connection(CONN_ID, cas) for i in range(8)))
    assert sum(r is not None for r in results) == 1
    assert (await stores[1].get_connection(CONN_ID)).token_generation == 1


async def test_migration_003_creates_oauth_collections_and_indexes(two_workers):
    """Upgrade path (existing data, schema below v3): run_migrations applies 003_oauth_5_1 on Mongo."""
    from agentos.migrations import LATEST_VERSION, check_migrations, run_migrations
    from agentos.storage.models import FlowRecord

    storage = two_workers[0]
    await storage.flows.put_draft(FlowRecord(id="pre_5_1_flow", name="pre_5_1_flow", entrypoint="trig",
                                             nodes={"trig": {"id": "trig", "type": "manual_trigger", "config": {}}}))
    plan = await check_migrations(storage)
    assert not plan.fresh_install and 3 in [p[0] for p in plan.pending]
    _, res = await run_migrations(storage)
    assert res.to_version == LATEST_VERSION >= 3
    db = _db(storage)
    assert set(MONGO_COLLECTIONS) <= set(await db.list_collection_names())
    for coll, field in (("oauth_connections", "app_id"), ("oauth_cursors", "connection_id"),
                        ("oauth_pending", "expires_ts")):
        keys = [[k for k, _ in ix["key"]] for ix in (await db[coll].index_information()).values()]
        assert [field] in keys, f"{coll} lacks the {field} index"


async def test_two_workers_refresh_once_through_mongo_lock(mongo_env):
    fake = mongo_env["fake"]
    fake.expires_in = 100  # inside the 300 s margin: the next use refreshes
    conn = await connect(mongo_env)
    old = await mongo_env["svc"].tokens.get(conn.id)
    fake.expires_in = 3600
    fake.token_delay_s = 0.3  # keep the refresh in flight while the other worker asks
    a, b = mongo_env["svc"], mongo_env["svc_b"]
    before = fake.calls[TOKEN_PATH]
    toks = await asyncio.gather(*(w.access_token(conn.id, need="send") for _ in range(8) for w in (a, b)))
    assert fake.calls[TOKEN_PATH] == before + 1
    assert len(set(toks)) == 1 and toks[0] != old.access_token
    for w in (a, b):  # both workers read the same rotated token set from the shared vault
        new = await w.tokens.get(conn.id)
        assert new.access_token == toks[0] and new.generation == 1
        assert new.refresh_token != old.refresh_token
    assert old.refresh_token not in fake.refresh  # the old refresh token was rotated out at the provider
    assert (await b.store.get_connection(conn.id)).token_generation == 1
    lock = await _db(mongo_env["storage"]).leader_locks.find_one({"_id": f"oauth_refresh:{conn.id}"})
    assert lock is not None and lock["leader_id"] is None  # released after the refresh


async def test_lease_expiry_mid_refresh_keeps_connection_active(mongo_env, monkeypatch):
    """Finding 1 (5.1-mongo-live.md): the lease expires while worker A's provider call is slow (renewal off here), so
    worker B takes the MongoLeaderLock and sends the same, already rotated refresh token. The provider refuses B;
    B must adopt A's tokens instead of marking the connection needs_reauth."""
    from agentos.oauth import service as service_mod

    class ShortLease(MongoLeaderLock):  # the production lock, with a 0.5 s lease whatever the caller asks for
        async def acquire_or_renew(self, lease_timeout_s: float = 15.0) -> bool:
            return await super().acquire_or_renew(0.5)

    monkeypatch.setattr(service_mod, "LOCK_RENEW_EVERY_S", 60.0, raising=False)  # simulates a stalled renewal
    fake = mongo_env["fake"]
    fake.expires_in = 100
    conn = await connect(mongo_env)
    old = await mongo_env["svc"].tokens.get(conn.id)
    fake.expires_in = 3600
    fake.token_delay_s = 1.0
    a, b = mongo_env["svc"], mongo_env["svc_b"]
    locks = _db(mongo_env["storage"]).leader_locks
    for w in (a, b):
        w.lock_factory = lambda cid, _c=locks: ShortLease(_c, lock_name=f"oauth_refresh:{cid}")
    before = fake.calls[TOKEN_PATH]

    async def b_later():
        await asyncio.sleep(0.7)  # A holds the lock and is inside the provider call; its 0.5 s lease has expired
        return await b.access_token(conn.id, need="send")

    ta, tb = await asyncio.gather(a.access_token(conn.id, need="send"), b_later())
    assert fake.calls[TOKEN_PATH] == before + 2  # B really refreshed with the old token and was refused
    assert ta == tb != old.access_token
    rec = await b.store.get_connection(conn.id)
    assert rec.status == "active" and rec.token_generation == 1
    assert a.notify.fired == [] and b.notify.fired == []
    assert not [e for w in (a, b) for e in w.audit.entries if e["action"] == "oauth.refresh.failed"]
