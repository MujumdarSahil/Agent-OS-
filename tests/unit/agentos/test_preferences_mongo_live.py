"""UI themes, LIVE Mongo: preferences on the instance-wide ``user_preferences`` collection.

Runs in CI's mongo-live job (AGENTOS_REQUIRE_LIVE_MONGO=1 turns a skip into a failure); skipped locally without
AGENTOS_MONGO_URI. Each test uses a throwaway database that is dropped afterwards.
"""

from __future__ import annotations

import pytest
import pytest_asyncio

from agentos.builder.preferences import preferences_store_for
from tests.unit.agentos.test_storage_contract_1_2 import _live_mongo_storage

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def mongo():
    async for s in _live_mongo_storage():
        yield s


async def test_mongo_preferences_are_per_user_and_instance_wide(mongo):
    store = preferences_store_for(mongo)
    assert type(store.docs).__name__ == "MongoDocs"
    assert (await store.get("alice")).theme == "classic"
    await store.update("alice", theme="redops", effects="subtle")
    p = await preferences_store_for(mongo).get("alice")
    assert (p.theme, p.effects) == ("redops", "subtle")
    assert (await store.get("bob")).theme == "classic"
    with pytest.raises(ValueError):
        await store.update("bob", theme="matrix")
