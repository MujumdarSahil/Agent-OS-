"""5.1 Part 0: no test may open the default production MongoDB database ("agentos").

MOCK: no MongoDB server is contacted; the guard refuses before any client is created.
"""

from __future__ import annotations

import os

import pytest

pytest.importorskip("pymongo")

from agentos.storage.mongo import (  # noqa: E402
    DEFAULT_DB,
    FORBID_DEFAULT_DB_FLAG,
    DefaultMongoDbForbidden,
    check_db_name_allowed,
    open_mongo_storage,
)


def test_conftest_sets_the_guard_for_every_session():
    assert os.environ.get(FORBID_DEFAULT_DB_FLAG) == "1"
    assert DEFAULT_DB == "agentos"


def test_default_db_refused_throwaway_db_allowed():
    with pytest.raises(DefaultMongoDbForbidden, match=FORBID_DEFAULT_DB_FLAG):
        check_db_name_allowed("agentos")
    check_db_name_allowed("agentos_test_abc123")


@pytest.mark.asyncio
async def test_open_mongo_storage_refuses_default_db_before_connecting():
    # An unroutable URI with a 1 ms timeout: if the guard did not fire first we would get a timeout error instead
    with pytest.raises(DefaultMongoDbForbidden):
        await open_mongo_storage("mongodb://127.0.0.1:1", "agentos", timeout_ms=1)


@pytest.mark.asyncio
async def test_storage_factory_default_env_is_refused(monkeypatch):
    from agentos.storage.factory import open_storage

    monkeypatch.delenv("AGENTOS_MONGO_DB", raising=False)
    with pytest.raises(DefaultMongoDbForbidden):
        await open_storage(backend="mongo", mongo_uri="mongodb://127.0.0.1:1")


def test_guard_off_without_flag(monkeypatch):
    monkeypatch.delenv(FORBID_DEFAULT_DB_FLAG, raising=False)
    check_db_name_allowed("agentos")  # production servers are unaffected
