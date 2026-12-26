"""MongoLeaderLock: a DuplicateKey on the lease upsert means another replica holds the lease (normal, DEBUG);
any other error stays a WARNING. Leadership is False in both cases. MOCK (fake collection, no Mongo)."""

import logging

import pytest

from agentos.engine.triggers.scheduler import MongoLeaderLock


class _Err(Exception):
    def __init__(self, code):
        super().__init__(f"code {code}")
        self.code = code


class _Coll:
    def __init__(self, exc):
        self.exc = exc

    async def find_one_and_update(self, *_a, **_kw):
        raise self.exc


@pytest.mark.asyncio
async def test_duplicate_key_is_not_leader_and_not_a_warning(caplog):
    lock = MongoLeaderLock(_Coll(_Err(11000)))
    with caplog.at_level(logging.DEBUG, logger="agentos.engine.triggers.scheduler"):
        assert await lock.acquire_or_renew() is False
    assert lock._has_leadership is False
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


@pytest.mark.asyncio
async def test_other_errors_still_warn(caplog):
    lock = MongoLeaderLock(_Coll(_Err(13)))  # e.g. Unauthorized
    with caplog.at_level(logging.DEBUG, logger="agentos.engine.triggers.scheduler"):
        assert await lock.acquire_or_renew() is False
    assert [r for r in caplog.records if r.levelno == logging.WARNING]
