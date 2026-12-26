"""6.6-pre regression (6.6a): the Mongo keyring is an instance-wide collection.

Before the fix ``keyring_docs_for(system)`` raised UnsupportedWorkspaceOperation for a Mongo system store, so every
Mongo-backed start (docker-compose, Helm) failed in the lifespan. MOCK: a stand-in raw database, no Mongo needed.
"""

import pytest

from agentos.storage.mongo.workspace import (
    GLOBAL_COLLECTIONS,
    GlobalCollectionError,
    SystemDatabase,
    WorkspaceDatabase,
)


class _RawDB(dict):
    name = "agentos"

    def __missing__(self, key):
        self[key] = f"<collection {key}>"
        return self[key]


def test_keyring_is_reachable_from_the_system_database_only():
    assert "keyring" in GLOBAL_COLLECTIONS
    raw = _RawDB()
    assert SystemDatabase(raw).keyring == "<collection keyring>"
    with pytest.raises(GlobalCollectionError):
        WorkspaceDatabase(raw, "acme").get_collection("keyring")


def test_keyring_docs_for_a_mongo_system_store():
    from agentos.security.kms import keyring_docs_for

    class _System:
        backend = "mongo"
        db = SystemDatabase(_RawDB())

    assert keyring_docs_for(_System()) is not None
