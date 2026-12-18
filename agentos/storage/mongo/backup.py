"""MongoDB EJSON collection export/import helpers for 5.5 backup & restore.

Lives inside ``agentos/storage/mongo/`` so ``bson`` / ``pymongo`` never enter
other ``agentos/`` modules (enforced by ``test_only_the_mongo_adapter_imports_pymongo``).
"""

from __future__ import annotations

from typing import Any, Iterable

from bson import json_util


def backup_collections(collections: Iterable[str], system_db: Any) -> list[str]:
    """6.5: the collections a backup covers. Workspace collections always (read and written through the workspace
    database, so only that workspace's documents leave or enter); instance-wide collections (identity, system
    settings) only when a system database is given: the backup of workspace "default". Another workspace's backup
    never carries them, and its restore never writes them."""
    from agentos.storage.mongo.workspace import GLOBAL_COLLECTIONS

    return [c for c in collections if c not in GLOBAL_COLLECTIONS or system_db is not None]


def _coll(db: Any, system_db: Any, cname: str) -> Any:
    from agentos.storage.mongo.workspace import GLOBAL_COLLECTIONS

    return system_db[cname] if cname in GLOBAL_COLLECTIONS else db[cname]


async def export_mongo_collections(db: Any, collections: Iterable[str], system_db: Any = None) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for cname in backup_collections(collections, system_db):
        docs = await _coll(db, system_db, cname).find({}).to_list(None)
        out[cname] = json_util.dumps(docs, indent=2).encode("utf-8")
    return out


async def count_mongo_documents(db: Any, cname: str, system_db: Any = None) -> int:
    return await _coll(db, system_db, cname).count_documents({}, limit=1)


async def import_mongo_collections(
    db: Any,
    payloads: dict[str, bytes],
    collections: Iterable[str],
    *,
    force: bool = False,
    system_db: Any = None,
) -> int:
    restored = 0
    for cname in backup_collections(collections, system_db):
        coll = _coll(db, system_db, cname)
        if force:
            await coll.delete_many({})
        raw = payloads.get(cname)
        if raw is not None:
            docs = json_util.loads(raw.decode("utf-8"))
            if docs:
                await coll.insert_many(docs)
            restored += 1
    return restored
