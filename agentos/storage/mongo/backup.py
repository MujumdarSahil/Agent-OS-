"""MongoDB EJSON collection export/import helpers for 5.5 backup & restore.

Lives inside ``agentos/storage/mongo/`` so ``bson`` / ``pymongo`` never enter
other ``agentos/`` modules (enforced by ``test_only_the_mongo_adapter_imports_pymongo``).
"""

from __future__ import annotations

from typing import Any, Iterable

from bson import json_util


async def export_mongo_collections(db: Any, collections: Iterable[str]) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for cname in collections:
        docs = await db[cname].find({}).to_list(None)
        out[cname] = json_util.dumps(docs, indent=2).encode("utf-8")
    return out


async def import_mongo_collections(
    db: Any,
    payloads: dict[str, bytes],
    collections: Iterable[str],
    *,
    force: bool = False,
) -> int:
    restored = 0
    for cname in collections:
        if force:
            await db[cname].delete_many({})
        raw = payloads.get(cname)
        if raw is not None:
            docs = json_util.loads(raw.decode("utf-8"))
            if docs:
                await db[cname].insert_many(docs)
            restored += 1
    return restored
