"""4.5 knowledge store (design: docs/evidence/4.5.md D1). Same interface for both backends.

File backend: ``<project>/.agentos/state/knowledge_bases.json`` and ``knowledge_documents.json`` (FileDocs), chunks one
JSON file per document under ``<project>/.agentos/knowledge/<kb_id>/<doc_id>.json``.
Mongo backend: ``knowledge_bases``, ``knowledge_documents`` (MongoDocs) and ``knowledge_chunks`` (one row per chunk,
index on ``(kb_id, doc_id)``).
The uploaded bytes are never stored: only extracted text in chunks.
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
from pathlib import Path
from typing import Any, Optional

from agentos.integrations.knowledge.models import Chunk, KBDocument, KnowledgeBase
from agentos.storage.atomic import atomic_write_text

_SAFE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def _safe(part: str) -> str:
    if not _SAFE.fullmatch(part or ""):
        raise ValueError(f"unsafe identifier {part!r}")
    return part


class FileChunks:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._lock = asyncio.Lock()

    def _path(self, kb_id: str, doc_id: str) -> Path:
        return self.root / _safe(kb_id) / f"{_safe(doc_id)}.json"

    async def put(self, kb_id: str, doc_id: str, chunks: list[Chunk]) -> None:
        p = self._path(kb_id, doc_id)
        async with self._lock:
            p.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(p, json.dumps([c.model_dump() for c in chunks], ensure_ascii=False))

    async def get(self, kb_id: str, doc_id: str) -> list[Chunk]:
        p = self._path(kb_id, doc_id)
        if not p.exists():
            return []
        try:
            return [Chunk.model_validate(d) for d in json.loads(p.read_text(encoding="utf-8"))]
        except ValueError:
            return []

    async def delete(self, kb_id: str, doc_id: str) -> int:
        p = self._path(kb_id, doc_id)
        async with self._lock:
            if not p.exists():
                return 0
            n = len(await self.get(kb_id, doc_id))
            p.unlink()
            return n

    async def delete_kb(self, kb_id: str) -> None:
        d = self.root / _safe(kb_id)
        async with self._lock:
            if d.exists():
                shutil.rmtree(d)


class MongoChunks:
    def __init__(self, coll: Any) -> None:
        self._c = coll
        self._indexed = False

    async def _ensure(self) -> None:
        if not self._indexed:
            await self._c.create_index([("kb_id", 1), ("doc_id", 1), ("index", 1)])
            self._indexed = True

    async def put(self, kb_id: str, doc_id: str, chunks: list[Chunk]) -> None:
        await self._ensure()
        await self._c.delete_many({"kb_id": kb_id, "doc_id": doc_id})
        if chunks:
            await self._c.insert_many([{"_id": c.id, **c.model_dump()} for c in chunks])

    async def get(self, kb_id: str, doc_id: str) -> list[Chunk]:
        rows = await self._c.find({"kb_id": kb_id, "doc_id": doc_id}).sort("index", 1).to_list(None)
        return [Chunk.model_validate({k: v for k, v in r.items() if k != "_id"}) for r in rows]

    async def delete(self, kb_id: str, doc_id: str) -> int:
        return (await self._c.delete_many({"kb_id": kb_id, "doc_id": doc_id})).deleted_count

    async def delete_kb(self, kb_id: str) -> None:
        await self._c.delete_many({"kb_id": kb_id})


class KnowledgeStore:
    def __init__(self, kbs: Any, docs: Any, chunks: Any) -> None:
        self.kbs = kbs
        self.docs = docs
        self.chunks = chunks

    # ------------------------------------------------------------------ knowledge bases
    async def list_kbs(self) -> list[KnowledgeBase]:
        out = [KnowledgeBase.model_validate(d) for d in await self.kbs.list()]
        return sorted(out, key=lambda k: (k.name.lower(), k.id))

    async def get_kb(self, kb_id: str) -> Optional[KnowledgeBase]:
        d = await self.kbs.get(kb_id)
        return KnowledgeBase.model_validate(d) if d else None

    async def create_kb(self, kb: KnowledgeBase) -> bool:
        return await self.kbs.insert_if_absent(kb.model_dump())

    async def put_kb(self, kb: KnowledgeBase) -> None:
        await self.kbs.put(kb.model_dump())

    async def bump(self, kb_id: str, **changes: Any) -> Optional[KnowledgeBase]:
        """Apply ``changes`` and increment the revision atomically (read-modify-write in the store)."""
        import time

        def fn(d: dict[str, Any]) -> dict[str, Any]:
            return {**d, **changes, "revision": int(d.get("revision") or 0) + 1, "updated_at": time.time()}

        d = await self.kbs.update(kb_id, fn)
        return KnowledgeBase.model_validate(d) if d else None

    async def delete_kb(self, kb_id: str) -> None:
        for doc in await self.list_docs(kb_id):
            await self.docs.delete(doc.id)
        await self.chunks.delete_kb(kb_id)
        await self.kbs.delete(kb_id)

    # ------------------------------------------------------------------ documents
    async def list_docs(self, kb_id: str) -> list[KBDocument]:
        out = [KBDocument.model_validate(d) for d in await self.docs.list() if d.get("kb_id") == kb_id]
        return sorted(out, key=lambda d: (d.uploaded_at, d.id))

    async def get_doc(self, kb_id: str, doc_id: str) -> Optional[KBDocument]:
        d = await self.docs.get(doc_id)
        if not d or d.get("kb_id") != kb_id:
            return None
        return KBDocument.model_validate(d)

    async def put_doc(self, doc: KBDocument) -> None:
        await self.docs.put(doc.model_dump())

    async def delete_doc(self, kb_id: str, doc_id: str) -> int:
        """Delete the document record and its chunks (text and vectors). Returns the number of chunks removed."""
        n = await self.chunks.delete(kb_id, doc_id)
        await self.docs.delete(doc_id)
        return n


def knowledge_store_for(storage: Any) -> KnowledgeStore:
    """One store per storage object (so the file backend's locks are shared by every caller)."""
    cached = getattr(storage, "_knowledge_store", None)
    if cached is not None:
        return cached
    store = _new_store(storage)
    try:
        storage._knowledge_store = store
    except AttributeError:  # pragma: no cover - a storage object that refuses attributes
        pass
    return store


def _new_store(storage: Any) -> KnowledgeStore:
    if getattr(storage, "backend", "file") == "mongo":
        from agentos.storage.mongo.notify import MongoDocs

        db = storage.runs._c.database
        return KnowledgeStore(MongoDocs(db.knowledge_bases), MongoDocs(db.knowledge_documents),
                              MongoChunks(db.knowledge_chunks))
    from agentos.integrations.notify.store import FileDocs

    base = Path(storage.location) / ".agentos"
    return KnowledgeStore(FileDocs(base / "state" / "knowledge_bases.json"),
                          FileDocs(base / "state" / "knowledge_documents.json"),
                          FileChunks(base / "knowledge"))
