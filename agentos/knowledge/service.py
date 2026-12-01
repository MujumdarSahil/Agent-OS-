"""4.5 knowledge service (design: docs/evidence/4.5.md D2-D8): create / upload / delete / quarantine / settings /
search, the flow allowlist check and the labels of retrieved chunks.

Security rules implemented here:
- every retrieved chunk is UNTRUSTED with the KB's confidentiality and provenance kb / doc / chunk (``result_label``);
- a flow may search a KB only if the KB's ``allowed_flows`` contains the flow id (``check_flow_access``);
- quarantined and failed documents are never searched;
- embeddings follow the 4.4 local rules (agentos/knowledge/embeddings.py).
Poisoning signals are warnings only (agentos/knowledge/signals.py).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from agentos.knowledge import embeddings as emb
from agentos.knowledge import parsers
from agentos.knowledge.parse_runner import get_parse_semaphore, parse_in_subprocess
from agentos.knowledge.models import (
    DEFAULT_MAX_DOCUMENTS,
    LEVELS,
    MAX_TOP_K,
    Chunk,
    DocFlag,
    KBDocument,
    KBInfo,
    KnowledgeBase,
    kb_info_index,
    slugify,
)
from agentos.knowledge.search import BM25Index, VectorIndex, hybrid, minmax, top
from agentos.knowledge.signals import chunk_signals, merge_flags
from agentos.knowledge.store import KnowledgeStore, knowledge_store_for

logger = logging.getLogger(__name__)

_RANK = {lvl: i for i, lvl in enumerate(LEVELS)}
_ORIGINAL_PARSE = parsers.parse


def max_level(*levels: str) -> str:
    return max((lv for lv in levels if lv in _RANK), key=lambda lv: _RANK[lv], default="public")


class KnowledgeError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


class KnowledgeAccessDenied(Exception):
    """A flow tried to use a KB that does not exist or whose allowlist does not include it (security error)."""


def parse_timeout_s() -> float:
    try:
        return float(os.environ.get("AGENTOS_KB_PARSE_TIMEOUT_S") or parsers.DEFAULT_TIMEOUT_S)
    except ValueError:
        return parsers.DEFAULT_TIMEOUT_S


def default_max_documents() -> int:
    try:
        return int(os.environ.get("AGENTOS_KB_MAX_DOCUMENTS") or DEFAULT_MAX_DOCUMENTS)
    except ValueError:
        return DEFAULT_MAX_DOCUMENTS


@dataclass
class _Index:
    revision: int
    chunks: list[Chunk]
    docs: dict[str, KBDocument]
    bm25: BM25Index
    vectors: Optional[VectorIndex]
    vector_provider: Optional[str]


@dataclass
class SearchOutcome:
    kb: KnowledgeBase
    results: list[dict[str, Any]] = field(default_factory=list)
    mode_used: str = "keyword"
    fallback_reason: Optional[str] = None
    usage_records: list[dict[str, Any]] = field(default_factory=list)

    @property
    def chunk_ids(self) -> list[str]:
        return [r["chunk_id"] for r in self.results]


class KnowledgeService:
    def __init__(self, store: KnowledgeStore, usage: Any = None, resolver: Any = None,
                 key_lookup: Any = None) -> None:
        self.store = store
        self.usage = usage
        self.resolver = resolver          # tests: DNS resolver for the local check
        self.key_lookup = key_lookup      # vault lookup for cloud embedding keys
        self._cache: dict[str, _Index] = {}

    @classmethod
    def for_storage(cls, storage: Any, usage: Any = None, key_lookup: Any = None) -> "KnowledgeService":
        cached = getattr(storage, "_knowledge_service", None)
        if cached is not None:
            # prefer a usage context that has a ledger (an engine's default context has none)
            if usage is not None and getattr(cached.usage, "ledger", None) is None:
                cached.usage = usage
            if key_lookup is not None and cached.key_lookup is None:
                cached.key_lookup = key_lookup
            return cached
        svc = cls(knowledge_store_for(storage), usage=usage, key_lookup=key_lookup)
        try:
            storage._knowledge_service = svc
        except AttributeError:  # pragma: no cover
            pass
        return svc

    # ------------------------------------------------------------------ knowledge bases
    async def list_kbs(self) -> list[KnowledgeBase]:
        return await self.store.list_kbs()

    async def get_kb(self, kb_id: str) -> Optional[KnowledgeBase]:
        return await self.store.get_kb(kb_id)

    async def index(self) -> dict[str, KBInfo]:
        """KB id -> level and allowed flows (for the static analyzer; no documents, no text)."""
        return kb_info_index(await self.store.list_kbs())

    async def create_kb(self, *, name: str, description: str = "", confidentiality: str = "internal",
                        allowed_flows: Optional[list[str]] = None, created_by: Optional[str] = None,
                        kb_id: Optional[str] = None) -> KnowledgeBase:
        kid = kb_id or slugify(name)
        try:
            kb = KnowledgeBase(id=kid, name=name, description=description, confidentiality=confidentiality,
                               allowed_flows=allowed_flows or [], created_by=created_by,
                               max_documents=default_max_documents())
        except ValueError as e:
            raise KnowledgeError(_first_error(e)) from None
        if not await self.store.create_kb(kb):
            raise KnowledgeError(f"a knowledge base with id {kid!r} already exists", 409)
        return kb

    async def update_kb(self, kb_id: str, **changes: Any) -> KnowledgeBase:
        kb = await self._kb(kb_id)
        try:
            KnowledgeBase.model_validate({**kb.model_dump(), **changes})
        except ValueError as e:
            raise KnowledgeError(_first_error(e)) from None
        out = await self.store.bump(kb_id, **changes)
        if out is None:
            raise KnowledgeError("knowledge base not found", 404)
        return out

    async def set_embedding(self, kb_id: str, *, search_mode: str, embedding_provider: Optional[str],
                            max_documents: Optional[int] = None) -> tuple[KnowledgeBase, dict[str, Any]]:
        """Admin: search mode and embedding provider. A semantic / hybrid mode needs a provider allowed for the KB's
        level (settings-time check); the documents are (re-)embedded first, and nothing changes if that fails."""
        kb = await self._kb(kb_id)
        changes: dict[str, Any] = {"search_mode": search_mode}
        if max_documents is not None:
            changes["max_documents"] = max_documents
        if search_mode == "keyword":
            changes["embedding_provider"] = embedding_provider or None
        else:
            if not embedding_provider:
                raise KnowledgeError("semantic and hybrid search need an embedding provider")
            reason = emb.settings_check(embedding_provider, kb.confidentiality)
            if reason:
                raise KnowledgeError(reason)
            changes["embedding_provider"] = embedding_provider
        try:
            KnowledgeBase.model_validate({**kb.model_dump(), **changes})
        except ValueError as e:
            raise KnowledgeError(_first_error(e)) from None
        report: dict[str, Any] = {"embedded_documents": 0, "embedding_calls": 0}
        provider = changes.get("embedding_provider")
        if search_mode != "keyword" and provider:
            docs = [d for d in await self.store.list_docs(kb_id) if d.status in ("ready", "flagged")
                    and d.embedded_with != provider]
            pending: list[tuple[KBDocument, list[Chunk]]] = []
            records: list[dict[str, Any]] = []
            for d in docs:
                chunks = await self.store.chunks.get(kb_id, d.id)
                try:
                    vecs = await asyncio.to_thread(emb.embed, provider, [c.text for c in chunks], kb.confidentiality,
                                                   resolver=self.resolver, on_record=records.append,
                                                   key_lookup=self.key_lookup)
                except (emb.EmbeddingRefused, emb.EmbeddingFailed) as e:
                    await self._ledger(records, kb_id)
                    raise KnowledgeError(f"embedding failed, settings not changed: {e}", 400) from None
                pending.append((d, [c.model_copy(update={"vector": v}) for c, v in zip(chunks, vecs)]))
            await self._ledger(records, kb_id)
            for d, chunks in pending:
                await self.store.chunks.put(kb_id, d.id, chunks)
                await self.store.put_doc(d.model_copy(update={"embedded_with": provider, "embedding_error": None}))
            report = {"embedded_documents": len(pending), "embedding_calls": len(records)}
        out = await self.store.bump(kb_id, **changes)
        assert out is not None
        return out, report

    async def delete_kb(self, kb_id: str) -> dict[str, int]:
        await self._kb(kb_id)
        docs = await self.store.list_docs(kb_id)
        chunks = sum(d.chunk_count for d in docs)
        await self.store.delete_kb(kb_id)
        self._cache.pop(kb_id, None)
        return {"documents": len(docs), "chunks": chunks}

    # ------------------------------------------------------------------ documents
    async def list_docs(self, kb_id: str) -> list[KBDocument]:
        return await self.store.list_docs(kb_id)

    async def get_doc(self, kb_id: str, doc_id: str) -> KBDocument:
        d = await self.store.get_doc(kb_id, doc_id)
        if d is None:
            raise KnowledgeError("document not found", 404)
        return d

    async def precheck_upload(self, kb_id: str, filename: str, size: int) -> tuple[KnowledgeBase, str]:
        kb = await self._kb(kb_id)
        kind = parsers.doc_type(filename)
        if kind is None:
            raise KnowledgeError("unsupported file type (allowed: .txt .md .csv .html .pdf .docx)", 415)
        if size > parsers.MAX_FILE_BYTES:
            raise KnowledgeError("the file is larger than 20 MB", 413)
        docs = await self.store.list_docs(kb_id)
        if len(docs) >= kb.max_documents:
            raise KnowledgeError(f"the knowledge base already has {len(docs)} documents (limit {kb.max_documents})",
                                 409)
        return kb, kind

    async def upload(self, kb_id: str, filename: str, data: bytes, uploaded_by: Optional[str] = None,
                     timeout_s: Optional[float] = None) -> KBDocument:
        kb, kind = await self.precheck_upload(kb_id, filename, len(data))
        sha = hashlib.sha256(data).hexdigest()
        if any(d.sha256 == sha for d in await self.store.list_docs(kb_id)):
            raise KnowledgeError("this file is already in the knowledge base (same sha256)", 409)
        name = _clean_filename(filename)
        doc = KBDocument(id=uuid.uuid4().hex[:16], kb_id=kb_id, filename=name, type=kind, size=len(data),
                         sha256=sha, uploaded_by=uploaded_by, status="processing")
        await self.store.put_doc(doc)
        timeout = timeout_s if timeout_s is not None else parse_timeout_s()
        try:
            if parsers.parse is not _ORIGINAL_PARSE:
                async with get_parse_semaphore():
                    parsed = await asyncio.wait_for(asyncio.to_thread(parsers.parse, name, data, timeout), timeout + 1.0)
            else:
                parsed = await parse_in_subprocess(name, data, timeout)
            pieces = parsers.chunk_document(parsed)
        except asyncio.TimeoutError:
            return await self._fail(doc, f"parsing took longer than {timeout:g} s")
        except parsers.ParseError as e:
            return await self._fail(doc, str(e))
        except Exception as e:  # a parser bug must not leave the document in "processing"
            logger.warning("knowledge parse error %s", type(e).__name__)
            return await self._fail(doc, f"the document could not be parsed ({type(e).__name__})")
        if not pieces:
            return await self._fail(doc, "no text found in the document")
        per_chunk = [chunk_signals(t) for _, t in pieces]
        flags = [DocFlag(**f) for f in merge_flags(per_chunk, parsed.hidden, parsed.exfil)]
        chunks = [Chunk(id=f"{doc.id}:{i}", kb_id=kb_id, doc_id=doc.id, index=i, page=page, text=text,
                        flags=sorted(per_chunk[i])) for i, (page, text) in enumerate(pieces)]
        updates: dict[str, Any] = {}
        if kb.search_mode != "keyword" and kb.embedding_provider:
            records: list[dict[str, Any]] = []
            try:
                vecs = await asyncio.to_thread(emb.embed, kb.embedding_provider, [c.text for c in chunks],
                                               kb.confidentiality, resolver=self.resolver, on_record=records.append,
                                               key_lookup=self.key_lookup)
                chunks = [c.model_copy(update={"vector": v}) for c, v in zip(chunks, vecs)]
                updates["embedded_with"] = kb.embedding_provider
            except (emb.EmbeddingRefused, emb.EmbeddingFailed) as e:
                updates["embedding_error"] = str(e)[:300]
            await self._ledger(records, kb_id)
        await self.store.chunks.put(kb_id, doc.id, chunks)
        doc = doc.model_copy(update={"status": "flagged" if flags else "ready", "chunk_count": len(chunks),
                                     "pages": parsed.page_count, "flags": flags, **updates})
        await self.store.put_doc(doc)
        await self.store.bump(kb_id)
        return doc

    async def _fail(self, doc: KBDocument, reason: str) -> KBDocument:
        doc = doc.model_copy(update={"status": "failed", "error": reason[:300], "chunk_count": 0})
        await self.store.put_doc(doc)
        return doc

    async def delete_doc(self, kb_id: str, doc_id: str) -> int:
        await self.get_doc(kb_id, doc_id)
        n = await self.store.delete_doc(kb_id, doc_id)
        await self.store.bump(kb_id)
        return n

    async def quarantine(self, kb_id: str, doc_id: str, quarantined: bool, by: Optional[str],
                         reason: Optional[str] = None) -> KBDocument:
        doc = await self.get_doc(kb_id, doc_id)
        doc = doc.model_copy(update={"quarantined": quarantined, "quarantined_by": by if quarantined else None,
                                     "quarantined_at": time.time() if quarantined else None,
                                     "quarantine_reason": (reason or "")[:300] if quarantined else None})
        await self.store.put_doc(doc)
        await self.store.bump(kb_id)
        return doc

    # ------------------------------------------------------------------ flows (D8)
    async def check_flow_access(self, kb_id: Any, flow_id: str) -> KnowledgeBase:
        """Run-time allowlist check (the static analyzer does the same at publish)."""
        kb = await self.store.get_kb(kb_id) if isinstance(kb_id, str) else None
        if kb is None:
            raise KnowledgeAccessDenied(f"knowledge base {kb_id!r} does not exist")
        if flow_id not in kb.allowed_flows:
            raise KnowledgeAccessDenied(f"flow {flow_id!r} is not allowed to use knowledge base {kb_id!r} "
                                        "(add it to the knowledge base's allowed flows)")
        return kb

    async def bound_level(self, flow_id: str, pinned_kb: Optional[str] = None) -> str:
        """Most restrictive level an agent of ``flow_id`` can read through the tool (pinned KB, else every KB that
        allows the flow). Unknown pinned KB: secret (fail closed)."""
        kbs = await self.store.list_kbs()
        if pinned_kb:
            kb = next((k for k in kbs if k.id == pinned_kb), None)
            return kb.confidentiality if kb else "secret"
        return max_level(*[k.confidentiality for k in kbs if flow_id in k.allowed_flows])

    # ------------------------------------------------------------------ search (D5)
    async def _load_index(self, kb: KnowledgeBase) -> _Index:
        cur = self._cache.get(kb.id)
        if cur is not None and cur.revision == kb.revision:
            return cur
        docs = {d.id: d for d in await self.store.list_docs(kb.id) if d.searchable}
        chunks: list[Chunk] = []
        for d in docs.values():
            chunks.extend(await self.store.chunks.get(kb.id, d.id))
        vecs = [c.vector if docs[c.doc_id].embedded_with == kb.embedding_provider else None for c in chunks]
        idx = _Index(revision=kb.revision, chunks=chunks, docs=docs, bm25=BM25Index([c.text for c in chunks]),
                     vectors=VectorIndex(vecs) if any(vecs) else None, vector_provider=kb.embedding_provider)
        self._cache[kb.id] = idx
        return idx

    async def search(self, kb_id: str, query: Any, top_k: int = 5, *, query_level: str = "public",
                     before_attempt: Optional[Callable[[dict[str, Any]], None]] = None,
                     on_record: Optional[Callable[[dict[str, Any]], None]] = None,
                     record_usage: bool = True) -> SearchOutcome:
        """Search one KB. ``on_record`` / ``before_attempt``: a run's usage hooks (else records go to the ledger as
        ``knowledge:<kb_id>``)."""
        kb = await self._kb(kb_id)
        query = coerce_query(query)
        if not query:
            raise KnowledgeError("a query is required")
        query = query.strip()[:2000]
        try:
            k = int(top_k)
        except (TypeError, ValueError):
            raise KnowledgeError("top_k must be an integer") from None
        if not 1 <= k <= MAX_TOP_K:
            raise KnowledgeError(f"top_k must be between 1 and {MAX_TOP_K}")
        idx = await self._load_index(kb)
        out = SearchOutcome(kb=kb)
        bm = idx.bm25.scores(query) if kb.search_mode != "semantic" else {}
        scores = bm
        if kb.search_mode in ("semantic", "hybrid") and kb.embedding_provider:
            records: list[dict[str, Any]] = []
            sink = records.append if on_record is None else (lambda r: (records.append(r), on_record(r)))
            try:
                qv = (await asyncio.to_thread(emb.embed, kb.embedding_provider, [query],
                                              max_level(kb.confidentiality, query_level), resolver=self.resolver,
                                              before_attempt=before_attempt, on_record=sink,
                                              key_lookup=self.key_lookup))[0]
                cos = idx.vectors.scores(qv) if idx.vectors is not None else {}
                scores = cos if kb.search_mode == "semantic" else hybrid(bm, cos)
                out.mode_used = kb.search_mode
            except (emb.EmbeddingRefused, emb.EmbeddingFailed) as e:
                if kb.search_mode == "semantic":
                    if on_record is None and record_usage:
                        await self._ledger(records, kb_id)
                    raise KnowledgeError(f"semantic search failed: {e}", 502) from None
                out.fallback_reason = f"embedding unavailable, keyword search used: {e}"[:300]
                out.mode_used = "keyword"
            out.usage_records = records
            if on_record is None and record_usage:
                await self._ledger(records, kb_id)
        elif kb.search_mode == "semantic":
            raise KnowledgeError("semantic search needs an embedding provider", 400)
        shown = minmax(bm) if out.mode_used == "keyword" and bm else scores
        for i, s in top(scores, k):
            c = idx.chunks[i]
            d = idx.docs[c.doc_id]
            out.results.append({
                "text": c.text, "doc": d.filename, "page": c.page, "score": round(float(shown.get(i, s)), 4),
                "doc_id": d.id, "chunk_id": c.id, "flags": list(c.flags),
                "doc_flags": sorted({f.signal for f in d.flags}),
            })
        return out

    # ------------------------------------------------------------------ helpers
    async def _kb(self, kb_id: str) -> KnowledgeBase:
        kb = await self.store.get_kb(kb_id) if isinstance(kb_id, str) else None
        if kb is None:
            raise KnowledgeError("knowledge base not found", 404)
        return kb

    async def _ledger(self, records: list[dict[str, Any]], kb_id: str) -> None:
        ledger = getattr(self.usage, "ledger", None) if self.usage is not None else None
        if ledger is None or not records:
            return
        from agentos.usage.ledger import increments, today_utc
        from agentos.usage.pricing import cost_usd

        for r in records:
            rec = dict(r)
            rec["day"] = today_utc()
            if rec.get("status") == "ok":
                price = self.usage.price(rec.get("provider"), rec.get("model"), local=bool(rec.get("local")))
                rec["cost_usd"] = cost_usd(price, int(rec.get("prompt_tokens") or 0), 0)
            else:
                rec["cost_usd"] = 0.0
            try:
                await ledger.add(increments(rec, f"knowledge:{kb_id}", rec["day"]))
            except Exception as e:  # pragma: no cover - a lagging ledger is not fatal
                logger.warning("usage ledger update failed: %s", type(e).__name__)


def coerce_query(q: Any) -> str:
    """A query from flow data: a string, or a payload object's question / query / text / body / message field."""
    if isinstance(q, dict):
        for key in ("question", "query", "text", "body", "message", "task", "payload"):
            if isinstance(q.get(key), str) and q[key].strip():
                return q[key].strip()
        return ""
    return q.strip() if isinstance(q, str) else ""


def _clean_filename(name: str) -> str:
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    base = "".join(ch for ch in base if ch.isprintable() and ch not in "\r\n\t")
    return (base or "document")[:200]


def _first_error(e: Exception) -> str:
    errs = getattr(e, "errors", None)
    if callable(errs):
        try:
            first = errs()[0]
            return str(first.get("msg", e)).removeprefix("Value error, ")
        except Exception:
            pass
    return str(e)[:300]
