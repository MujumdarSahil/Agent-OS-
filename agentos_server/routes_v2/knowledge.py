"""4.5 knowledge bases API (/api/v2/knowledge; design: docs/evidence/4.5.md D9).

Every route is in agentos_server/permissions_table.py. Extra checks here: confidential / secret KBs are admin-only for
everything (non-admins get 404, the list hides them); changing a KB's level is admin-only. Audited actions validate
first, then ``await audit(...)`` (fail closed: 503 and nothing applied), then apply. Audit details are metadata only
(ids, filename, size, sha256, type, signal names, counts): never document text and never queries.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any, List, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from agentos.security.access.permissions import allows
from agentos.integrations.knowledge import embeddings as emb
from agentos.integrations.knowledge.models import ADMIN_LEVELS, KBDocument, KnowledgeBase, slugify
from agentos.integrations.knowledge.parsers import MAX_FILE_BYTES
from agentos.integrations.knowledge.service import KnowledgeError, KnowledgeService
from agentos_server.audit_support import audit, audit_best_effort

router = APIRouter(prefix="/knowledge", tags=["v2-knowledge"])


class CreateKB(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    id: Optional[str] = None
    description: str = ""
    confidentiality: str = "internal"
    allowed_flows: List[str] = Field(default_factory=list)


class UpdateKB(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Optional[str] = None
    description: Optional[str] = None
    confidentiality: Optional[str] = None
    allowed_flows: Optional[List[str]] = None


class EmbeddingBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    search_mode: str = "keyword"
    embedding_provider: Optional[str] = None
    max_documents: Optional[int] = None


class QuarantineBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    quarantined: bool = True
    reason: str = Field(default="", max_length=300)


class SearchBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=2000)
    top_k: int = 5


# ---------------------------------------------------------------------------- helpers

def _principal(request: Request) -> Any:
    return getattr(request.state, "principal", None)


def _is_admin(request: Request) -> bool:
    p = _principal(request)
    return p is not None and allows(p.role, "admin")


def _who(request: Request) -> Optional[str]:
    p = _principal(request)
    return (p.username or p.actor) if p is not None else None


def _service(request: Request) -> KnowledgeService:
    state = request.app.state
    svc = KnowledgeService.for_storage(state.storage, usage=getattr(state, "usage", None))
    vault = getattr(state, "vault", None)
    if vault is not None and svc.key_lookup is None:
        loop = asyncio.get_running_loop()

        def key_lookup(_provider: str, env_name: Optional[str]) -> Optional[str]:
            if not env_name:
                return None
            try:
                return asyncio.run_coroutine_threadsafe(vault.reveal(env_name), loop).result(timeout=5)
            except Exception:
                return None  # not in the vault: the provider's environment variable is used

        svc.key_lookup = key_lookup
    return svc


def _err(e: KnowledgeError) -> HTTPException:
    return HTTPException(status_code=e.status, detail=str(e))


def _first(e: ValidationError) -> str:
    return str(e.errors()[0].get("msg", "invalid value")).removeprefix("Value error, ")


async def _visible_kb(request: Request, kb_id: str) -> KnowledgeBase:
    kb = await _service(request).get_kb(kb_id)
    if kb is None or (kb.confidentiality in ADMIN_LEVELS and not _is_admin(request)):
        raise HTTPException(status_code=404, detail="knowledge base not found")
    return kb


async def _refuse(request: Request, action: str, target: str, reason: str, status: int = 403) -> HTTPException:
    await audit(request, action, "knowledge_base", target, outcome="refused", details={"reason": reason})
    return HTTPException(status_code=status, detail=reason.replace("_", " "))


async def _kb_view(svc: KnowledgeService, kb: KnowledgeBase) -> dict[str, Any]:
    docs = await svc.list_docs(kb.id)
    return {**kb.model_dump(), "document_count": len(docs),
            "chunk_count": sum(d.chunk_count for d in docs if d.searchable),
            "flagged_count": sum(1 for d in docs if d.status == "flagged"),
            "quarantined_count": sum(1 for d in docs if d.quarantined),
            "failed_count": sum(1 for d in docs if d.status == "failed")}


def _doc_view(d: KBDocument) -> dict[str, Any]:
    return d.model_dump()


# ---------------------------------------------------------------------------- knowledge bases

@router.get("")
async def list_kbs(request: Request) -> List[dict[str, Any]]:
    svc = _service(request)
    admin = _is_admin(request)
    return [await _kb_view(svc, kb) for kb in await svc.list_kbs() if admin or kb.confidentiality not in ADMIN_LEVELS]


@router.get("/embedding-providers")
async def embedding_providers(level: Optional[str] = Query(default=None)) -> dict[str, Any]:
    return {"providers": emb.providers_view(level), "mock_mode": emb.mock_mode()}


@router.post("", status_code=201)
async def create_kb(body: CreateKB, request: Request) -> dict[str, Any]:
    svc = _service(request)
    kid = body.id or slugify(body.name)
    try:
        KnowledgeBase(id=kid, name=body.name, description=body.description, confidentiality=body.confidentiality,
                      allowed_flows=body.allowed_flows)
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=_first(e)) from None
    if body.confidentiality in ADMIN_LEVELS and not _is_admin(request):
        raise await _refuse(request, "knowledge.kb.create", kid, "admin_only_for_confidential_or_secret")
    if await svc.get_kb(kid) is not None:
        raise HTTPException(status_code=409, detail=f"a knowledge base with id {kid!r} already exists")
    await audit(request, "knowledge.kb.create", "knowledge_base", kid, details={
        "confidentiality": body.confidentiality, "allowed_flows": body.allowed_flows[:50]})
    try:
        kb = await svc.create_kb(name=body.name, description=body.description, confidentiality=body.confidentiality,
                                 allowed_flows=body.allowed_flows, created_by=_who(request), kb_id=kid)
    except KnowledgeError as e:
        raise _err(e) from None
    return await _kb_view(svc, kb)


@router.get("/{kb_id}")
async def get_kb(kb_id: str, request: Request) -> dict[str, Any]:
    kb = await _visible_kb(request, kb_id)
    svc = _service(request)
    return {**await _kb_view(svc, kb), "documents": [_doc_view(d) for d in await svc.list_docs(kb.id)]}


@router.put("/{kb_id}")
async def update_kb(kb_id: str, body: UpdateKB, request: Request) -> dict[str, Any]:
    kb = await _visible_kb(request, kb_id)
    changes = body.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(status_code=400, detail="nothing to change")
    if "confidentiality" in changes and changes["confidentiality"] != kb.confidentiality and not _is_admin(request):
        raise await _refuse(request, "knowledge.kb.update", kb_id, "admin_only_to_change_the_level")
    try:
        KnowledgeBase.model_validate({**kb.model_dump(), **changes})
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=_first(e)) from None
    new_level = changes.get("confidentiality", kb.confidentiality)
    if kb.search_mode != "keyword" and kb.embedding_provider and emb.settings_check(kb.embedding_provider, new_level):
        raise await _refuse(request, "knowledge.kb.update", kb_id, "embedding_provider_not_allowed_for_this_level",
                            400)
    details: dict[str, Any] = {"changed": sorted(changes)}
    if "confidentiality" in changes:
        details["confidentiality"] = [kb.confidentiality, changes["confidentiality"]]
    if "allowed_flows" in changes:
        details["allowed_flows"] = {"added": sorted(set(changes["allowed_flows"]) - set(kb.allowed_flows))[:50],
                                    "removed": sorted(set(kb.allowed_flows) - set(changes["allowed_flows"]))[:50]}
    await audit(request, "knowledge.kb.update", "knowledge_base", kb_id, details=details)
    svc = _service(request)
    try:
        out = await svc.update_kb(kb_id, **changes)
    except KnowledgeError as e:
        raise _err(e) from None
    return await _kb_view(svc, out)


@router.put("/{kb_id}/embedding")
async def set_embedding(kb_id: str, body: EmbeddingBody, request: Request) -> dict[str, Any]:
    kb = await _visible_kb(request, kb_id)
    svc = _service(request)
    if body.search_mode not in ("keyword", "semantic", "hybrid"):
        raise HTTPException(status_code=400, detail="search_mode must be keyword, semantic or hybrid")
    if body.search_mode != "keyword":
        reason = (emb.settings_check(body.embedding_provider, kb.confidentiality) if body.embedding_provider
                  else "semantic and hybrid search need an embedding provider")
        if reason:
            await audit(request, "knowledge.kb.embedding", "knowledge_base", kb_id, outcome="refused",
                        details={"reason": "provider_not_allowed", "provider": str(body.embedding_provider)[:64],
                                 "confidentiality": kb.confidentiality})
            raise HTTPException(status_code=400, detail=reason)
    await audit(request, "knowledge.kb.embedding", "knowledge_base", kb_id, details={
        "search_mode": [kb.search_mode, body.search_mode],
        "embedding_provider": [kb.embedding_provider, body.embedding_provider],
        **({"max_documents": [kb.max_documents, body.max_documents]} if body.max_documents else {})})
    try:
        out, report = await svc.set_embedding(kb_id, search_mode=body.search_mode,
                                              embedding_provider=body.embedding_provider,
                                              max_documents=body.max_documents)
    except KnowledgeError as e:
        await audit_best_effort(request.app, "knowledge.kb.embedding", "knowledge_base", kb_id, outcome="failed",
                                details={"reason": "not_applied"}, actor=_who(request) or "unknown", source="api")
        raise _err(e) from None
    return {**await _kb_view(svc, out), "report": report}


@router.delete("/{kb_id}")
async def delete_kb(kb_id: str, request: Request) -> dict[str, Any]:
    await _visible_kb(request, kb_id)
    svc = _service(request)
    docs = await svc.list_docs(kb_id)
    await audit(request, "knowledge.kb.delete", "knowledge_base", kb_id, details={
        "documents": len(docs), "chunks": sum(d.chunk_count for d in docs)})
    try:
        removed = await svc.delete_kb(kb_id)
    except KnowledgeError as e:
        raise _err(e) from None
    return {"deleted": kb_id, **removed}


# ---------------------------------------------------------------------------- documents

@router.post("/{kb_id}/documents", status_code=201)
async def upload(kb_id: str, request: Request,
                 filename: str = Query(min_length=1, max_length=255)) -> dict[str, Any]:
    kb = await _visible_kb(request, kb_id)
    svc = _service(request)
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_FILE_BYTES:
        raise await _refuse(request, "knowledge.document.upload", kb_id, "file_larger_than_20_MB", 413)
    parts: list[bytes] = []
    size = 0
    async for piece in request.stream():
        size += len(piece)
        if size > MAX_FILE_BYTES:
            raise await _refuse(request, "knowledge.document.upload", kb_id, "file_larger_than_20_MB", 413)
        parts.append(piece)
    data = b"".join(parts)
    try:
        await svc.precheck_upload(kb.id, filename, len(data))
    except KnowledgeError as e:
        await audit(request, "knowledge.document.upload", "knowledge_base", kb_id, outcome="refused",
                    details={"reason": str(e)[:120], "size": len(data)})
        raise _err(e) from None
    sha = hashlib.sha256(data).hexdigest()
    await audit(request, "knowledge.document.upload", "knowledge_base", kb_id, details={
        "filename": filename[:200], "size": len(data), "sha256": sha})
    try:
        doc = await svc.upload(kb.id, filename, data, uploaded_by=_who(request))
    except KnowledgeError as e:
        raise _err(e) from None
    await audit_best_effort(request.app, "knowledge.document.processed", "knowledge_document", doc.id,
                            outcome="ok" if doc.status != "failed" else "failed", details={
                                "kb": kb_id, "status": doc.status, "type": doc.type, "chunks": doc.chunk_count,
                                "signals": sorted({f.signal for f in doc.flags}), "sha256": doc.sha256},
                            actor=_who(request) or "unknown", source="api")
    return _doc_view(doc)


@router.get("/{kb_id}/documents/{doc_id}")
async def get_document(kb_id: str, doc_id: str, request: Request) -> dict[str, Any]:
    await _visible_kb(request, kb_id)
    try:
        return _doc_view(await _service(request).get_doc(kb_id, doc_id))
    except KnowledgeError as e:
        raise _err(e) from None


@router.delete("/{kb_id}/documents/{doc_id}")
async def delete_document(kb_id: str, doc_id: str, request: Request) -> dict[str, Any]:
    await _visible_kb(request, kb_id)
    svc = _service(request)
    try:
        doc = await svc.get_doc(kb_id, doc_id)
    except KnowledgeError as e:
        raise _err(e) from None
    await audit(request, "knowledge.document.delete", "knowledge_document", doc_id, details={
        "kb": kb_id, "sha256": doc.sha256, "chunks": doc.chunk_count})
    removed = await svc.delete_doc(kb_id, doc_id)
    return {"deleted": doc_id, "chunks_removed": removed}


@router.post("/{kb_id}/documents/{doc_id}/quarantine")
async def quarantine(kb_id: str, doc_id: str, body: QuarantineBody, request: Request) -> dict[str, Any]:
    await _visible_kb(request, kb_id)
    svc = _service(request)
    try:
        doc = await svc.get_doc(kb_id, doc_id)
    except KnowledgeError as e:
        raise _err(e) from None
    await audit(request, "knowledge.document.quarantine", "knowledge_document", doc_id, details={
        "kb": kb_id, "quarantined": body.quarantined, "signals": sorted({f.signal for f in doc.flags})})
    out = await svc.quarantine(kb_id, doc_id, body.quarantined, _who(request), body.reason)
    return _doc_view(out)


# ---------------------------------------------------------------------------- search

@router.post("/{kb_id}/search")
async def search(kb_id: str, body: SearchBody, request: Request) -> dict[str, Any]:
    kb = await _visible_kb(request, kb_id)
    try:
        res = await _service(request).search(kb.id, body.query, body.top_k)
    except KnowledgeError as e:
        raise _err(e) from None
    return {"results": res.results, "mode_used": res.mode_used, "fallback_reason": res.fallback_reason,
            # every result is UNTRUSTED with the KB's level (D7), whoever uploaded the document
            "label": {"integrity": "untrusted", "confidentiality": kb.confidentiality,
                      "sources": [f"kb:{kb.id}"] + [f"kb:{kb.id}/doc:{r['doc_id']}/chunk:{r['chunk_id']}"
                                                    for r in res.results]}}
