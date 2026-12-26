"""4.5 knowledge base records (design: docs/evidence/4.5.md D2)."""

from __future__ import annotations

import re
import time
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator

LEVELS = ("public", "internal", "confidential", "secret")
ADMIN_LEVELS = ("confidential", "secret")
SEARCH_MODES = ("keyword", "semantic", "hybrid")
DOC_STATUSES = ("processing", "ready", "flagged", "failed")
DOC_TYPES = ("txt", "md", "csv", "html", "pdf", "docx")
DEFAULT_MAX_DOCUMENTS = 2000
MAX_TOP_K = 20
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_FLOW_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9_-]+", "-", (name or "").strip().lower()).strip("-_")
    return s[:64]


def valid_kb_id(kb_id: Any) -> bool:
    return isinstance(kb_id, str) and bool(_ID_RE.fullmatch(kb_id))


class KnowledgeBase(BaseModel):
    id: str
    name: str
    description: str = ""
    confidentiality: str = "internal"
    allowed_flows: list[str] = Field(default_factory=list)
    created_by: Optional[str] = None
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)
    search_mode: str = "keyword"
    embedding_provider: Optional[str] = None
    max_documents: int = DEFAULT_MAX_DOCUMENTS
    revision: int = 0

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not valid_kb_id(v):
            raise ValueError("knowledge base id must be 1-64 lower-case letters, digits, '-' or '_'")
        return v

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = (v or "").strip()
        if not v or len(v) > 100:
            raise ValueError("name must be 1-100 characters")
        return v

    @field_validator("description")
    @classmethod
    def _desc(cls, v: str) -> str:
        if len(v or "") > 1000:
            raise ValueError("description must be at most 1000 characters")
        return v or ""

    @field_validator("confidentiality")
    @classmethod
    def _level(cls, v: str) -> str:
        if v not in LEVELS:
            raise ValueError(f"confidentiality must be one of {', '.join(LEVELS)}")
        return v

    @field_validator("search_mode")
    @classmethod
    def _mode(cls, v: str) -> str:
        if v not in SEARCH_MODES:
            raise ValueError(f"search_mode must be one of {', '.join(SEARCH_MODES)}")
        return v

    @field_validator("allowed_flows")
    @classmethod
    def _flows(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for f in v or []:
            if not isinstance(f, str) or not _FLOW_ID_RE.fullmatch(f):
                raise ValueError(f"invalid flow id {f!r}")
            if f not in out:
                out.append(f)
        if len(out) > 500:
            raise ValueError("at most 500 allowed flows")
        return out

    @field_validator("max_documents")
    @classmethod
    def _maxdocs(cls, v: int) -> int:
        if not 1 <= int(v) <= 100_000:
            raise ValueError("max_documents must be 1-100000")
        return int(v)


class DocFlag(BaseModel):
    signal: str          # instruction | hidden_text | exfil_pattern | lookalike
    reason: str          # AgentOS-written description (no document text)
    chunks: list[int] = Field(default_factory=list)


class KBDocument(BaseModel):
    id: str
    kb_id: str
    filename: str
    type: str
    size: int
    sha256: str
    uploaded_by: Optional[str] = None
    uploaded_at: float = Field(default_factory=time.time)
    status: str = "processing"
    chunk_count: int = 0
    pages: Optional[int] = None
    flags: list[DocFlag] = Field(default_factory=list)
    quarantined: bool = False
    quarantined_by: Optional[str] = None
    quarantined_at: Optional[float] = None
    quarantine_reason: Optional[str] = None
    error: Optional[str] = None
    embedded_with: Optional[str] = None      # embedding provider of the stored vectors (None: keyword only)
    embedding_error: Optional[str] = None    # why vectors are missing (AgentOS-written)

    @property
    def searchable(self) -> bool:
        return self.status in ("ready", "flagged") and not self.quarantined


class Chunk(BaseModel):
    id: str
    kb_id: str
    doc_id: str
    index: int
    page: Optional[int] = None
    text: str
    flags: list[str] = Field(default_factory=list)
    vector: Optional[list[float]] = None


class KBInfo(BaseModel):
    """What the static analyzer needs about a KB (no documents, no text)."""
    id: str
    confidentiality: str
    allowed_flows: list[str] = Field(default_factory=list)


def kb_info_index(kbs: list[KnowledgeBase]) -> dict[str, KBInfo]:
    return {kb.id: KBInfo(id=kb.id, confidentiality=kb.confidentiality, allowed_flows=list(kb.allowed_flows))
            for kb in kbs}
