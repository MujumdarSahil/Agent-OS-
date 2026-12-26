"""Information Flow Control (IFC) labels and Labeled value wrapper.

Every value moving between workflow nodes carries a security label:
- Integrity: 'trusted' | 'untrusted'
- Confidentiality: 'public' < 'internal' < 'confidential' < 'secret'
- Sources: frozenset of event references / source node run identifiers
- Tags (6.2): frozenset of content tags such as "pii:email". A join is the union; tags are omitted from the
  serialized form when empty, so labels without tags keep their pre-6.2 shape.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Generic, TypeVar

T = TypeVar("T")


class Integrity(str, Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Confidentiality(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    SECRET = "secret"


_CONFIDENTIALITY_ORDER: dict[str, int] = {
    Confidentiality.PUBLIC.value: 0,
    Confidentiality.INTERNAL.value: 1,
    Confidentiality.CONFIDENTIAL.value: 2,
    Confidentiality.SECRET.value: 3,
}

_ORDER_TO_CONFIDENTIALITY: dict[int, str] = {
    v: k for k, v in _CONFIDENTIALITY_ORDER.items()
}


@dataclass(frozen=True)
class Label:
    """Security label representing Information Flow Control metadata."""

    integrity: str = Integrity.UNTRUSTED.value
    confidentiality: str = Confidentiality.INTERNAL.value
    sources: frozenset[str] = field(default_factory=frozenset)
    tags: frozenset[str] = field(default_factory=frozenset)
    # 6.2 (D7): the confidentiality NOT counting PII-detection raises (None = same as confidentiality). Only a
    # redact node reads it: redaction may drop confidentiality to max(base, level of the PII types left), never
    # lower. A label built from scratch has no base, so it falls back to its full confidentiality (the safe side).
    base_confidentiality: str | None = None

    def __post_init__(self) -> None:
        if self.integrity not in (Integrity.TRUSTED.value, Integrity.UNTRUSTED.value):
            raise ValueError(f"Invalid integrity: {self.integrity!r}")
        if self.confidentiality not in _CONFIDENTIALITY_ORDER:
            raise ValueError(f"Invalid confidentiality: {self.confidentiality!r}")
        if self.base_confidentiality is not None:
            if self.base_confidentiality not in _CONFIDENTIALITY_ORDER:
                raise ValueError(f"Invalid base confidentiality: {self.base_confidentiality!r}")
            if _CONFIDENTIALITY_ORDER[self.base_confidentiality] >= _CONFIDENTIALITY_ORDER[self.confidentiality]:
                object.__setattr__(self, "base_confidentiality", None)  # normal form: no base above the level

    @property
    def base(self) -> str:
        """Confidentiality without PII-detection raises (see base_confidentiality)."""
        return self.base_confidentiality or self.confidentiality

    @classmethod
    def trusted(
        cls,
        confidentiality: str = Confidentiality.INTERNAL.value,
        sources: frozenset[str] | set[str] | None = None,
    ) -> Label:
        return cls(
            integrity=Integrity.TRUSTED.value,
            confidentiality=confidentiality,
            sources=frozenset(sources or ()),
        )

    @classmethod
    def untrusted(
        cls,
        confidentiality: str = Confidentiality.INTERNAL.value,
        sources: frozenset[str] | set[str] | None = None,
    ) -> Label:
        return cls(
            integrity=Integrity.UNTRUSTED.value,
            confidentiality=confidentiality,
            sources=frozenset(sources or ()),
        )

    def join(self, other: Label) -> Label:
        """Compute the lattice join (most restrictive labels, union of sources)."""
        new_integrity = (
            Integrity.UNTRUSTED.value
            if (self.integrity == Integrity.UNTRUSTED.value or other.integrity == Integrity.UNTRUSTED.value)
            else Integrity.TRUSTED.value
        )
        max_rank = max(
            _CONFIDENTIALITY_ORDER[self.confidentiality],
            _CONFIDENTIALITY_ORDER[other.confidentiality],
        )
        new_conf = _ORDER_TO_CONFIDENTIALITY[max_rank]
        new_sources = self.sources | other.sources
        base_rank = max(_CONFIDENTIALITY_ORDER[self.base], _CONFIDENTIALITY_ORDER[other.base])
        return Label(
            integrity=new_integrity,
            confidentiality=new_conf,
            sources=new_sources,
            tags=self.tags | other.tags,
            base_confidentiality=_ORDER_TO_CONFIDENTIALITY[base_rank],
        )

    @classmethod
    def join_all(cls, labels: list[Label], default: Label | None = None) -> Label:
        if not labels:
            return default or cls.trusted()
        result = labels[0]
        for lbl in labels[1:]:
            result = result.join(lbl)
        return result

    def to_dict(self) -> dict[str, Any]:
        """Serialize label to a dictionary suitable for JSON / event storage."""
        out: dict[str, Any] = {
            "integrity": self.integrity,
            "confidentiality": self.confidentiality,
            "sources": sorted(self.sources),
        }
        if self.tags:
            out["tags"] = sorted(self.tags)
        if self.base_confidentiality is not None:
            out["base_confidentiality"] = self.base_confidentiality
        return out

    def model_dump(self, **kwargs: Any) -> dict[str, Any]:
        """Pydantic compatibility serializer."""
        return self.to_dict()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Label:
        """Deserialize label from dictionary."""
        return cls(
            integrity=data.get("integrity", Integrity.UNTRUSTED.value),
            confidentiality=data.get("confidentiality", Confidentiality.INTERNAL.value),
            sources=frozenset(data.get("sources", ())),
            tags=frozenset(data.get("tags", ()) or ()),
            base_confidentiality=data.get("base_confidentiality"),
        )

    @classmethod
    def model_validate(cls, data: Any) -> Label:
        """Pydantic compatibility deserializer."""
        if isinstance(data, cls):
            return data
        if isinstance(data, dict):
            return cls.from_dict(data)
        raise ValueError(f"Cannot validate Label from {type(data).__name__}: {data!r}")


@dataclass(frozen=True)
class Labeled(Generic[T]):
    """Wrapper encapsulating a value and its Information Flow Control label."""

    value: T
    label: Label

    def unwrap(self) -> T:
        return self.value

    @classmethod
    def of(
        cls,
        value: T,
        integrity: str = Integrity.UNTRUSTED.value,
        confidentiality: str = Confidentiality.INTERNAL.value,
        sources: frozenset[str] | set[str] | None = None,
    ) -> Labeled[T]:
        return cls(
            value=value,
            label=Label(
                integrity=integrity,
                confidentiality=confidentiality,
                sources=frozenset(sources or ()),
            ),
        )
