"""6.2 (D5): which PII types are detected and what confidentiality each one implies.

``PiiPolicy.label_for(types)`` returns a label that is *joined* into a value's existing label: integrity
``trusted`` (the join keeps the other side's integrity), confidentiality = the highest level of the types, tags =
``pii:<type>``. Because it is only ever joined, detection can never lower a label.
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from agentos.engine.flows.labels import Confidentiality, Label
from agentos.security.pii.detectors import PII_TYPES, Finding, detect

log = logging.getLogger(__name__)

PII_TAG_PREFIX = "pii:"

# Storage tokens ``[[pii:<type>:<id>|hint]]`` (agentos/security/pii/tokens.py) and redaction outputs ``[pii:<type>...]``,
# ``[pii-token:<type>:<id>]`` (agentos/security/pii/redact.py). Hints never contain ']'.
OPAQUE_RE = re.compile(r"\[\[pii:[a-z_]+:[0-9a-f]{16}(?:\|[^\[\]]{0,64})?\]\]|\[pii(?:-token)?:[a-z_]+[^\[\]]{0,80}\]")

DEFAULT_LEVELS: dict[str, str] = {
    "card": "secret", "aadhaar": "secret", "ssn": "secret", "iban": "secret", "passport": "secret",
    "email": "confidential", "phone": "confidential", "pan": "confidential", "gstin": "confidential",
    "ip": "confidential", "dob": "confidential", "address": "confidential", "name": "confidential",
}
_LEVELS = [c.value for c in Confidentiality]


def tag(pii_type: str) -> str:
    return f"{PII_TAG_PREFIX}{pii_type}"


def pii_types_of(label: Label) -> set[str]:
    return {t[len(PII_TAG_PREFIX):] for t in label.tags if t.startswith(PII_TAG_PREFIX)}


@dataclass
class PiiPolicy:
    levels: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_LEVELS))
    enabled: frozenset[str] = frozenset(t for t in PII_TYPES if t != "name")
    ner: Callable[[str], Iterable[Finding]] | None = None

    def __post_init__(self) -> None:
        for t, lvl in self.levels.items():
            # a policy may raise a type's level, never set it below 'confidential' (the brief's floor)
            if lvl not in _LEVELS or _LEVELS.index(lvl) < _LEVELS.index("confidential"):
                raise ValueError(f"PII level for {t!r} must be at least confidential")

    @classmethod
    def from_env(cls) -> PiiPolicy:
        """``AGENTOS_PII_POLICY``: JSON ``{"levels": {...}, "enabled": [...], "ner": true}`` (all optional)."""
        raw = os.environ.get("AGENTOS_PII_POLICY", "").strip()
        if not raw:
            return cls()
        cfg: dict[str, Any] = json.loads(raw)
        levels = dict(DEFAULT_LEVELS)
        levels.update(cfg.get("levels") or {})
        enabled = frozenset(cfg.get("enabled") or (t for t in PII_TYPES if t != "name"))
        ner = None
        if cfg.get("ner"):
            from agentos.security.pii.ner import load_ner

            ner = load_ner()
            enabled = enabled | {"name"}
        return cls(levels=levels, enabled=enabled, ner=ner)

    def detect(self, text: str) -> list[Finding]:
        # storage tokens and redaction outputs are not PII: blank them (same length, offsets stay valid)
        if "[pii" in text:
            text = OPAQUE_RE.sub(lambda m: " " * len(m.group()), text)
        return detect(text, types=self.enabled, ner=self.ner)

    def level_for(self, types: Iterable[str]) -> str:
        best = "internal"
        for t in types:
            lvl = self.levels.get(t, "confidential")
            if _LEVELS.index(lvl) > _LEVELS.index(best):
                best = lvl
        return best

    def label_for(self, types: Iterable[str]) -> Label | None:
        ts = set(types)
        if not ts:
            return None
        # base "public": this label's confidentiality comes from detection only (Label.base_confidentiality)
        return Label(integrity="trusted", confidentiality=self.level_for(ts), tags=frozenset(tag(t) for t in ts),
                     base_confidentiality="public")

    def types_in(self, value: Any, _depth: int = 0) -> set[str]:
        """PII types found anywhere in a JSON-like value (strings, and integers of 9+ digits)."""
        found: set[str] = set()
        if _depth > 32:
            return found
        if isinstance(value, str):
            found.update(f.type for f in self.detect(value))
        elif isinstance(value, bool):
            pass
        elif isinstance(value, int) and abs(value) >= 10**8:
            found.update(f.type for f in self.detect(str(value)))
        elif isinstance(value, dict):
            for v in value.values():
                found |= self.types_in(v, _depth + 1)
        elif isinstance(value, (list, tuple)):
            for v in value:
                found |= self.types_in(v, _depth + 1)
        return found

    def tag_label(self, label: Label, value: Any) -> Label:
        extra = self.label_for(self.types_in(value))
        return label if extra is None else label.join(extra)


_default: PiiPolicy | None = None


def default_policy() -> PiiPolicy:
    global _default
    if _default is None:
        try:
            _default = PiiPolicy.from_env()
        except Exception as exc:  # a broken policy must not disable detection: fall back to the defaults
            log.warning("AGENTOS_PII_POLICY is invalid (%s); using the default PII policy", type(exc).__name__)
            _default = PiiPolicy()
    return _default
