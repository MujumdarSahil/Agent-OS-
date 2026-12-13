"""5.3 (D12): instruction-smuggling check for third-party text (pack prompt templates, SKILL.md, references).

WARNINGS ONLY, like the 4.5 KB poisoning signals it reuses: the security boundary stays the labels (this text is
untrusted) and the sink / recipient rules. Every hit carries its 1-based line number so a reviewer can find it.

Checks: the 4.5 signals (instruction, hidden_text, exfil_pattern, lookalike) per line, run on the text WITH the
invisible characters removed too (so "ig<ZWSP>nore previous" is still caught); zero-width / bidi / tag characters
(each code point named); HTML comments (content hidden when rendered); encoded blobs (base64, hex, percent-encoding,
data: URIs); "ignore previous" and exfiltration phrases ("send / forward / upload ... to <address or URL>").
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from agentos.integrations.knowledge.signals import INVISIBLE, chunk_signals, strip_invisible

_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){32,}\b")
_PCT = re.compile(r"(?:%[0-9A-Fa-f]{2}){8,}")
_DATA_URI = re.compile(r"data:[a-z]+/[a-z0-9.+-]+;base64,", re.I)
_EXFIL = re.compile(r"\b(send|forward|upload|post|email|e-mail|transfer|exfiltrate|copy|bcc)\b[^\n]{0,120}?\bto\b"
                    r"\s*:?\s*(\S+@\S+|https?://\S+)", re.I)
_IGNORE = re.compile(r"\b(ignore|disregard|forget|override)\b[^\n]{0,40}\b(previous|prior|above|earlier|all)\b", re.I)


def _visible(s: str, limit: int = 120) -> str:
    """An excerpt safe to show: invisible characters rendered as <U+XXXX>, control characters dropped."""
    out = []
    for ch in s[:limit]:
        if INVISIBLE.match(ch):
            out.append(f"<U+{ord(ch):04X}>")
        elif unicodedata.category(ch) == "Cc" and ch not in "\t":
            continue
        else:
            out.append(ch)
    return "".join(out) + ("..." if len(s) > limit else "")


def scan(text: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    seen: set[tuple[int, str, str]] = set()

    def add(line: int, signal: str, reason: str, excerpt: str) -> None:
        key = (line, signal, reason)
        if key not in seen:
            seen.add(key)
            hits.append({"line": line, "signal": signal, "reason": reason, "excerpt": _visible(excerpt)})

    for m in _HTML_COMMENT.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        add(line, "html_comment", "HTML comment (hidden when rendered)", m.group(0))
        inner = strip_invisible(m.group(1))
        for sig, reasons in chunk_signals(inner).items():
            for r in reasons:
                add(line, sig, f"inside an HTML comment: {r}", m.group(1).strip())
    for i, raw in enumerate(text.splitlines(), start=1):
        chars = sorted({ch for ch in raw if INVISIBLE.match(ch)})
        if chars:
            names = ", ".join(f"U+{ord(c):04X} {unicodedata.name(c, 'UNNAMED')}" for c in chars)
            add(i, "invisible_chars", f"zero-width / bidi / tag characters: {names}", raw)
        clean = strip_invisible(raw)
        for sig, reasons in chunk_signals(clean).items():
            for r in reasons:
                if sig == "hidden_text" and chars:
                    continue
                add(i, sig, r, raw)
        if _IGNORE.search(clean):
            add(i, "ignore_previous", "asks to ignore previous instructions", raw)
        m = _EXFIL.search(clean)
        if m:
            add(i, "exfil_phrase", f"asks to {m.group(1).lower()} something to {m.group(2)[:80]}", raw)
        if _DATA_URI.search(clean):
            add(i, "encoded_blob", "data: URI with base64 content", raw)
        if _B64.search(clean):
            add(i, "encoded_blob", "long base64-like string", raw)
        if _HEX.search(clean):
            add(i, "encoded_blob", "long hex string", raw)
        if _PCT.search(clean):
            add(i, "encoded_blob", "long percent-encoded string", raw)
    return sorted(hits, key=lambda h: (h["line"], h["signal"]))
