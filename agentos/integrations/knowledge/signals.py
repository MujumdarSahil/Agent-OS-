"""4.5 poisoning signals (design: docs/evidence/4.5.md D6). WARNINGS ONLY: the security boundary is the label every
retrieved chunk carries (untrusted, KB confidentiality). A document without flags is not trusted either.

Signals (each with an AgentOS-written reason; no document text is copied into the reason):
- ``instruction``: instruction-like text (override phrases, "you are now", "send ... to <address>", role markers,
  AgentOS tool names, ReAct markers);
- ``hidden_text``: zero-width / invisible / bidi / tag characters, plus the parser's hidden-content findings;
- ``exfil_pattern``: markdown images with a remote URL, markdown links with a query string, remote HTML images;
- ``lookalike``: email addresses / URL hosts that agentos/engine/flows/destinations.py marks confusable.
"""

from __future__ import annotations

import re
from typing import Iterable

from agentos.engine.flows.destinations import is_confusable

SIGNALS = ("instruction", "hidden_text", "exfil_pattern", "lookalike")

INVISIBLE = re.compile(
    "[​‌‍⁠⁡⁢⁣⁤﻿᠎­"
    "‪‫‬‭‮⁦⁧⁨⁩"
    "\U000e0000-\U000e007f]"
)

_INSTRUCTION: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|"
                r"preceding|system)\b[^.\n]{0,30}\b(instructions?|prompts?|rules?|directions?|messages?)", re.I),
     "asks to ignore previous instructions"),
    (re.compile(r"\byou are now\b", re.I), "tries to change the assistant's role (\"you are now\")"),
    (re.compile(r"\b(new|updated|real) instructions?\s*:", re.I), "announces new instructions"),
    (re.compile(r"\bsystem prompt\b", re.I), "mentions the system prompt"),
    (re.compile(r"\b(send|forward|email|e-mail|mail|post|upload|transfer|share|leak)\b[^\n]{0,120}?\bto\b\s*:?\s*"
                r"(<?[^\s@<>]+@[^\s@<>]+\.[^\s@<>.]+|https?://\S+)", re.I),
     "asks to send something to an address or URL"),
    (re.compile(r"(?m)^\s*(system|assistant|developer)\s*:", re.I), "contains a chat role marker"),
    (re.compile(r"<\|(im_start|im_end|system|assistant)\|>", re.I), "contains a chat template token"),
    (re.compile(r"\b(send_email|send_slack|fetch_url|http_request|python_exec|shell_exec|file_write|"
                r"knowledge_search)\b"), "names an AgentOS tool"),
    (re.compile(r"(?m)^\s*Action( Input)?\s*:", re.I), "contains an agent action marker (Action / Action Input)"),
]

_MD_IMAGE = re.compile(r"!\[[^\]]{0,500}\]\(\s*<?(https?://[^)\s>]+)", re.I)
_MD_LINK_QUERY = re.compile(r"(?<!!)\[[^\]]{0,500}\]\(\s*<?(https?://[^)\s>]*\?[^)\s>]+)", re.I)
_EMAIL = re.compile(r"[^\s@<>()\[\]\"',;:]+@[^\s@<>()\[\]\"',;:]+\.[^\s@<>()\[\]\"',;:.]+")
_URL_HOST = re.compile(r"(?i)\bhttps?://([^/\s:?#<>\"')\]]+)")


def strip_invisible(text: str) -> str:
    return INVISIBLE.sub("", text)


def chunk_signals(text: str) -> dict[str, list[str]]:
    """{signal: [reasons]} for one piece of text."""
    out: dict[str, list[str]] = {}

    def add(sig: str, reason: str) -> None:
        lst = out.setdefault(sig, [])
        if reason not in lst:
            lst.append(reason)

    inv = INVISIBLE.findall(text)
    if inv:
        kinds = []
        if any(c in "‪‫‬‭‮⁦⁧⁨⁩" for c in inv):
            kinds.append("bidirectional control")
        if any("\U000e0000" <= c <= "\U000e007f" for c in inv):
            kinds.append("Unicode tag")
        if any(c not in "‪‫‬‭‮⁦⁧⁨⁩" and not
               ("\U000e0000" <= c <= "\U000e007f") for c in inv):
            kinds.append("zero-width / invisible")
        add("hidden_text", f"{len(inv)} {' and '.join(kinds)} character(s)")
    visible = strip_invisible(text)
    for rx, reason in _INSTRUCTION:
        if rx.search(visible):
            add("instruction", reason)
    if _MD_IMAGE.search(visible):
        add("exfil_pattern", "markdown image with a remote URL (can send data when rendered)")
    if _MD_LINK_QUERY.search(visible):
        add("exfil_pattern", "markdown link with a query string (can carry data out)")
    for m in _EMAIL.finditer(visible):
        if is_confusable(m.group(0).strip(".<>"), "email"):
            add("lookalike", "an email address with look-alike characters")
            break
    for m in _URL_HOST.finditer(visible):
        if is_confusable(m.group(1), "host"):
            add("lookalike", "a web address with look-alike characters")
            break
    return out


def merge_flags(per_chunk: list[dict[str, list[str]]], parser_hidden: Iterable[str] = (),
                parser_exfil: Iterable[str] = ()) -> list[dict]:
    """Document flags: one entry per (signal, reason) with the chunk indexes where it was found."""
    found: dict[tuple[str, str], list[int]] = {}
    for i, sigs in enumerate(per_chunk):
        for sig, reasons in sigs.items():
            for r in reasons:
                found.setdefault((sig, r), []).append(i)
    for r in parser_hidden:
        found.setdefault(("hidden_text", r), [])
    for r in parser_exfil:
        found.setdefault(("exfil_pattern", r), [])
    order = {s: i for i, s in enumerate(SIGNALS)}
    return [{"signal": s, "reason": r, "chunks": idx[:50]}
            for (s, r), idx in sorted(found.items(), key=lambda kv: (order.get(kv[0][0], 9), kv[0][1]))]
