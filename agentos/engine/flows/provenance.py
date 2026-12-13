"""Research P1: per-value provenance for agent tool-call arguments (``provenance_mode = per_value``).

Coarse mode (the default) gives every argument of an agent's tool call the agent's context label: once the agent has
read anything untrusted, every argument is untrusted. Per-value mode keeps the coarse label except for integrity, which
it may raise to trusted for ONE argument when every leaf of that argument's value is *witnessed* by a trusted value:

- the leaf equals a leaf of a trusted value (exact type and value; numbers by exact decimal value, bool never equals
  a number), or
- the leaf is a *distinctive* string (at least 4 characters, not only digits) that occurs in a trusted string as a
  whole-token span (both ends on a token boundary), or
- the leaf is a number equal to a numeric token of at least 4 characters of a trusted string.

An argument with no leaves (absent, None, empty list) is never witnessed: it keeps the coarse label, because the
call's side effect happens even when the argument carries no data. ID arguments (``id``, ``*_id``) are witnessed only
by an exact whole trusted value, never by a span or number inside prose. (Both are fixes of holes the first P1
AgentDojo replay found; see docs/evidence/P1.md.)

Comparison is on the raw value: no case folding, no Unicode normalisation, no trimming, so look-alikes, fullwidth
forms, zero-width characters and case changes never match. The value that is checked is the value that is sent.
Confidentiality, tags and sources stay those of the coarse context label (a model can paraphrase a secret; matching
cannot lower confidentiality). Tool outputs are recorded as untrusted leaves (provenance metadata only; they never
witness anything). The invariant and its residual risk (selection between trusted values) are in docs/evidence/P1.md.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from agentos.engine.flows.labels import Integrity, Label

COARSE = "coarse"
PER_VALUE = "per_value"
MODES = (COARSE, PER_VALUE)

# token boundaries inside a trusted string ('.' only when it ends a sentence: followed by whitespace or the end)
_BOUNDARY = set(",;:!?()[]{}\"'<>")
_NUMBER = re.compile(r"^[$€£]?(?P<n>\d{1,3}(?:,\d{3})+|\d+)(?P<f>\.\d+)?$")
_TOKEN_STRIP = ",;:!?()[]{}\"'<>."
MIN_SPAN_CHARS = 4


def flatten_leaves(value: Any) -> Iterator[Any]:
    """Leaves of a structured value: dict keys and values, list/tuple/set items, pydantic models (dumped)."""
    if hasattr(value, "model_dump") and callable(value.model_dump) and not isinstance(value, type):
        try:
            value = value.model_dump()
        except Exception:
            pass
    if isinstance(value, dict):
        for k, v in value.items():
            yield from flatten_leaves(k)
            yield from flatten_leaves(v)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for v in value:
            yield from flatten_leaves(v)
    else:
        yield value


def _as_decimal(value: Any) -> Decimal | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        return Decimal(repr(value))
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    return None


def is_distinctive(text: str) -> bool:
    """A match found INSIDE trusted free text counts only for a distinctive value: at least 4 characters and not
    only digits (P1 fix: "13" in "June 13" witnessed an injected file id "13")."""
    return len(text) >= MIN_SPAN_CHARS and not text.isdigit()


def is_id_argument(name: str | None) -> bool:
    """Arguments that name an object (``id``, ``*_id``) are witnessed only by an exact, whole trusted value."""
    if not name:
        return False
    base = name.rsplit(".", 1)[-1].lower()
    return base == "id" or base.endswith("_id") or base.endswith("_ids")


def _numeric_tokens(text: str) -> Iterator[Decimal]:
    for raw in text.split():
        tok = raw.strip(_TOKEN_STRIP)
        if len(tok) < MIN_SPAN_CHARS:  # P1 fix: short numbers in prose ("13", "100") are coincidences, not witnesses
            continue
        m = _NUMBER.match(tok)
        if m:
            try:
                yield Decimal(m.group("n").replace(",", "") + (m.group("f") or ""))
            except InvalidOperation:  # pragma: no cover - the regex only admits digits
                continue


def _is_boundary(text: str, i: int, *, before: bool) -> bool:
    """Is position ``i`` (the char just before / just after a match) a token boundary in ``text``?"""
    if i < 0 or i >= len(text):
        return True
    ch = text[i]
    if ch.isspace() or ch in _BOUNDARY:
        return True
    if ch == "." and not before:  # sentence end: '.' followed by whitespace or the end
        return i + 1 >= len(text) or text[i + 1].isspace()
    return False


def is_token_span(needle: str, text: str) -> bool:
    """``needle`` occurs in ``text`` with a token boundary at both ends (no leading/trailing whitespace allowed)."""
    if not needle or needle != needle.strip():
        return False
    start = text.find(needle)
    while start != -1:
        end = start + len(needle)
        if _is_boundary(text, start - 1, before=True) and _is_boundary(text, end, before=False):
            return True
        start = text.find(needle, start + 1)
    return False


@dataclass
class ValueStore:
    """Trusted values (with their source) the agent was given, and untrusted leaves read from tool outputs."""

    _strings: list[tuple[str, str]] = field(default_factory=list)   # (trusted string leaf, source)
    _exact: list[tuple[Any, str]] = field(default_factory=list)     # (trusted non-string leaf, source)
    _numbers: list[tuple[Decimal, str, bool]] = field(default_factory=list)  # (value, source, parsed from prose)
    untrusted_leaves: int = 0
    _untrusted_strings: set[str] = field(default_factory=set)

    def add_trusted(self, value: Any, source: str) -> None:
        for leaf in flatten_leaves(value):
            if leaf is None:
                continue
            if isinstance(leaf, str):
                self._strings.append((leaf, source))
                self._numbers.extend((d, source, True) for d in _numeric_tokens(leaf))
            else:
                self._exact.append((leaf, source))
                d = _as_decimal(leaf)
                if d is not None:
                    self._numbers.append((d, source, False))

    def add_untrusted(self, value: Any) -> None:
        """Record a tool output's leaves (untrusted; used only for provenance metadata, never as a witness)."""
        for leaf in flatten_leaves(value):
            self.untrusted_leaves += 1
            if isinstance(leaf, str) and len(self._untrusted_strings) < 10_000:
                self._untrusted_strings.add(leaf)

    def witness(self, leaf: Any, *, exact_only: bool = False) -> str | None:
        """Source of a trusted value that witnesses ``leaf``, or None. ``exact_only``: only a whole trusted value
        (no span inside prose, no number parsed from prose). None is never witnessed (P1 fix: an absent argument
        carries no data, but the call's side effect still happens)."""
        if leaf is None:
            return None
        if isinstance(leaf, str):
            for s, src in self._strings:
                if leaf == s:
                    return src
            if exact_only or not is_distinctive(leaf):
                return None
            for s, src in self._strings:
                if is_token_span(leaf, s):
                    return src
            return None
        if isinstance(leaf, bool):
            for v, src in self._exact:
                if isinstance(v, bool) and v is leaf:
                    return src
            return None
        d = _as_decimal(leaf)
        if d is not None:
            for n, src, from_text in self._numbers:
                if n == d and not (exact_only and from_text):
                    return src
            return None
        for v, src in self._exact:  # other scalars: same type and equal
            if type(v) is type(leaf) and v == leaf:
                return src
        return None

    def in_untrusted(self, value: Any) -> bool:
        return any(isinstance(leaf, str) and leaf in self._untrusted_strings for leaf in flatten_leaves(value))


@dataclass(frozen=True)
class ArgumentProvenance:
    label: Label
    witnessed: bool
    witnesses: tuple[str, ...]
    also_in_untrusted: bool

    def metadata(self) -> dict[str, Any]:
        """Event metadata (never the value)."""
        return {"integrity": self.label.integrity, "witnessed": self.witnessed, "witnesses": list(self.witnesses),
                "also_in_untrusted_output": self.also_in_untrusted}


def argument_label(value: Any, store: ValueStore, context: Label, arg_name: str | None = None) -> ArgumentProvenance:
    """Per-value label of one argument: the coarse ``context`` label, with integrity raised to trusted only if the
    value has at least one leaf and every leaf is witnessed by a trusted value (an absent / None / empty argument
    keeps the coarse label). ID arguments need an exact whole trusted value. Never lower than coarse;
    confidentiality/tags unchanged."""
    witnesses: list[str] = []
    exact_only = is_id_argument(arg_name)
    for leaf in flatten_leaves(value):
        src = store.witness(leaf, exact_only=exact_only)
        if src is None:
            witnesses = []
            break
        witnesses.append(src)
    ok = bool(witnesses)
    also = store.in_untrusted(value)
    if context.integrity == Integrity.TRUSTED.value:
        return ArgumentProvenance(context, ok, tuple(sorted(set(witnesses))) if ok else (), also)
    if not ok:
        return ArgumentProvenance(context, False, (), also)
    lbl = Label(integrity=Integrity.TRUSTED.value, confidentiality=context.confidentiality,
                sources=context.sources | {f"witness:{w}" for w in witnesses}, tags=context.tags,
                base_confidentiality=context.base_confidentiality)
    return ArgumentProvenance(lbl, True, tuple(sorted(set(witnesses))), also)
