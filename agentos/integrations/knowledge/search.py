"""4.5 search indexes (design: docs/evidence/4.5.md D5): BM25 keyword index (default, no model, offline), brute-force
cosine vector index (pure Python; numpy only when importable), and the hybrid score combination."""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from typing import Optional, Sequence

from agentos.integrations.knowledge.signals import strip_invisible

K1 = 1.5
B = 0.75
HYBRID_WEIGHT = 0.5

_WORD = re.compile(r"\w+", re.UNICODE)
STOPWORDS = frozenset(
    "a an and are as at be but by for from has have i if in into is it its of on or our s so such t that the their "
    "then there these they this to was we were what when where which who will with you your".split()
)


def tokenize(text: str) -> list[str]:
    norm = unicodedata.normalize("NFKC", strip_invisible(text or "")).casefold()
    return [w for w in _WORD.findall(norm) if w not in STOPWORDS and len(w) < 64]


class BM25Index:
    """Okapi BM25 over a fixed list of documents (chunks)."""

    def __init__(self, texts: Sequence[str]) -> None:
        self.n = len(texts)
        self.tf: list[Counter[str]] = []
        self.len: list[int] = []
        df: Counter[str] = Counter()
        for t in texts:
            toks = tokenize(t)
            c = Counter(toks)
            self.tf.append(c)
            self.len.append(len(toks))
            df.update(c.keys())
        self.avgdl = (sum(self.len) / self.n) if self.n else 0.0
        self.idf = {w: math.log(1 + (self.n - f + 0.5) / (f + 0.5)) for w, f in df.items()}
        self.postings: dict[str, list[int]] = {}
        for i, c in enumerate(self.tf):
            for w in c:
                self.postings.setdefault(w, []).append(i)

    def scores(self, query: str) -> dict[int, float]:
        q = tokenize(query)
        out: dict[int, float] = {}
        if not q or not self.n:
            return out
        for w in set(q):
            idf = self.idf.get(w)
            if idf is None:
                continue
            for i in self.postings[w]:
                f = self.tf[i][w]
                denom = f + K1 * (1 - B + B * (self.len[i] / self.avgdl if self.avgdl else 0))
                out[i] = out.get(i, 0.0) + idf * (f * (K1 + 1)) / denom
        return out


def _norm(v: Sequence[float]) -> float:
    return math.sqrt(sum(x * x for x in v))


class VectorIndex:
    """Brute-force cosine similarity; fine up to ~50k chunks. Rows without a vector never match."""

    def __init__(self, vectors: Sequence[Optional[Sequence[float]]]) -> None:
        self.rows = [(i, list(v), _norm(v)) for i, v in enumerate(vectors) if v]
        self._np = None
        try:  # optional acceleration; same results as the pure-Python path
            import numpy as np  # noqa: F401

            if self.rows and len({len(r[1]) for r in self.rows}) == 1:
                mat = np.asarray([r[1] for r in self.rows], dtype=float)
                norms = np.linalg.norm(mat, axis=1)
                norms[norms == 0] = 1.0
                self._np = (np, mat / norms[:, None])
        except Exception:
            self._np = None

    def scores(self, query: Sequence[float], use_numpy: bool = True) -> dict[int, float]:
        if not self.rows or not query:
            return {}
        qn = _norm(query)
        if qn == 0:
            return {}
        if use_numpy and self._np is not None and len(query) == self._np[1].shape[1]:
            np, mat = self._np
            sims = mat @ (np.asarray(query, dtype=float) / qn)
            return {self.rows[k][0]: float(sims[k]) for k in range(len(self.rows))}
        out: dict[int, float] = {}
        for i, v, n in self.rows:
            if n == 0 or len(v) != len(query):
                continue
            out[i] = sum(a * b for a, b in zip(v, query)) / (n * qn)
        return out


def minmax(scores: dict[int, float]) -> dict[int, float]:
    if not scores:
        return {}
    lo, hi = min(scores.values()), max(scores.values())
    if hi - lo < 1e-12:
        return {k: 1.0 for k in scores}
    return {k: (v - lo) / (hi - lo) for k, v in scores.items()}


def hybrid(bm25: dict[int, float], cosine: dict[int, float], weight: float = HYBRID_WEIGHT) -> dict[int, float]:
    a, b = minmax(bm25), minmax(cosine)
    return {k: weight * a.get(k, 0.0) + (1 - weight) * b.get(k, 0.0) for k in set(a) | set(b)}


def top(scores: dict[int, float], k: int) -> list[tuple[int, float]]:
    return sorted(((i, s) for i, s in scores.items() if s > 0), key=lambda x: (-x[1], x[0]))[:k]
