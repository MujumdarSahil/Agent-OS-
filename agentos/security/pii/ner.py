"""6.2 (D3): optional local name detection with spaCy (extra ``pii-ner``; off by default; never a cloud API).

Install: ``pip install "agentos-secure[pii-ner]"`` then ``python -m spacy download en_core_web_sm``. Enable with
``AGENTOS_PII_POLICY='{"ner": true}'``. When spaCy or the model is missing, ``load_ner`` raises ``NerUnavailable``
and the caller keeps the deterministic detectors only.
"""

from __future__ import annotations

from typing import Callable, Iterable

from agentos.security.pii.detectors import Finding

DEFAULT_MODEL = "en_core_web_sm"


class NerUnavailable(RuntimeError):
    pass


def load_ner(model: str = DEFAULT_MODEL) -> Callable[[str], Iterable[Finding]]:
    try:
        import spacy  # type: ignore[import-not-found]
    except ImportError as exc:
        raise NerUnavailable("spaCy is not installed (extra 'pii-ner')") from exc
    try:
        nlp = spacy.load(model, disable=["parser", "lemmatizer", "textcat"])
    except OSError as exc:
        raise NerUnavailable(f"spaCy model {model!r} is not installed") from exc

    def _names(text: str) -> Iterable[Finding]:
        for ent in nlp(text).ents:
            if ent.label_ == "PERSON" and len(ent.text.strip()) > 2:
                yield Finding("name", ent.start_char, ent.end_char, ent.text)

    return _names
