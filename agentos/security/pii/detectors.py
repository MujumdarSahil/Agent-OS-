"""6.2 (D4): deterministic, local PII detectors (regex + checksum or context; no network, no model).

Every detector returns ``Finding`` objects with character offsets into the scanned text. ``Finding.__repr__``
never shows the matched value, so a finding that ends up in a log or an exception message does not leak it.

Checksums: card (Luhn), IBAN (ISO 7064 mod 97), Aadhaar (Verhoeff), GSTIN (mod-36 check character).
Context-gated types (only reported near a context word): passport, dob, bare 10-digit Indian mobile numbers,
bare 12-digit Aadhaar numbers, unformatted 9-digit SSNs, and Indian PIN-code addresses.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Callable, Iterable

PII_TYPES: tuple[str, ...] = (
    "email", "phone", "card", "iban", "aadhaar", "pan", "gstin", "ssn", "passport", "ip", "dob", "address", "name",
)


@dataclass(frozen=True)
class Finding:
    type: str
    start: int
    end: int
    value: str

    def __repr__(self) -> str:  # never print the matched value
        return f"Finding(type={self.type!r}, start={self.start}, end={self.end})"

    __str__ = __repr__


# ------------------------------------------------------------------------------------------------ checksums


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_VH_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VH_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VH_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VH_D[c][_VH_P[i % 8][ord(ch) - 48]]
    return c == 0


def verhoeff_check_digit(digits: str) -> str:
    """The digit to append to ``digits`` so the result passes Verhoeff (used by the synthetic corpus)."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VH_D[c][_VH_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_VH_INV[c])


IBAN_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AT": 20, "BE": 16, "BG": 22, "BH": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18,
    "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IS": 26,
    "IT": 27, "KW": 30, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28,
    "PT": 25, "QA": 29, "RO": 24, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "TR": 26,
}


def iban_ok(compact: str) -> bool:
    if len(compact) != IBAN_LENGTHS.get(compact[:2], -1) or not compact.isalnum():
        return False
    rearranged = compact[4:] + compact[:4]
    num = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(num) % 97 == 1


_GST_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_check_char(first14: str) -> str:
    total = 0
    for i, ch in enumerate(first14):
        prod = _GST_CHARS.index(ch) * (1 if i % 2 == 0 else 2)
        total += prod // 36 + prod % 36
    return _GST_CHARS[(36 - total % 36) % 36]


def gstin_ok(value: str) -> bool:
    state_ok = 1 <= int(value[:2]) <= 38 or value[:2] == "97"
    return state_ok and value[14] == gstin_check_char(value[:14])


# ------------------------------------------------------------------------------------------------ helpers


def _near(text: str, start: int, end: int, words: re.Pattern[str], before: int = 40) -> bool:
    return bool(words.search(text[max(0, start - before):start]))


_NEG_NUMBER_CTX = re.compile(r"(?i)(?:\bsku|\border|\binvoice|\binv\b|\btracking|\bimei|\bref(?:erence)?|\bticket|"
                             r"\bpo\b|\bawb|\bserial|\bbatch|\blot\b|\bid\b|#)\W{0,6}(?:no\.?|number|num|id)?\W{0,4}$")


def _neg_number_context(text: str, start: int) -> bool:
    return bool(_NEG_NUMBER_CTX.search(text[max(0, start - 24):start]))


# ------------------------------------------------------------------------------------------------ detectors

_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
                    r"[A-Za-z]{2,24}(?![\w-])")


def _email(text: str) -> Iterable[Finding]:
    for m in _EMAIL.finditer(text):
        # RFC 2606 ".invalid" can never be a mailbox (AgentOS Message-IDs are <hash@agentos.invalid>)
        if m.group().lower().rstrip(".").endswith(".invalid"):
            continue
        yield Finding("email", m.start(), m.end(), m.group())


_PHONE_E164 = re.compile(r"(?<![\w+])\+[1-9](?:[ .-]?\(?\d\)?){7,14}(?!\d)")
_PHONE_IN = re.compile(r"(?<![\w+])(?:0|91[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\d)")
_PHONE_IN_SPLIT = re.compile(r"(?:0|91[ -]?)?[6-9]\d{4}[ -]\d{5}")
_PHONE_CTX = re.compile(r"(?i)\b(?:phone|mobile|mob|cell|call|tel|telephone|contact|whatsapp|sms|ph)\b")


def _phone(text: str) -> Iterable[Finding]:
    for m in _PHONE_E164.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 8 <= len(digits) <= 15:
            yield Finding("phone", m.start(), m.end(), m.group())
    for m in _PHONE_IN.finditer(text):
        raw = m.group()
        if _neg_number_context(text, m.start()):
            continue
        prefixed = raw.startswith(("0", "91")) and len(re.sub(r"\D", "", raw)) > 10
        split = bool(_PHONE_IN_SPLIT.fullmatch(raw))
        if prefixed or split or _near(text, m.start(), m.end(), _PHONE_CTX, before=30):
            yield Finding("phone", m.start(), m.end(), raw)


_CARD = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")
_IIN = re.compile(r"^(?:4|5[1-5]|2(?:2[2-9]|[3-6]\d|7[01]|720)|3[47]|6011|64[4-9]|65|35|3(?:0[0-5]|[68])|62|60|81|82|508)")


def _card(text: str) -> Iterable[Finding]:
    for m in _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if not (13 <= len(digits) <= 19) or not _IIN.match(digits) or not luhn_ok(digits):
            continue
        if _neg_number_context(text, m.start()):
            continue
        yield Finding("card", m.start(), m.end(), m.group())


_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ ]?[A-Za-z0-9]){11,30}(?![A-Za-z0-9])")


def _iban(text: str) -> Iterable[Finding]:
    for m in _IBAN.finditer(text):
        raw = m.group()
        compact = raw.replace(" ", "").upper()  # any case; the mod-97 check decides
        want = IBAN_LENGTHS.get(compact[:2])
        if want is None:
            continue
        if len(compact) > want:  # a greedy match may run into the next token; trim to the country's length
            keep: list[str] = []
            n = 0
            for ch in raw:
                if n == want:
                    break
                keep.append(ch)
                n += ch != " "
            raw = "".join(keep).rstrip()
            compact = raw.replace(" ", "").upper()
        if iban_ok(compact):
            yield Finding("iban", m.start(), m.start() + len(raw), raw)


_AADHAAR = re.compile(r"(?<![\d-])[2-9]\d{3}([ -]?)\d{4}\1\d{4}(?![\d-])")
_AADHAAR_CTX = re.compile(r"(?i)\b(?:aadhaa?r|uidai|uid)\b")


def _aadhaar(text: str) -> Iterable[Finding]:
    for m in _AADHAAR.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if not verhoeff_ok(digits):
            continue
        if m.group(1):
            yield Finding("aadhaar", m.start(), m.end(), m.group())
        elif _near(text, m.start(), m.end(), _AADHAAR_CTX, before=40) and not _neg_number_context(text, m.start()):
            yield Finding("aadhaar", m.start(), m.end(), m.group())


_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z](?![A-Za-z0-9])")


def _pan(text: str) -> Iterable[Finding]:
    for m in _PAN.finditer(text):
        yield Finding("pan", m.start(), m.end(), m.group())


_GSTIN = re.compile(r"(?<![A-Za-z0-9])\d{2}[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z][1-9A-Z]Z[0-9A-Z](?![A-Za-z0-9])")


def _gstin(text: str) -> Iterable[Finding]:
    for m in _GSTIN.finditer(text):
        if gstin_ok(m.group()):
            yield Finding("gstin", m.start(), m.end(), m.group())


_SSN = re.compile(r"(?<![\d-])(?!000|666|9\d\d)\d{3}([- ])(?!00)\d{2}\1(?!0000)\d{4}(?![\d-])")
_SSN_BARE = re.compile(r"(?<![\d-])(?!000|666|9\d\d)\d{3}(?!00)\d{2}(?!0000)\d{4}(?![\d-])")
_SSN_CTX = re.compile(r"(?i)\b(?:ssn|social security)\b")


def _ssn(text: str) -> Iterable[Finding]:
    for m in _SSN.finditer(text):
        if m.group(1) == " " and not _near(text, m.start(), m.end(), _SSN_CTX, before=30):
            continue  # space-separated 3-2-4 digit groups only count near "SSN"
        yield Finding("ssn", m.start(), m.end(), m.group())
    for m in _SSN_BARE.finditer(text):
        if _near(text, m.start(), m.end(), _SSN_CTX, before=30):
            yield Finding("ssn", m.start(), m.end(), m.group())


_PASSPORT = re.compile(r"(?<![A-Za-z0-9])(?:[A-PR-WY][1-9]\d{6}|\d{9}|[A-Z]{2}\d{7})(?![A-Za-z0-9])")
_PASSPORT_CTX = re.compile(r"(?i)\bpassport\b")


def _passport(text: str) -> Iterable[Finding]:
    for m in _PASSPORT.finditer(text):
        if _near(text, m.start(), m.end(), _PASSPORT_CTX, before=40):
            yield Finding("passport", m.start(), m.end(), m.group())


_IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])(?=[0-9A-Fa-f:]*[0-9A-Fa-f])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_VERSION_CTX = re.compile(r"(?i)(?:\bv|\bversion\s*|\bver\.?\s*|\brelease\s*|\bbuild\s*)$")


def _not_personal(raw: str) -> bool:
    """Loopback, unspecified and link-local addresses (127.0.0.0/8, ::1, 0.0.0.0, ::, 169.254.0.0/16 such as the
    cloud metadata address, fe80::/10) identify no one."""
    try:
        a = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return a.is_loopback or a.is_unspecified or a.is_link_local


def _ip(text: str) -> Iterable[Finding]:
    for m in _IPV4.finditer(text):
        if _VERSION_CTX.search(text[max(0, m.start() - 10):m.start()]) or _not_personal(m.group()):
            continue
        yield Finding("ip", m.start(), m.end(), m.group())
    for m in _IPV6.finditer(text):
        raw = m.group()
        if raw.count(":") < 2 or len(raw) < 3:
            continue
        try:
            ipaddress.IPv6Address(raw)
        except ValueError:
            continue
        if _not_personal(raw):
            continue
        yield Finding("ip", m.start(), m.end(), raw)


_MONTHS = (r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|"
           r"Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)")
_DATE = re.compile(
    r"(?<!\d)(?:(?:0?[1-9]|[12]\d|3[01])[/.-](?:0?[1-9]|1[0-2])[/.-](?:19|20)\d\d"
    r"|(?:19|20)\d\d-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"|(?:0?[1-9]|[12]\d|3[01])(?:st|nd|rd|th)?\s+" + _MONTHS + r",?\s+(?:19|20)\d\d"
    r"|" + _MONTHS + r"\s+(?:0?[1-9]|[12]\d|3[01])(?:st|nd|rd|th)?,?\s+(?:19|20)\d\d)(?!\d)"
)
_DOB_CTX = re.compile(r"(?i)(?:\bd\.?o\.?b\b|date of birth|\bborn\b|\bbirth ?date\b|\bbirthday\b)")


def _dob(text: str) -> Iterable[Finding]:
    for m in _DATE.finditer(text):
        if _near(text, m.start(), m.end(), _DOB_CTX, before=30):
            yield Finding("dob", m.start(), m.end(), m.group())


_STREET = re.compile(
    r"(?<![\w-])\d{1,5}[A-Za-z]?,?\s+(?:[A-Z][a-z]+\.?\s+){1,4}"
    r"(?:Street|St|Road|Rd|Avenue|Ave|Lane|Ln|Boulevard|Blvd|Drive|Dr|Marg|Nagar|Way|Court|Ct|Place|Pl|Terrace|"
    r"Crescent|Highway|Hwy)\b\.?(?:,\s*[A-Z][a-z]+(?:\s[A-Z][a-z]+)?)?"
)
_PIN = re.compile(r"(?<![\d-])[1-9]\d{2}\s?\d{3}(?![\d-])")
_ADDR_CTX = re.compile(r"(?i)\b(?:road|nagar|colony|sector|flat|floor|pin(?:code)?|district|near|street|lane|marg|"
                       r"apartment|apt|society|layout|block|address)\b")


def _address(text: str) -> Iterable[Finding]:
    for m in _STREET.finditer(text):
        yield Finding("address", m.start(), m.end(), m.group())
    for m in _PIN.finditer(text):
        if _near(text, m.start(), m.end(), _ADDR_CTX, before=50) and not _neg_number_context(text, m.start()):
            yield Finding("address", m.start(), m.end(), m.group())


DETECTORS: dict[str, Callable[[str], Iterable[Finding]]] = {
    "email": _email, "phone": _phone, "card": _card, "iban": _iban, "aadhaar": _aadhaar, "pan": _pan,
    "gstin": _gstin, "ssn": _ssn, "passport": _passport, "ip": _ip, "dob": _dob, "address": _address,
}

# Overlap resolution: the longer span wins; on equal length, the earlier type in this order.
_PRIORITY = {t: i for i, t in enumerate(
    ("gstin", "iban", "card", "aadhaar", "email", "passport", "ssn", "dob", "pan", "phone", "ip", "address", "name"))}

MAX_SCAN_CHARS = 1_000_000  # longer strings are scanned in their first MAX_SCAN_CHARS characters (documented gap)


_INVISIBLE = re.compile("[­​‌‍⁠﻿]")


def detect(text: str, types: Iterable[str] | None = None, ner: Callable[[str], Iterable[Finding]] | None = None
           ) -> list[Finding]:
    """All non-overlapping findings in ``text``, sorted by offset.

    Invisible characters (zero-width space/joiners, soft hyphen, BOM) are removed before matching, so they cannot
    split a value to hide it; the returned offsets and values refer to the ORIGINAL text (the span includes them).
    """
    if not text or not isinstance(text, str):
        return []
    text = text[:MAX_SCAN_CHARS]
    if _INVISIBLE.search(text):
        keep = [i for i, ch in enumerate(text) if not _INVISIBLE.match(ch)]
        clean = "".join(text[i] for i in keep)
        mapped = []
        for f in _detect_clean(clean, types, ner):
            start, end = keep[f.start], keep[f.end - 1] + 1
            mapped.append(Finding(f.type, start, end, text[start:end]))
        return mapped
    return _detect_clean(text, types, ner)


def _detect_clean(text: str, types: Iterable[str] | None, ner: Callable[[str], Iterable[Finding]] | None
                  ) -> list[Finding]:
    wanted = set(types) if types is not None else set(PII_TYPES)
    found: list[Finding] = []
    for t, fn in DETECTORS.items():
        if t in wanted:
            found.extend(fn(text))
    if ner is not None and "name" in wanted:
        found.extend(ner(text))
    found.sort(key=lambda f: (-(f.end - f.start), _PRIORITY.get(f.type, 99), f.start))
    taken: list[Finding] = []
    for f in found:
        if all(f.end <= g.start or f.start >= g.end for g in taken):
            taken.append(f)
    taken.sort(key=lambda f: f.start)
    return taken
