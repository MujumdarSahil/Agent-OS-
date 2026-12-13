"""6.2: seeded SYNTHETIC PII corpus and the precision/recall measurement used by tests and the evidence report.

Every value is generated here: checksums are valid but no value belongs to a real person (emails use reserved
example domains, IPs are random, names come from a fixed list of placeholder names). Never add real data.

The corpus has positive documents (one gold span of one type inside a sentence) and negative business documents
with hard negatives (order numbers, SKUs, invoice ids, versions, times, hashes, UUIDs, plain dates, amounts).
"""

from __future__ import annotations

import ipaddress
import random
import string
from dataclasses import dataclass, field
from typing import Callable

from agentos.security.pii.detectors import IBAN_LENGTHS, PII_TYPES, Finding, detect, gstin_check_char, verhoeff_check_digit

FIRST = ["asha", "ravi", "meera", "john", "lena", "omar", "priya", "tom", "sara", "vikram", "nina", "arjun"]
LAST = ["sample", "example", "testwala", "placeholder", "dummy", "fakename", "mock", "synthetic"]
DOMAINS = ["example.com", "example.org", "example.net", "test.example.in"]
STREET = ["Baker", "Maple", "Oak", "Station", "Church", "Hill", "Park", "Lake", "Gandhi", "Nehru"]
SUFFIX = ["Street", "Road", "Avenue", "Lane", "Drive", "Marg"]
CITY = ["Springfield", "Pune", "Rivertown", "Bengaluru", "Lakeside"]
MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
          "November", "December"]


def _luhn_digit(partial: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(partial)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def gen_email(r: random.Random) -> str:
    return f"{r.choice(FIRST)}.{r.choice(LAST)}{r.randint(1, 999)}@{r.choice(DOMAINS)}"


def gen_phone(r: random.Random) -> str:
    mob = str(r.randint(6, 9)) + "".join(r.choice(string.digits) for _ in range(9))
    return r.choice([
        f"+91 {mob[:5]} {mob[5:]}", f"+91{mob}", f"0{mob}", f"{mob[:5]} {mob[5:]}",
        f"+1 {r.randint(201, 989)}-555-{r.randint(100, 199):04d}", f"+44 20 7946 {r.randint(0, 999):04d}",
    ])


def gen_card(r: random.Random) -> str:
    prefix, length = r.choice([("4", 16), ("51", 16), ("55", 16), ("2221", 16), ("34", 15), ("37", 15),
                               ("6011", 16), ("65", 16), ("60", 16), ("4", 19)])
    body = prefix + "".join(r.choice(string.digits) for _ in range(length - len(prefix) - 1))
    num = body + _luhn_digit(body)
    if r.random() < 0.5:
        return num
    return " ".join(num[i:i + 4] for i in range(0, len(num), 4))


def gen_iban(r: random.Random) -> str:
    cc = r.choice(["GB", "DE", "FR", "NL", "ES", "IT", "CH", "AT"])
    n = IBAN_LENGTHS[cc] - 4
    if cc in ("GB", "NL"):
        bban = "".join(r.choice(string.ascii_uppercase) for _ in range(4)) + "".join(
            r.choice(string.digits) for _ in range(n - 4))
    else:
        bban = "".join(r.choice(string.digits) for _ in range(n))
    num = int("".join(str(int(ch, 36)) for ch in bban + cc + "00"))
    iban = f"{cc}{98 - num % 97:02d}{bban}"
    return iban if r.random() < 0.5 else " ".join(iban[i:i + 4] for i in range(0, len(iban), 4))


def gen_aadhaar(r: random.Random) -> str:
    base = str(r.randint(2, 9)) + "".join(r.choice(string.digits) for _ in range(10))
    a = base + verhoeff_check_digit(base)
    return f"{a[:4]} {a[4:8]} {a[8:]}"


def gen_pan(r: random.Random) -> str:
    return ("".join(r.choice(string.ascii_uppercase) for _ in range(3)) + r.choice("ABCFGHLJPT")
            + r.choice(string.ascii_uppercase) + f"{r.randint(0, 9999):04d}" + r.choice(string.ascii_uppercase))


def gen_gstin(r: random.Random) -> str:
    first = f"{r.randint(1, 37):02d}" + gen_pan(r) + str(r.randint(1, 9)) + "Z"
    return first + gstin_check_char(first)


def gen_ssn(r: random.Random) -> str:
    area = r.choice([a for a in range(1, 900) if a != 666])
    return f"{area:03d}-{r.randint(1, 99):02d}-{r.randint(1, 9999):04d}"


def gen_passport(r: random.Random) -> str:
    return r.choice([
        r.choice("ABCDEFGHJKLMNPRSTUVWY") + str(r.randint(1, 9)) + f"{r.randint(0, 999999):06d}",
        f"{r.randint(100000000, 999999999)}",
    ])


def gen_ip(r: random.Random) -> str:
    if r.random() < 0.7:
        return ".".join(str(r.randint(1, 254)) for _ in range(4))
    return str(ipaddress.IPv6Address(r.getrandbits(128)))


def gen_dob(r: random.Random) -> str:
    y, m, d = r.randint(1950, 2005), r.randint(1, 12), r.randint(1, 28)
    return r.choice([f"{d:02d}/{m:02d}/{y}", f"{y}-{m:02d}-{d:02d}", f"{d} {MONTHS[m - 1]} {y}",
                     f"{MONTHS[m - 1]} {d}, {y}"])


def gen_address(r: random.Random) -> str:
    if r.random() < 0.6:
        return f"{r.randint(1, 999)} {r.choice(STREET)} {r.choice(SUFFIX)}, {r.choice(CITY)}"
    return f"{r.randint(110001, 855999)}"


GENERATORS: dict[str, Callable[[random.Random], str]] = {
    "email": gen_email, "phone": gen_phone, "card": gen_card, "iban": gen_iban, "aadhaar": gen_aadhaar,
    "pan": gen_pan, "gstin": gen_gstin, "ssn": gen_ssn, "passport": gen_passport, "ip": gen_ip, "dob": gen_dob,
    "address": gen_address,
}

TEMPLATES: dict[str, list[str]] = {
    "email": ["Please reply to {} by Friday.", "Customer contact: {}", "Forwarded from {} yesterday."],
    "phone": ["Call me on {} after 5pm.", "Mobile: {}", "You can reach the customer at {} today."],
    "card": ["Card number {} was charged twice.", "Payment card: {} exp 08/29", "Refund to card {} please."],
    "iban": ["Wire the deposit to IBAN {} before Monday.", "Beneficiary account {}", "Pay into {} (EUR)."],
    "aadhaar": ["Aadhaar number {} submitted for KYC.", "Attached ID: {}", "KYC doc {} verified."],
    "pan": ["PAN {} for TDS filing.", "Vendor PAN: {}", "Income tax PAN is {}."],
    "gstin": ["Supplier GSTIN {} on the invoice.", "GST registration {}", "Bill to GSTIN: {}"],
    "ssn": ["Employee SSN {} on the W-2.", "SSN: {}", "Social security number {} for payroll."],
    "passport": ["Passport no. {} expires next year.", "Traveller passport: {}", "Scan of passport {} attached."],
    "ip": ["Login came from {} at midnight.", "Blocked source address {}", "Client IP {} hit the endpoint."],
    "dob": ["DOB: {}", "Date of birth {} per the form.", "Patient was born on {}."],
    "address": ["Ship it to {} next week.", "Registered office: {}", "Deliver to Flat 12, MG Road, Pune {}"],
}

NEGATIVE_TEMPLATES = [
    "Order #{n10} shipped on {date} via BlueDart, tracking number {n10}.",
    "Invoice INV-2026-{n5} for {amt} is due in 30 days.",
    "SKU {luhn16} restocked: {small} units in warehouse B.",
    "Release v{ver} fixes the login bug; build {ver} is on staging.",
    "Standup moved to 10:30:45 on {date}; agenda: Q4 roadmap and hiring.",
    "Commit {hex40} merged; checksum {hex16} verified.",
    "Request id {uuid} returned 502 after 3 retries.",
    "Q3 revenue grew 12.5% to {amt}; churn fell to 2.1%.",
    "Meeting with the vendor on {date} to review the {small}-unit order.",
    "Ticket {n9} escalated; SLA breach in 4 hours.",
    "Reference {n12} is attached to the purchase order.",
    "Batch {n6} passed QC; lot {n6} on hold.",
    "Latency p99 was 245 ms across 1,250,000 requests last week.",
    "Please review the attached contract draft and the pricing table by Thursday.",
    "The team shipped 3 features, closed 47 tickets and onboarded 2 customers.",
]


def _neg_fill(r: random.Random, tpl: str) -> str:
    def n(k: int) -> str:
        return str(r.randint(10 ** (k - 1), 10 ** k - 1))

    body = "".join(r.choice(string.digits) for _ in range(15))
    vals = {
        "n10": n(10), "n5": n(5), "n9": n(9), "n12": n(12), "n6": n(6), "small": str(r.randint(2, 900)),
        "date": f"{r.randint(1, 28):02d}/{r.randint(1, 12):02d}/2026", "amt": f"INR {r.randint(1, 99)},{r.randint(100, 999)},000",
        "ver": ".".join(str(r.randint(0, 20)) for _ in range(4)), "hex40": "%040x" % r.getrandbits(160),
        "hex16": "%016x" % r.getrandbits(64), "uuid": "%08x-%04x-4%03x-a%03x-%012x" % (
            r.getrandbits(32), r.getrandbits(16), r.getrandbits(12), r.getrandbits(12), r.getrandbits(48)),
        "luhn16": "4" + body[:14] + _luhn_digit("4" + body[:14]),
    }
    out = tpl
    for k, v in vals.items():
        while "{" + k + "}" in out:
            out = out.replace("{" + k + "}", v, 1)
            if k in ("n10", "n6"):
                v = {"n10": n(10), "n6": n(6)}[k]
    return out


HARD_TEMPLATES: dict[str, list[str]] = {  # no context word, odd formatting, lower/upper case
    "email": ["cc {} pls", "<{}>"],
    "phone": ["ping {}", "(text) {}"],
    "card": ["{} exp 08/29 cvv on file", "pls use {}"],
    "iban": ["acct {}", "{} (old account)"],
    "aadhaar": ["id {}", "{} attached"],
    "pan": ["{} / FY26", "tax id {}"],
    "gstin": ["{} (MH)", "regn {}"],
    "ssn": ["emp {}", "{} on file"],
    "passport": ["travel doc {}", "doc {} expires 2031"],
    "ip": ["src={} dst=gw", "from {}:443"],
    "dob": ["birthday {}", "{} (DOB)"],
    "address": ["office at {}", "{}"],
}
HARD_NEGATIVE_TEMPLATES = [
    "Ref {g444} attached to the PO.",  # 12 digits in 4-4-4 groups: collides with Aadhaar ~10% of the time
    "Part {g324} is out of stock.",  # 3-2-4 groups: collides with the SSN format
    "Call volume hit {n10} minutes this quarter.",  # 10 digits after "call": collides with phone context
    "Room booked for 12/03/2026, the founder was born to lead (joke).",  # date near "born", not a DOB
    "Use port 8080 on the build box; passport photo booth is on floor 2.",
]


def _hard_fill(r: random.Random, tpl: str) -> str:
    def g(*sizes: int) -> str:
        return "-".join("".join(r.choice(string.digits) for _ in range(s)) for s in sizes)

    return tpl.replace("{g444}", g(4, 4, 4).replace("-", " ")).replace("{g324}", g(3, 2, 4)).replace(
        "{n10}", str(r.randint(10 ** 9, 10 ** 10 - 1)))


def _hard_variant(r: random.Random, t: str, value: str) -> str:
    if t == "email":
        return value.upper() if r.random() < 0.3 else value
    if t == "phone" and value.startswith("+91 "):
        return "(+91) " + value[4:].replace(" ", "-")
    if t == "card" and " " in value:
        return value.replace(" ", "-")
    if t == "iban":
        return value.lower() if r.random() < 0.3 else value
    return value


@dataclass
class Doc:
    text: str
    gold: list[tuple[str, int, int]] = field(default_factory=list)  # (type, start, end)


def build_corpus(seed: int = 62, per_type: int = 200, negatives: int = 600, tier: str = "standard") -> list[Doc]:
    """``tier="standard"``: formats with their usual context words. ``tier="hard"``: no context words, odd
    formatting and negatives built to collide with the detectors (the numbers the evidence reports separately)."""
    r = random.Random(seed if tier == "standard" else seed + 1)
    docs: list[Doc] = []
    templates = TEMPLATES if tier == "standard" else HARD_TEMPLATES
    for t, gen in GENERATORS.items():
        for i in range(per_type):
            value = gen(r)
            if tier == "hard":
                value = _hard_variant(r, t, value)
            tpl = templates[t][i % len(templates[t])]
            pre = tpl.split("{}")[0]
            docs.append(Doc(tpl.format(value), [(t, len(pre), len(pre) + len(value))]))
    for i in range(negatives):
        if tier == "standard":
            docs.append(Doc(_neg_fill(r, NEGATIVE_TEMPLATES[i % len(NEGATIVE_TEMPLATES)])))
        else:
            docs.append(Doc(_hard_fill(r, HARD_NEGATIVE_TEMPLATES[i % len(HARD_NEGATIVE_TEMPLATES)])))
    return docs


@dataclass
class TypeScore:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 1.0


def measure(docs: list[Doc], detector: Callable[[str], list[Finding]] = detect) -> dict[str, object]:
    scores = {t: TypeScore() for t in PII_TYPES if t != "name"}
    neg_docs = neg_flagged = 0
    for doc in docs:
        found = detector(doc.text)
        matched: set[int] = set()
        for f in found:
            hit = next((i for i, (gt, gs, ge) in enumerate(doc.gold)
                        if gt == f.type and f.start < ge and f.end > gs and i not in matched), None)
            if hit is None:
                scores.setdefault(f.type, TypeScore()).fp += 1
            else:
                matched.add(hit)
                scores[f.type].tp += 1
        for i, (gt, _, _) in enumerate(doc.gold):
            if i not in matched:
                scores[gt].fn += 1
        if not doc.gold:
            neg_docs += 1
            neg_flagged += bool(found)
    return {
        "per_type": {t: {"tp": s.tp, "fp": s.fp, "fn": s.fn, "precision": round(s.precision, 4),
                         "recall": round(s.recall, 4)} for t, s in scores.items()},
        "negative_docs": neg_docs,
        "negative_docs_flagged": neg_flagged,
        "business_fp_rate": round(neg_flagged / neg_docs, 4) if neg_docs else 0.0,
    }


TARGETS: dict[str, tuple[float, float]] = {
    **{t: (0.99, 0.99) for t in ("card", "iban", "aadhaar", "gstin")},
    **{t: (0.95, 0.95) for t in ("email", "ip", "pan", "ssn")},
    "phone": (0.90, 0.90),
    **{t: (0.80, 0.70) for t in ("dob", "passport", "address")},
}
BUSINESS_FP_TARGET = 0.02
