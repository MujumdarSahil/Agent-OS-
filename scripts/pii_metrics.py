"""6.2: print per-type precision/recall of the PII detectors on the seeded SYNTHETIC corpus (both tiers).

Usage: python scripts/pii_metrics.py   (no network, no model; deterministic output)
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agentos.security.pii.corpus import BUSINESS_FP_TARGET, TARGETS, build_corpus, measure  # noqa: E402


def main() -> int:
    failed = False
    for tier in ("standard", "hard"):
        docs = build_corpus(tier=tier)
        m = measure(docs)
        print(f"== tier {tier}: {len(docs)} documents ({m['negative_docs']} negative)")
        print(f"{'type':10} {'tp':>5} {'fp':>5} {'fn':>5} {'precision':>10} {'recall':>8}  target(P/R)  status")
        for t, s in m["per_type"].items():
            p_min, r_min = TARGETS.get(t, (0.0, 0.0))
            ok = s["precision"] >= p_min and s["recall"] >= r_min
            status = ("ok" if ok else "BELOW") if tier == "standard" else "reported"
            failed |= tier == "standard" and not ok
            print(f"{t:10} {s['tp']:5} {s['fp']:5} {s['fn']:5} {s['precision']:10.4f} {s['recall']:8.4f}"
                  f"  {p_min:.2f}/{r_min:.2f}    {status}")
        fp_ok = m["business_fp_rate"] <= BUSINESS_FP_TARGET
        failed |= tier == "standard" and not fp_ok
        print(f"negative documents flagged: {m['negative_docs_flagged']}/{m['negative_docs']} = "
              f"{m['business_fp_rate']:.4f} (target <= {BUSINESS_FP_TARGET} on the standard tier)")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
