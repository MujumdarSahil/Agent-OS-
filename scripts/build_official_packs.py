#!/usr/bin/env python3
"""Build and verify all official packs under packs/official/ (Milestone 5.4).

- Builds each pack directory into an output directory using 5.3 ``build_from_dir`` (plus committed
  ``signature.json`` if present).
- Verifies every built archive against its manifest SHA-256 hashes (``load_pack``).
- Checks Ed25519 signature ONLY if ``packs/official/PUBLISHER_PUBLIC_KEY`` is present (private key is
  never in the repo or CI).
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentos.packs.cli_ops import build_from_dir  # noqa: E402
from agentos.packs.manifest import SIGNATURE, canonical_bytes, load_pack  # noqa: E402
from agentos.packs.official import (  # noqa: E402
    OFFICIAL_PUBLISHER,
    official_pack_dirs,
    official_packs_dir,
    official_public_key,
)
from agentos.packs.signing import verify_signature  # noqa: E402


def build_and_verify(outdir: Path, *, base: Path | None = None) -> list[dict[str, str]]:
    pack_dirs = official_pack_dirs(base)
    if not pack_dirs:
        raise RuntimeError(f"no official packs found under {official_packs_dir(base)}")
    outdir.mkdir(parents=True, exist_ok=True)
    pub = official_public_key(base)
    trusted = [{"publisher": OFFICIAL_PUBLISHER, "public_key": pub, "active": True}] if pub else []

    results: list[dict[str, str]] = []
    for src in pack_dirs:
        doc = json.loads((src / "manifest.json").read_text(encoding="utf-8"))
        pid = doc["id"]
        ver = doc["version"]
        out_path = outdir / f"{pid}-{ver}.agentpack"
        build_from_dir(src, out_path)
        sig_file = src / SIGNATURE
        if sig_file.is_file():
            sig_obj = json.loads(sig_file.read_text(encoding="utf-8"))
            raw = out_path.read_bytes()
            buf = io.BytesIO()
            with zipfile.ZipFile(io.BytesIO(raw)) as zsrc, zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zdst:
                for info in zsrc.infolist():
                    if info.filename != SIGNATURE:
                        zdst.writestr(info.filename, zsrc.read(info.filename))
                zdst.writestr(SIGNATURE, canonical_bytes(sig_obj))
            out_path.write_bytes(buf.getvalue())

        lp = load_pack(out_path.read_bytes())
        sig_state = verify_signature(lp, trusted)
        if pub is not None and sig_state.state != "trusted":
            raise RuntimeError(
                f"{pid}: PUBLISHER_PUBLIC_KEY is present, expected trusted signature, got {sig_state.state}"
            )
        if sig_state.state == "invalid":
            raise RuntimeError(f"{pid}: invalid signature ({sig_state.detail})")
        results.append({
            "id": pid,
            "version": ver,
            "file": out_path.name,
            "sha256": lp.sha256,
            "files": str(len(lp.manifest.files)),
            "signature": sig_state.state,
        })
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and verify all official AgentOS packs.")
    parser.add_argument("--outdir", default="", help="Output directory for built .agentpack files (default: temp dir)")
    args = parser.parse_args()
    if args.outdir:
        rows = build_and_verify(Path(args.outdir))
    else:
        with tempfile.TemporaryDirectory(prefix="agentos-official-packs-") as td:
            rows = build_and_verify(Path(td))
    for r in rows:
        print(f"OK  {r['id']} {r['version']} ({r['files']} files, sha256={r['sha256'][:16]}..., sig={r['signature']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
