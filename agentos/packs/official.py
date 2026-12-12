"""5.4: Official packs gallery loader & builder helper (built on the 5.3 pack format).

Reads source folders under ``packs/official/<id>/``, builds deterministic ``.agentpack`` v2 bytes in memory
(attaching ``signature.json`` if committed by the owner), verifies manifest hashes via ``load_pack``, and checks
signature state against ``packs/official/PUBLISHER_PUBLIC_KEY`` (when present) plus any admin-trusted keys.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Iterable, Optional

from agentos.packs.manifest import (
    MANIFEST,
    SIGNATURE,
    LoadedPack,
    build_pack_bytes,
    load_pack,
)
from agentos.packs.reader import PackReadError, check_name
from agentos.packs.signing import parse_public_key, repo_root, verify_signature

OFFICIAL_PUBLISHER = "AgentOS Official"
PUBLIC_KEY_FILENAME = "PUBLISHER_PUBLIC_KEY"


def official_packs_dir(base: Optional[str | Path] = None) -> Path:
    if base is not None:
        return Path(base)
    env = os.environ.get("AGENTOS_OFFICIAL_PACKS_DIR")
    if env:
        return Path(env)
    candidate = repo_root() / "packs" / "official"
    if candidate.is_dir():
        return candidate
    return Path.cwd() / "packs" / "official"


def official_public_key(base: Optional[str | Path] = None) -> Optional[str]:
    pub = official_packs_dir(base) / PUBLIC_KEY_FILENAME
    if not pub.is_file():
        return None
    text = pub.read_text(encoding="utf-8").strip()
    if not text:
        return None
    parse_public_key(text)  # validate format; raises ValueError if malformed
    return text


def official_pack_dirs(base: Optional[str | Path] = None) -> list[Path]:
    root = official_packs_dir(base)
    if not root.is_dir():
        return []
    return sorted(p for p in root.iterdir() if p.is_dir() and (p / MANIFEST).is_file())


def build_official_pack_bytes(pack_dir: Path) -> bytes:
    """Build deterministic .agentpack v2 bytes from ``pack_dir``, attaching ``signature.json`` if present."""
    doc = json.loads((pack_dir / MANIFEST).read_text(encoding="utf-8"))
    doc.pop("files", None)
    names: list[str] = []
    for group in ("flows", "templates", "kb_docs", "flowtests"):
        names += list(doc.get(group) or [])
    files: dict[str, bytes] = {}
    for n in names:
        check_name(n)
        p = pack_dir.joinpath(*n.split("/"))
        if p.is_symlink() or not p.is_file():
            raise PackReadError("missing_file", f"{n!r} is not a regular file in {pack_dir}")
        files[n] = p.read_bytes()
    sig: Optional[dict[str, Any]] = None
    sig_path = pack_dir / SIGNATURE
    if sig_path.is_file():
        sig = json.loads(sig_path.read_text(encoding="utf-8"))
    data = build_pack_bytes(doc, files, signature=sig)
    load_pack(data)
    return data


def _trusted_keys_with_official(
    store_keys: Iterable[dict[str, Any]] = (),
    base: Optional[str | Path] = None,
) -> list[dict[str, Any]]:
    keys = list(store_keys)
    pub = official_public_key(base)
    if pub is not None:
        keys.append({"publisher": OFFICIAL_PUBLISHER, "public_key": pub, "active": True})
    return keys


def list_official_packs(
    *,
    base: Optional[str | Path] = None,
    trusted_keys: Iterable[dict[str, Any]] = (),
    installed_versions: Optional[dict[str, str]] = None,
) -> list[dict[str, Any]]:
    keys = _trusted_keys_with_official(trusted_keys, base)
    installed = installed_versions or {}
    items: list[dict[str, Any]] = []
    for d in official_pack_dirs(base):
        data = build_official_pack_bytes(d)
        lp: LoadedPack = load_pack(data)
        sig = verify_signature(lp, keys).as_dict()
        m = lp.manifest
        items.append({
            "id": m.id,
            "name": m.name,
            "version": m.version,
            "publisher": m.publisher,
            "description": m.description,
            "license": m.license,
            "flows": list(m.flows),
            "required_secrets": [s.model_dump() for s in m.required_secrets],
            "required_connections": [c.model_dump() for c in m.required_connections],
            "signature": sig,
            "sha256": lp.sha256,
            "installed": installed.get(m.id),
        })
    return items


def get_official_pack_bytes(pack_id: str, *, base: Optional[str | Path] = None) -> bytes:
    """Return built .agentpack bytes for an official pack by exact manifest ID (safe against path traversal)."""
    for d in official_pack_dirs(base):
        doc = json.loads((d / MANIFEST).read_text(encoding="utf-8"))
        if doc.get("id") == pack_id:
            return build_official_pack_bytes(d)
    raise FileNotFoundError(f"official pack {pack_id!r} not found")
