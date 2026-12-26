"""5.3: file operations behind `agentos pack build|sign|verify|inspect` for v2 packs (the CLI stays thin).

A v2 pack source directory holds ``manifest.json`` (schema agentpack/2, without ``files``) and the files its lists
name. ``build_from_dir`` reads exactly those files (nothing else from the directory) through the same name checks
as the reader, computes the hashes and writes an unsigned pack.
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any, Iterable, Optional

from agentos.packs.manifest import MANIFEST, SIGNATURE, build_pack_bytes, canonical_bytes, is_v1_manifest, load_pack
from agentos.packs.reader import PackReadError, check_name
from agentos.packs.signing import load_private_key, sign_manifest, verify_signature


def is_v2_source(path: str | Path) -> bool:
    m = Path(path) / MANIFEST
    if not m.is_file():
        return False
    try:
        return json.loads(m.read_text(encoding="utf-8")).get("schema") == "agentpack/2"
    except ValueError:
        return False


def zip_manifest(pack_path: str | Path) -> Optional[dict[str, Any]]:
    try:
        with zipfile.ZipFile(pack_path) as zf:
            return json.loads(zf.read(MANIFEST).decode("utf-8"))
    except (KeyError, ValueError, zipfile.BadZipFile):
        return None


def is_v2_pack(pack_path: str | Path) -> bool:
    m = zip_manifest(pack_path)
    return isinstance(m, dict) and m.get("schema") == "agentpack/2"


def build_from_dir(src: str | Path, output: str | Path) -> Path:
    root = Path(src)
    doc = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    doc.pop("files", None)
    names: list[str] = []
    for group in ("flows", "templates", "kb_docs", "flowtests"):
        names += list(doc.get(group) or [])
    files: dict[str, bytes] = {}
    for n in names:
        check_name(n)
        p = root.joinpath(*n.split("/"))
        if p.is_symlink() or not p.is_file():
            raise PackReadError("missing_file", f"{n!r} is not a regular file in {root}")
        files[n] = p.read_bytes()
    data = build_pack_bytes(doc, files)
    load_pack(data)  # same checks as an install (executables, sizes, types)
    out = Path(output)
    out.write_bytes(data)
    return out


def sign_file(pack_path: str | Path, key_path: str | Path, output: Optional[str | Path] = None) -> str:
    data = Path(pack_path).read_bytes()
    pack = load_pack(data)
    sig = sign_manifest(pack.manifest_bytes, load_private_key(key_path))
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            if info.filename == SIGNATURE:
                continue
            dst.writestr(info.filename, src.read(info.filename))
        dst.writestr(SIGNATURE, canonical_bytes(sig))
    Path(output or pack_path).write_bytes(buf.getvalue())
    from agentos.packs.signing import fingerprint
    import base64

    return fingerprint(base64.b64decode(sig["public_key"]))


def verify_file(pack_path: str | Path, trusted_pub_files: Iterable[str | Path] = ()) -> dict[str, Any]:
    pack = load_pack(Path(pack_path).read_bytes())
    keys = []
    for f in trusted_pub_files:
        keys.append({"publisher": Path(f).stem, "public_key": Path(f).read_text(encoding="utf-8").strip()})
    return verify_signature(pack, keys).as_dict()


def inspect_file(pack_path: str | Path) -> dict[str, Any]:
    raw = Path(pack_path).read_bytes()
    m = zip_manifest(pack_path)
    if is_v1_manifest(m):
        return {"format": "v1 (deprecated, read-only)", "name": m.get("name"), "version": m.get("version"),
                "author": m.get("author"), "contents": m.get("contents"),
                "warning": "v1 packs may contain Python tools that run with the agent's permissions; "
                           "rebuild it as a v2 pack (no executable files)."}
    pack = load_pack(raw)
    md = pack.manifest.model_dump(mode="json", by_alias=True)
    return {"format": "agentpack/2", "sha256": pack.sha256, "signed": pack.signature is not None,
            **{k: v for k, v in md.items() if k != "files"},
            "files": {k: v["sha256"][:16] for k, v in md["files"].items()}}
