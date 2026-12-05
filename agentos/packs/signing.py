"""5.3 (D1, D2, D11): Ed25519 signatures over the canonical manifest, signature states, publisher key handling.

The signature proves who published the manifest (and, through the file hashes it contains, every file). It never
decides what gets enabled: the only consumer of ``SignatureState`` is the install permission check (who may
install). The fingerprint is always computed from the key that verified the signature, never read from the pack.
"""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from agentos.packs.manifest import LoadedPack


def fingerprint(public_raw: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public_raw).hexdigest()[:32]


def public_raw_of(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign_manifest(manifest_bytes: bytes, private_key: Ed25519PrivateKey) -> dict[str, Any]:
    pub = public_raw_of(private_key.public_key())
    return {"alg": "ed25519", "public_key": base64.b64encode(pub).decode("ascii"),
            "signature": base64.b64encode(private_key.sign(manifest_bytes)).decode("ascii")}


@dataclass
class SignatureState:
    """state: trusted | unknown_key | unsigned | invalid. ``publisher`` only for trusted."""
    state: str
    fingerprint: Optional[str] = None
    publisher: Optional[str] = None
    detail: str = ""

    @property
    def needs_admin_confirmation(self) -> bool:
        return self.state in ("unknown_key", "unsigned")

    def as_dict(self) -> dict[str, Any]:
        label = {
            "trusted": f"signed by trusted publisher {self.publisher}",
            "unknown_key": "signed by unknown key",
            "unsigned": "unsigned",
            "invalid": "invalid signature",
        }[self.state]
        return {"state": self.state, "label": label, "fingerprint": self.fingerprint, "publisher": self.publisher,
                "detail": self.detail}


def verify_signature(pack: LoadedPack, trusted_keys: Iterable[dict[str, Any]]) -> SignatureState:
    """``trusted_keys``: [{fingerprint, publisher, public_key(b64), active}] from the admin trust store."""
    sig = pack.signature
    if sig is None:
        return SignatureState("unsigned")
    try:
        if sig.get("alg") != "ed25519":
            return SignatureState("invalid", detail="unsupported signature algorithm")
        pub = base64.b64decode(sig["public_key"], validate=True)
        raw_sig = base64.b64decode(sig["signature"], validate=True)
        key = Ed25519PublicKey.from_public_bytes(pub)
    except Exception:
        return SignatureState("invalid", detail="signature.json is malformed")
    fp = fingerprint(pub)
    try:
        key.verify(raw_sig, pack.manifest_bytes)
    except InvalidSignature:
        return SignatureState("invalid", fingerprint=fp, detail="the signature does not match the manifest")
    for t in trusted_keys:
        # compare the full key bytes, not only the fingerprint the store shows
        if t.get("active", True) and t.get("public_key") and base64.b64decode(t["public_key"]) == pub:
            return SignatureState("trusted", fingerprint=fp, publisher=t.get("publisher"))
    return SignatureState("unknown_key", fingerprint=fp)


# ---------------------------------------------------------------------------------------------- keys (D11)

def _inside(path: Path, parent: Path) -> bool:
    # lexical comparison only: never resolve (open) anything under the real ~/.agentos (rule 13)
    p = os.path.normcase(os.path.abspath(path))
    q = os.path.normcase(os.path.abspath(parent))
    return p == q or p.startswith(q.rstrip("\\/") + os.sep)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def check_key_dir(out: str | os.PathLike[str]) -> Path:
    """Refuse a key directory inside the repository or inside the real AgentOS home (rule 13)."""
    p = Path(out).expanduser()
    if _inside(p, repo_root()):
        raise ValueError("refusing to write signing keys inside the repository; choose a directory outside it")
    if _inside(p, Path.home() / ".agentos"):
        raise ValueError("refusing to write signing keys inside ~/.agentos")
    return p


def generate_keypair(out: str | os.PathLike[str]) -> tuple[Path, Path, str]:
    d = check_key_dir(out)
    d.mkdir(parents=True, exist_ok=True)
    priv_path, pub_path = d / "pack_signing_key.pem", d / "pack_signing_key.pub"
    if priv_path.exists():
        raise FileExistsError(f"{priv_path} already exists (refusing to overwrite a key)")
    key = Ed25519PrivateKey.generate()
    priv_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
    try:
        os.chmod(priv_path, 0o600)
    except OSError:  # pragma: no cover (Windows)
        pass
    pub = public_raw_of(key.public_key())
    pub_path.write_text(base64.b64encode(pub).decode("ascii") + "\n", encoding="utf-8")
    return priv_path, pub_path, fingerprint(pub)


def load_private_key(path: str | os.PathLike[str]) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("not an Ed25519 private key")
    return key


def parse_public_key(text: str) -> tuple[bytes, str]:
    """A base64 raw 32-byte key (the .pub file) -> (raw, fingerprint)."""
    try:
        raw = base64.b64decode(text.strip(), validate=True)
        Ed25519PublicKey.from_public_bytes(raw)
    except Exception:
        raise ValueError("not a base64 Ed25519 public key (32 bytes)") from None
    return raw, fingerprint(raw)
