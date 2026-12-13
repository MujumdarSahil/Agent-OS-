"""6.5: per-workspace keys derived from the master key.

``HKDF-SHA256(ikm=master, salt=SALT, info="<purpose>:<workspace>")``. Each workspace's vault and PII token vault are
sealed under their own key, so ciphertext of one workspace fails authentication under another's key. The raw master
key encrypts no workspace data (the migration re-encrypts what ``default`` had under it).
"""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from agentos.security.workspaces.ids import validate_workspace_id

SALT = b"agentos-workspace-key-v1"
PURPOSES = ("vault", "pii")


def derive_key_bytes(master_key: bytes, workspace_id: str, purpose: str) -> bytes:
    if purpose not in PURPOSES:
        raise ValueError(f"unknown key purpose {purpose!r}")
    if not isinstance(master_key, (bytes, bytearray)) or len(master_key) < 32:
        raise ValueError("master key must be at least 32 bytes")
    info = f"{purpose}:{validate_workspace_id(workspace_id)}".encode("ascii")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=info).derive(bytes(master_key))


def derive_master_key(master, workspace_id: str, purpose: str):
    """A ``MasterKey`` (same type the Vault takes) for one workspace and purpose. 6.6a: for a key handle (a KMS-wrapped
    data key) a lazy ``DerivedKey`` that derives on each use, so the plaintext follows the handle's short-lived cache."""
    from agentos.security.vault import MasterKey

    if isinstance(master, MasterKey):
        return MasterKey(derive_key_bytes(master.key, workspace_id, purpose))
    from agentos.security.kms.manager import DerivedKey

    return DerivedKey(master, workspace_id, purpose)
