"""6.2 (D2, D7): the PII token vault.

A token stands for one detected PII value. Its plaintext is stored AES-256-GCM encrypted (AAD = token id) in the
``pii_tokens`` doc store (File: Standalone, Mongo: Platform), under a key derived from the master key, which is
kept outside Mongo. Token ids are HMAC-SHA256(id key, type || value)[:16 hex]: the same value always gets the same
id (so equality and dedup still work), and the id reveals nothing without the key.

Two token formats share these records:

- storage tokens ``[[pii:<type>:<id>|<hint>]]``: written into events by ``agentos.security.pii.events``, and turned back
  into values when the engine reads its own events (``detokenize_text``). They never leave the engine.
- redaction tokens ``[pii-token:<type>:<id>]``: the output of a ``redact`` node in tokenize mode. They are opaque
  to the engine. Only an admin can reveal one, through the API, and each reveal is audited (``reveal``).

Hints are shown in the UI instead of the value: the email domain, the last 4 digits of a card. Other types get
no hint.

Key resolution (``pii_vault_for``): a key set on the storage by the server (the master key), else
``AGENTOS_MASTER_KEY`` / ``AGENTOS_MASTER_KEY_FILE``, else a per-process random key. A per-process key makes the
tokens unreadable after a restart, so an interrupted run cannot be resumed. This is logged once. It only happens
when no master key is configured (tests, ad-hoc scripts). It is a documented gap.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

log = logging.getLogger(__name__)

STORAGE_TOKEN_RE = re.compile(r"\[\[pii:([a-z_]+):([0-9a-f]{16})(?:\|[^\[\]]{0,64})?\]\]")
REDACTION_TOKEN_RE = re.compile(r"\[pii-token:([a-z_]+):([0-9a-f]{16})\]")
COLLECTION = "pii_tokens"
_INT_MARK = "#int"  # a whole integer value was tokenized (detokenize returns an int)


def _hint(pii_type: str, value: str) -> str:
    if pii_type == "email" and "@" in value:
        return "*@" + value.rsplit("@", 1)[1][:48].replace("]", "").replace("[", "").replace("|", "")
    if pii_type == "card":
        return "*" + re.sub(r"\D", "", value)[-4:]
    return ""


class PiiTokenVault:
    def __init__(self, docs: Any, master_key: Any, legacy_key: Any = None) -> None:
        # 6.6a: ``master_key`` / ``legacy_key`` are bytes or key handles (DerivedKey / ScopeKey); sub-keys are derived
        # on use so a KMS-wrapped data key is resolved through its short-lived cache
        if isinstance(master_key, (bytes, bytearray)) and len(master_key) != 32:
            raise ValueError("PII token key must be 32 bytes")
        self._docs = docs
        self._mk = master_key
        # 6.5: workspace "default" only, until the migration re-encrypted its tokens: records sealed under the raw
        # master key are still READ (never written) with it.
        self._lk = legacy_key
        self._plain: dict[str, str] = {}  # token id -> plaintext (process cache)
        self._known: set[str] = set()  # token ids already stored

    def __repr__(self) -> str:  # never show cached values or keys
        return f"PiiTokenVault(cached={len(self._plain)})"

    def _sub(self, label: bytes, key: Any = None) -> bytes:
        from agentos.security.kms.manager import key_bytes

        return hmac.new(key_bytes(self._mk if key is None else key), label, hashlib.sha256).digest()

    @property
    def _enc(self) -> bytes:
        return self._sub(b"agentos/pii-token-enc/v1")

    @property
    def _legacy_enc(self) -> bytes | None:
        return self._sub(b"agentos/pii-token-enc/v1", self._lk) if self._lk is not None else None

    @property
    def _idk(self) -> bytes:
        return self._sub(b"agentos/pii-token-id/v1")

    @property
    def _hashk(self) -> bytes:
        return self._sub(b"agentos/pii-hash/v1")

    def _decrypt(self, doc: dict[str, Any], tid: str) -> str:
        """The workspace key first; on ``default`` before the migration, the legacy key. Raises if neither opens it."""
        nonce, ct = base64.b64decode(doc["nonce"]), base64.b64decode(doc["ct"])
        try:
            return AESGCM(self._enc).decrypt(nonce, ct, tid.encode()).decode()
        except Exception:
            if self._legacy_enc is None:
                raise
            return AESGCM(self._legacy_enc).decrypt(nonce, ct, tid.encode()).decode()

    def needs_reencrypt(self, doc: dict[str, Any]) -> bool:
        """Migration helper: True when ``doc`` opens only with the legacy key."""
        tid = str(doc.get("id") or "")
        try:
            AESGCM(self._enc).decrypt(base64.b64decode(doc["nonce"]), base64.b64decode(doc["ct"]), tid.encode())
            return False
        except Exception:
            return self._legacy_enc is not None

    async def reencrypt(self, doc: dict[str, Any]) -> None:
        """Migration helper: seal ``doc`` under the workspace key (same token id, so stored tokens still resolve)."""
        tid = str(doc["id"])
        value = self._decrypt(doc, tid)
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self._enc).encrypt(nonce, value.encode(), tid.encode())
        await self._docs.put({**doc, "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()})

    def token_id(self, pii_type: str, value: str) -> str:
        return hmac.new(self._idk, f"{pii_type}\x00{value}".encode(), hashlib.sha256).hexdigest()[:16]

    def keyed_hash(self, pii_type: str, value: str) -> str:
        """Deterministic, not reversible: the ``hash`` redaction mode."""
        return hmac.new(self._hashk, f"{pii_type}\x00{value}".encode(), hashlib.sha256).hexdigest()[:16]

    async def _store(self, tid: str, pii_type: str, value: str) -> None:
        self._plain[tid] = value
        if tid in self._known:
            return
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self._enc).encrypt(nonce, value.encode(), tid.encode())
        await self._docs.put({"id": tid, "type": pii_type, "nonce": base64.b64encode(nonce).decode(),
                              "ct": base64.b64encode(ct).decode(), "created_ts": time.time()})
        self._known.add(tid)

    async def _load(self, tid: str) -> str | None:
        if tid in self._plain:
            return self._plain[tid]
        doc = await self._docs.get(tid)
        if not doc:
            return None
        try:
            value = self._decrypt(doc, tid)
        except Exception:  # wrong key (e.g. a per-process key after a restart) or a tampered record
            log.warning("PII token %s could not be decrypted (key mismatch or tampered record)", tid)
            return None
        self._plain[tid] = value
        self._known.add(tid)
        return value

    async def storage_token(self, pii_type: str, value: str, as_int: bool = False) -> str:
        tid = self.token_id(pii_type, value)
        await self._store(tid, pii_type, value)
        tail = _hint(pii_type, value) + (_INT_MARK if as_int else "")
        return f"[[pii:{pii_type}:{tid}|{tail}]]" if tail else f"[[pii:{pii_type}:{tid}]]"

    async def redaction_token(self, pii_type: str, value: str) -> str:
        tid = self.token_id(pii_type, value)
        await self._store(tid, pii_type, value)
        return f"[pii-token:{pii_type}:{tid}]"

    async def detokenize_text(self, text: str) -> Any:
        """Replace storage tokens in ``text`` with their values (unknown tokens stay as they are)."""
        if "[[pii:" not in text:
            return text
        matches = list(STORAGE_TOKEN_RE.finditer(text))
        if len(matches) == 1 and matches[0].group() == text and text.endswith(_INT_MARK + "]]"):
            value = await self._load(matches[0].group(2))
            return int(value) if value is not None and value.lstrip("-").isdigit() else text
        out: list[str] = []
        pos = 0
        for m in matches:
            value = await self._load(m.group(2))
            out.append(text[pos:m.start()])
            out.append(value if value is not None else m.group())
            pos = m.end()
        out.append(text[pos:])
        return "".join(out)

    async def find_ids(self, matches: Any) -> tuple[set[str], int]:
        """Right to erasure: ids of the stored tokens whose plaintext satisfies ``matches(text) -> bool``, and how
        many records could not be decrypted (another key). Plaintexts are checked in memory only, never logged."""
        found: set[str] = set()
        unreadable = 0
        for doc in await self._docs.list():
            tid = str(doc.get("id") or "")
            try:
                value = self._decrypt(doc, tid)
            except Exception:  # another key or a tampered record: counted, not logged per record
                unreadable += 1
                continue
            if matches(value):
                found.add(tid)
        return found, unreadable

    async def forget(self, token_ids: set[str]) -> int:
        """Right to erasure: delete the stored plaintexts of ``token_ids`` and drop them from this process's cache.
        A token that is still somewhere (an old backup) can then no longer be turned back into its value."""
        deleted = 0
        for tid in token_ids:
            self._plain.pop(tid, None)
            self._known.discard(tid)
            if await self._docs.delete(tid):
                deleted += 1
        return deleted

    async def reveal(self, token: str) -> tuple[str, str] | None:
        """(type, plaintext) of a storage or redaction token: for the audited admin API only."""
        t = token.strip()
        m = STORAGE_TOKEN_RE.fullmatch(t) or REDACTION_TOKEN_RE.fullmatch(t)
        if not m:
            return None
        value = await self._load(m.group(2))
        return None if value is None else (m.group(1), value)


_process_key: bytes | None = None


def _resolve_key() -> bytes:
    global _process_key
    if os.environ.get("AGENTOS_MASTER_KEY") or os.environ.get("AGENTOS_MASTER_KEY_FILE"):
        try:
            from agentos.security.vault import MasterKey

            return MasterKey.load(create=False).key
        except Exception as exc:  # fall through to the per-process key; never print key material
            log.warning("PII tokens: master key not loadable (%s); using a per-process key", type(exc).__name__)
    if _process_key is None:
        _process_key = secrets.token_bytes(32)
        log.warning("PII tokens use a per-process key (no master key configured): tokens are not readable after a "
                    "restart, so interrupted runs with PII cannot be resumed")
    return _process_key


def pii_vault_for(storage: Any) -> PiiTokenVault:
    """One vault per storage object (cached on it). The server sets ``storage._pii_master_key`` at startup."""
    inner = getattr(storage, "unwrapped", storage)
    cached = getattr(inner, "_pii_token_vault", None)
    if isinstance(cached, PiiTokenVault):
        return cached
    key = getattr(inner, "_pii_master_key", None)
    if hasattr(key, "key") and not isinstance(key, (bytes, bytearray)):
        pass  # 6.6a: a key handle (resolved on use)
    elif not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        key = _resolve_key()
    if getattr(inner, "backend", "file") == "mongo":
        from agentos.integrations.oauth.store import _LazyMongoDocs

        docs: Any = _LazyMongoDocs(inner.runs._c.database, COLLECTION)
    else:
        from agentos.integrations.notify.store import FileDocs

        docs = FileDocs(Path(inner.location) / ".agentos" / "state" / f"{COLLECTION}.json")
    legacy = getattr(inner, "_pii_legacy_key", None)  # 6.5: set for workspace "default" only
    if isinstance(key, (bytes, bytearray)):
        key = bytes(key)
    if isinstance(legacy, (bytes, bytearray)):
        legacy = bytes(legacy)
    elif not hasattr(legacy, "key"):
        legacy = None
    vault = PiiTokenVault(docs, key, legacy)
    try:
        inner._pii_token_vault = vault
    except AttributeError:  # pragma: no cover
        pass
    return vault
