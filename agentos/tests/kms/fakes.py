"""6.6a test fakes (MOCK): stand-ins for Vault Transit (HTTP), Google Cloud KMS and Azure Key Vault clients.

They are small authenticated-encryption services with switches for "down", "revoked" and unknown keys, shaped like
the real APIs as far as the AgentOS providers use them. They are NOT the real services: GCP and Azure behaviour is
verified only against these fakes (documented in docs/evidence/6.6a.md).
"""

from __future__ import annotations

import base64
import os
from types import SimpleNamespace
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class _Resp:
    def __init__(self, status: int, body: dict) -> None:
        self.status_code = status
        self._body = body

    def json(self) -> dict:
        return self._body


class FakeTransit:
    """``http`` for VaultTransitProvider: POST /v1/<mount>/{encrypt,decrypt}/<key>, X-Vault-Token, ``vault:vN:``."""

    def __init__(self, token: str = "fake-vault-token", keys: tuple[str, ...] = ("agentos",)) -> None:
        self.token = token
        self.keys: dict[str, list[bytes]] = {k: [AESGCM.generate_key(bit_length=256)] for k in keys}
        self.down = False
        self.revoked = False
        self.calls = 0

    def rotate(self, name: str) -> None:
        self.keys[name].append(AESGCM.generate_key(bit_length=256))

    def post(self, url: str, json: Any = None, headers: Any = None, timeout: Any = None) -> _Resp:
        import httpx

        self.calls += 1
        if self.down:
            raise httpx.ConnectError("connection refused")
        if (headers or {}).get("X-Vault-Token") != self.token or self.revoked:
            return _Resp(403, {"errors": ["permission denied"]})
        op, name = url.rstrip("/").split("/")[-2:]
        if name not in self.keys:
            return _Resp(400, {"errors": ["encryption key not found"]})
        if op == "encrypt":
            ver = len(self.keys[name])
            nonce = os.urandom(12)
            ct = AESGCM(self.keys[name][-1]).encrypt(nonce, base64.b64decode(json["plaintext"]), None)
            return _Resp(200, {"data": {"ciphertext": f"vault:v{ver}:" + base64.b64encode(nonce + ct).decode()}})
        if op == "decrypt":
            try:
                _, v, b = json["ciphertext"].split(":", 2)
                key = self.keys[name][int(v[1:]) - 1]
                raw = base64.b64decode(b)
                pt = AESGCM(key).decrypt(raw[:12], raw[12:], None)
            except Exception:
                return _Resp(400, {"errors": ["cipher: message authentication failed"]})
            return _Resp(200, {"data": {"plaintext": base64.b64encode(pt).decode()}})
        return _Resp(404, {"errors": ["no handler"]})


class PermissionDenied(Exception):
    pass


class NotFound(Exception):
    pass


class InvalidArgument(Exception):
    pass


class FakeGcpKms:
    """``client`` for GcpKmsProvider: encrypt / decrypt(request={name, plaintext|ciphertext, additional_authenticated_data})."""

    def __init__(self, keys: tuple[str, ...] = ("projects/p/locations/global/keyRings/r/cryptoKeys/agentos",)) -> None:
        self.keys = {k: AESGCM.generate_key(bit_length=256) for k in keys}
        self.down = False
        self.revoked = False

    def _key(self, name: str) -> bytes:
        if self.down:
            raise ConnectionError("unavailable")
        if self.revoked:
            raise PermissionDenied("permission 'cloudkms.cryptoKeyVersions.useToEncrypt' denied")
        if name not in self.keys:
            raise NotFound("CryptoKey not found")
        return self.keys[name]

    def encrypt(self, request: dict) -> Any:
        k = self._key(request["name"])
        nonce = os.urandom(12)
        ct = AESGCM(k).encrypt(nonce, request["plaintext"], request.get("additional_authenticated_data") or None)
        return SimpleNamespace(ciphertext=nonce + ct)

    def decrypt(self, request: dict) -> Any:
        k = self._key(request["name"])
        raw = request["ciphertext"]
        try:
            pt = AESGCM(k).decrypt(raw[:12], raw[12:], request.get("additional_authenticated_data") or None)
        except Exception:
            raise InvalidArgument("Decryption failed") from None
        return SimpleNamespace(plaintext=pt)


class ResourceNotFoundError(Exception):
    pass


class ClientAuthenticationError(Exception):
    pass


class FakeAzureKeys:
    """``client_factory`` for AzureKeyVaultProvider: one RSA-2048 key per key URL, wrap/unwrap RSA-OAEP-256."""

    def __init__(self, urls: tuple[str, ...] = ("https://fake.vault.azure.net/keys/agentos/1",)) -> None:
        self.keys = {u: rsa.generate_private_key(public_exponent=65537, key_size=2048) for u in urls}
        self.down = False
        self.revoked = False

    def factory(self, key_url: str) -> Any:
        fake = self
        pad = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

        class _Client:
            def _k(self) -> Any:
                if fake.down:
                    raise ConnectionError("unavailable")
                if fake.revoked:
                    raise ClientAuthenticationError("forbidden")
                if key_url not in fake.keys:
                    raise ResourceNotFoundError("key not found")
                return fake.keys[key_url]

            def wrap_key(self, alg: Any, key: bytes) -> Any:
                return SimpleNamespace(encrypted_key=self._k().public_key().encrypt(key, pad))

            def unwrap_key(self, alg: Any, encrypted_key: bytes) -> Any:
                try:
                    return SimpleNamespace(key=self._k().decrypt(encrypted_key, pad))
                except (ResourceNotFoundError, ClientAuthenticationError, ConnectionError):
                    raise
                except Exception:
                    raise ValueError("decryption failed") from None

        return _Client()
