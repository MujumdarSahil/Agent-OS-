"""6.6a: key providers that wrap and unwrap AgentOS data keys (DKs) with an external key (KEK).

Every provider encrypts the same payload: ``MAGIC || SHA-256("agentos-dk-v1:<scope>") || dk``. The KEK's own
authenticated encryption protects the payload, so a wrapped DK copied to another scope decrypts to a payload naming
the wrong scope and is refused (``scope_mismatch``). AWS and GCP additionally pass the scope as encryption context /
additional authenticated data.

Errors never carry provider messages, plaintext, ciphertext or credentials: only provider name, key id and a short
code (``unreachable``, ``access_denied``, ``disabled``, ``not_found``, ``invalid_ciphertext``, ``scope_mismatch``,
``not_installed``, ``misconfigured``).

Verification status (CLAUDE.md rule 4):
- ``local``: unit tested.
- ``aws``: tested against moto (an AWS KMS emulator), not against real AWS.
- ``vault``: tested against the Vault dev server in Docker when available, otherwise a fake Transit API.
- ``gcp`` and ``azure``: tested against FAKE clients only; NOT verified against the real services.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"AOSDK1"
DK_BYTES = 32
NONCE = 12
PROVIDERS = ("local", "aws", "gcp", "azure", "vault")


class KeyUnavailableError(RuntimeError):
    """A data key could not be obtained (KMS down, permission revoked, wrong key id, damaged wrap). Fail closed."""

    def __init__(self, provider: str, key_id: str, code: str, scope: Optional[str] = None) -> None:
        self.provider, self.key_id, self.code, self.scope = provider, key_id, code, scope
        where = f" for scope {scope!r}" if scope else ""
        super().__init__(f"Key manager unavailable ({provider} key {key_id!r}{where}): {code}")


def scope_tag(scope: str) -> bytes:
    return hashlib.sha256(b"agentos-dk-v1:" + scope.encode("utf-8")).digest()


def pack(dk: bytes, scope: str) -> bytes:
    if len(dk) != DK_BYTES:
        raise ValueError("data key must be 32 bytes")
    return MAGIC + scope_tag(scope) + bytes(dk)


def unpack(payload: bytes, scope: str, provider: str, key_id: str) -> bytes:
    if len(payload) != len(MAGIC) + 32 + DK_BYTES or not payload.startswith(MAGIC):
        raise KeyUnavailableError(provider, key_id, "invalid_ciphertext", scope)
    if not hmac.compare_digest(payload[len(MAGIC):len(MAGIC) + 32], scope_tag(scope)):
        raise KeyUnavailableError(provider, key_id, "scope_mismatch", scope)
    return payload[len(MAGIC) + 32:]


class KeyProvider:
    """``wrap(dk, scope) -> blob`` with the configured key; ``unwrap(blob, scope, key_id)`` with the key that wrapped
    it (recorded in the keyring version, so older versions keep working after a key-id change)."""

    name = "base"

    def __init__(self, key_id: str) -> None:
        if not key_id:
            raise KeyUnavailableError(self.name, "", "misconfigured")
        self.key_id = key_id

    def wrap(self, dk: bytes, scope: str) -> bytes:
        return self._encrypt(pack(dk, scope), scope)

    def unwrap(self, blob: bytes, scope: str, key_id: Optional[str] = None) -> bytes:
        kid = key_id or self.key_id
        return unpack(self._decrypt(blob, scope, kid), scope, self.name, kid)

    def describe(self) -> dict[str, str]:
        return {"provider": self.name, "key_id": self.key_id}

    def health(self) -> None:
        """Round-trip a throwaway key; raises KeyUnavailableError."""
        probe = os.urandom(DK_BYTES)
        if not hmac.compare_digest(self.unwrap(self.wrap(probe, "_health"), "_health"), probe):
            raise KeyUnavailableError(self.name, self.key_id, "invalid_ciphertext")

    def _err(self, code: str, scope: Optional[str] = None, key_id: Optional[str] = None) -> KeyUnavailableError:
        return KeyUnavailableError(self.name, key_id or self.key_id, code, scope)

    def _encrypt(self, payload: bytes, scope: str) -> bytes:  # pragma: no cover - abstract
        raise NotImplementedError

    def _decrypt(self, blob: bytes, scope: str, key_id: str) -> bytes:  # pragma: no cover - abstract
        raise NotImplementedError


class LocalProvider(KeyProvider):
    """The local master key as KEK (local mode, and the explicit fallback): AES-256-GCM, AAD = scope tag."""

    name = "local"

    def __init__(self, master: Any) -> None:
        self._master = master
        super().__init__(master.key_id)

    def _encrypt(self, payload: bytes, scope: str) -> bytes:
        nonce = os.urandom(NONCE)
        return nonce + AESGCM(self._master.key).encrypt(nonce, payload, scope_tag(scope))

    def _decrypt(self, blob: bytes, scope: str, key_id: str) -> bytes:
        if key_id != self.key_id:
            raise self._err("not_found", scope, key_id)
        try:
            return AESGCM(self._master.key).decrypt(blob[:NONCE], blob[NONCE:], scope_tag(scope))
        except (InvalidTag, ValueError) as e:
            raise self._err("invalid_ciphertext", scope, key_id) from e


_AWS_CODES = {"AccessDeniedException": "access_denied", "DisabledException": "disabled",
              "KMSInvalidStateException": "disabled", "NotFoundException": "not_found",
              "InvalidCiphertextException": "invalid_ciphertext", "IncorrectKeyException": "invalid_ciphertext",
              "InvalidKeyUsageException": "misconfigured", "UnrecognizedClientException": "access_denied",
              "KMSInternalException": "unreachable", "DependencyTimeoutException": "unreachable"}


class AwsKmsProvider(KeyProvider):
    """AWS KMS ``Encrypt`` / ``Decrypt`` (boto3, extra ``[kms-aws]``). Credentials and region come from the standard
    AWS chain; ``AGENTOS_KMS_AWS_ENDPOINT`` points at an emulator (tests: moto)."""

    name = "aws"

    def __init__(self, key_id: str, client: Any = None) -> None:
        super().__init__(key_id)
        self._client = client

    def client(self) -> Any:
        if self._client is None:
            try:
                import boto3
            except ImportError as e:
                raise self._err("not_installed") from e
            kwargs: dict[str, Any] = {}
            if os.environ.get("AGENTOS_KMS_AWS_ENDPOINT"):
                kwargs["endpoint_url"] = os.environ["AGENTOS_KMS_AWS_ENDPOINT"]
            self._client = boto3.client("kms", **kwargs)
        return self._client

    @staticmethod
    def _ctx(scope: str) -> dict[str, str]:
        return {"agentos-dk": "v1", "scope": scope}

    def _call(self, fn: Callable[[], Any], scope: str, key_id: str) -> Any:
        try:
            return fn()
        except KeyUnavailableError:
            raise
        except Exception as e:  # botocore errors; never echo their text
            code = "unreachable"
            resp = getattr(e, "response", None)
            if isinstance(resp, dict):
                code = _AWS_CODES.get(str((resp.get("Error") or {}).get("Code")), "access_denied")
            raise self._err(code, scope, key_id) from None

    def _encrypt(self, payload: bytes, scope: str) -> bytes:
        r = self._call(lambda: self.client().encrypt(KeyId=self.key_id, Plaintext=payload,
                                                     EncryptionContext=self._ctx(scope)), scope, self.key_id)
        return bytes(r["CiphertextBlob"])

    def _decrypt(self, blob: bytes, scope: str, key_id: str) -> bytes:
        r = self._call(lambda: self.client().decrypt(CiphertextBlob=blob, KeyId=key_id,
                                                     EncryptionContext=self._ctx(scope)), scope, key_id)
        return bytes(r["Plaintext"])


def _loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


class VaultTransitProvider(KeyProvider):
    """HashiCorp Vault Transit over HTTP (httpx; no extra dependency). ``VAULT_ADDR`` (https required unless
    loopback), ``VAULT_TOKEN`` or ``AGENTOS_KMS_VAULT_TOKEN_FILE``, ``AGENTOS_KMS_VAULT_MOUNT`` (default transit).
    The key id is the Transit key name. Ciphertexts are versioned by Vault (``vault:vN:``)."""

    name = "vault"

    def __init__(self, key_id: str, addr: Optional[str] = None, token: Optional[str] = None,
                 mount: Optional[str] = None, http: Any = None) -> None:
        super().__init__(key_id)
        self.addr = (addr or os.environ.get("VAULT_ADDR") or "").rstrip("/")
        u = urlparse(self.addr)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise self._err("misconfigured")
        if u.scheme != "https" and not _loopback(u.hostname):
            raise self._err("misconfigured")  # plaintext HTTP only to a local dev server
        self._token = token
        self.mount = (mount or os.environ.get("AGENTOS_KMS_VAULT_MOUNT") or "transit").strip("/")
        self._http = http

    def _tok(self) -> str:
        if self._token:
            return self._token
        tf = os.environ.get("AGENTOS_KMS_VAULT_TOKEN_FILE")
        if tf:
            try:
                with open(tf, encoding="utf-8") as f:
                    return f.read().strip()
            except OSError as e:
                raise self._err("misconfigured") from e
        tok = os.environ.get("VAULT_TOKEN")
        if not tok:
            raise self._err("misconfigured")
        return tok

    def _post(self, op: str, key: str, body: dict[str, Any], scope: str) -> dict[str, Any]:
        import httpx

        url = f"{self.addr}/v1/{self.mount}/{op}/{key}"
        try:
            client = self._http or httpx
            r = client.post(url, json=body, headers={"X-Vault-Token": self._tok()}, timeout=10.0)
        except KeyUnavailableError:
            raise
        except Exception:
            raise self._err("unreachable", scope, key) from None
        if r.status_code in (401, 403):
            raise self._err("access_denied", scope, key)
        if r.status_code == 404:
            raise self._err("not_found", scope, key)
        if r.status_code >= 500:
            raise self._err("unreachable", scope, key)
        if r.status_code != 200:
            raise self._err("invalid_ciphertext" if op == "decrypt" else "misconfigured", scope, key)
        try:
            return r.json()["data"]
        except Exception:
            raise self._err("invalid_ciphertext", scope, key) from None

    def _encrypt(self, payload: bytes, scope: str) -> bytes:
        d = self._post("encrypt", self.key_id, {"plaintext": base64.b64encode(payload).decode()}, scope)
        return str(d["ciphertext"]).encode("ascii")

    def _decrypt(self, blob: bytes, scope: str, key_id: str) -> bytes:
        d = self._post("decrypt", key_id, {"ciphertext": blob.decode("ascii", "replace")}, scope)
        try:
            return base64.b64decode(d["plaintext"])
        except Exception:
            raise self._err("invalid_ciphertext", scope, key_id) from None


class GcpKmsProvider(KeyProvider):
    """Google Cloud KMS ``encrypt`` / ``decrypt`` with AAD (extra ``[kms-gcp]``). Key id = CryptoKey resource name.
    FAKE-TESTED ONLY: not verified against the real service."""

    name = "gcp"

    def __init__(self, key_id: str, client: Any = None) -> None:
        super().__init__(key_id)
        self._client = client

    def client(self) -> Any:
        if self._client is None:
            try:
                from google.cloud import kms  # type: ignore[import-not-found]
            except ImportError as e:
                raise self._err("not_installed") from e
            self._client = kms.KeyManagementServiceClient()
        return self._client

    def _call(self, fn: Callable[[], Any], scope: str, key_id: str) -> Any:
        try:
            return fn()
        except KeyUnavailableError:
            raise
        except Exception as e:
            name = type(e).__name__
            code = {"PermissionDenied": "access_denied", "Unauthenticated": "access_denied", "NotFound": "not_found",
                    "FailedPrecondition": "disabled", "InvalidArgument": "invalid_ciphertext"}.get(name, "unreachable")
            raise self._err(code, scope, key_id) from None

    def _encrypt(self, payload: bytes, scope: str) -> bytes:
        r = self._call(lambda: self.client().encrypt(request={"name": self.key_id, "plaintext": payload,
                                                              "additional_authenticated_data": scope_tag(scope)}),
                       scope, self.key_id)
        return bytes(r.ciphertext)

    def _decrypt(self, blob: bytes, scope: str, key_id: str) -> bytes:
        r = self._call(lambda: self.client().decrypt(request={"name": key_id, "ciphertext": blob,
                                                              "additional_authenticated_data": scope_tag(scope)}),
                       scope, key_id)
        return bytes(r.plaintext)


class AzureKeyVaultProvider(KeyProvider):
    """Azure Key Vault ``wrapKey`` / ``unwrapKey`` RSA-OAEP-256 (extra ``[kms-azure]``). Key id = key URL.
    Scope binding comes from the wrapped payload (Azure key wrap has no AAD). FAKE-TESTED ONLY: not verified
    against the real service."""

    name = "azure"

    def __init__(self, key_id: str, client_factory: Optional[Callable[[str], Any]] = None) -> None:
        super().__init__(key_id)
        self._factory = client_factory
        self._clients: dict[str, Any] = {}

    def client(self, key_id: str) -> Any:
        if key_id not in self._clients:
            if self._factory is not None:
                self._clients[key_id] = self._factory(key_id)
            else:
                try:
                    from azure.identity import DefaultAzureCredential  # type: ignore[import-not-found]
                    from azure.keyvault.keys.crypto import CryptographyClient  # type: ignore[import-not-found]
                except ImportError as e:
                    raise self._err("not_installed", key_id=key_id) from e
                self._clients[key_id] = CryptographyClient(key_id, DefaultAzureCredential())
        return self._clients[key_id]

    @staticmethod
    def _alg() -> Any:
        try:
            from azure.keyvault.keys.crypto import KeyWrapAlgorithm  # type: ignore[import-not-found]

            return KeyWrapAlgorithm.rsa_oaep_256
        except ImportError:
            return "RSA-OAEP-256"

    def _call(self, fn: Callable[[], Any], scope: str, key_id: str) -> Any:
        try:
            return fn()
        except KeyUnavailableError:
            raise
        except Exception as e:
            status = getattr(e, "status_code", None)
            code = {401: "access_denied", 403: "access_denied", 404: "not_found"}.get(status, "unreachable")
            if type(e).__name__ == "ResourceNotFoundError":
                code = "not_found"
            elif type(e).__name__ == "ClientAuthenticationError":
                code = "access_denied"
            raise self._err(code, scope, key_id) from None

    def _encrypt(self, payload: bytes, scope: str) -> bytes:
        r = self._call(lambda: self.client(self.key_id).wrap_key(self._alg(), payload), scope, self.key_id)
        return bytes(r.encrypted_key)

    def _decrypt(self, blob: bytes, scope: str, key_id: str) -> bytes:
        r = self._call(lambda: self.client(key_id).unwrap_key(self._alg(), blob), scope, key_id)
        return bytes(r.key)


def provider_from_env(local_master: Any = None) -> KeyProvider:
    """The configured provider (``AGENTOS_KMS_PROVIDER``, ``AGENTOS_KMS_KEY_ID``). ``local`` needs the master key."""
    name = (os.environ.get("AGENTOS_KMS_PROVIDER") or "local").strip().lower()
    key_id = (os.environ.get("AGENTOS_KMS_KEY_ID") or "").strip()
    if name not in PROVIDERS:
        raise KeyUnavailableError(name, key_id, "misconfigured")
    if name == "local":
        if local_master is None:
            raise KeyUnavailableError("local", "", "misconfigured")
        return LocalProvider(local_master)
    return {"aws": AwsKmsProvider, "gcp": GcpKmsProvider, "azure": AzureKeyVaultProvider,
            "vault": VaultTransitProvider}[name](key_id)
