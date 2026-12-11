"""6.6a: master key in an external key manager (AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault Transit).

See docs/evidence/6.6a.md for the design and threat model.
"""

from agentos.security.kms.manager import (
    SYSTEM_SCOPE,
    DerivedKey,
    KeyManager,
    ScopeKey,
    fallback_from_env,
    key_bytes,
    keyring_docs_for,
    migrate,
    ttl_from_env,
)
from agentos.security.kms.providers import (
    PROVIDERS,
    AwsKmsProvider,
    AzureKeyVaultProvider,
    GcpKmsProvider,
    KeyProvider,
    KeyUnavailableError,
    LocalProvider,
    VaultTransitProvider,
    provider_from_env,
)

__all__ = [
    "PROVIDERS", "SYSTEM_SCOPE", "AwsKmsProvider", "AzureKeyVaultProvider", "DerivedKey", "GcpKmsProvider",
    "KeyManager", "KeyProvider", "KeyUnavailableError", "LocalProvider", "ScopeKey", "VaultTransitProvider",
    "fallback_from_env", "key_bytes", "keyring_docs_for", "migrate", "provider_from_env", "ttl_from_env",
]
