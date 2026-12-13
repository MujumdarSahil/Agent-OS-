"""6.4 enterprise sign-in: SSO configuration, OIDC relying party, SAML service provider, SCIM, account linking.

Design and threat model: docs/evidence/6.4.md. No FastAPI or Mongo imports (ports and adapters).
The OIDC and SAML parts need the optional ``[sso]`` extra (authlib/joserfc, python3-saml); config and account linking
do not.
"""

from agentos.security.access.sso.config import (
    ALLOWED_ALGS, OIDC_SECRET_NAME, SSOConfigError, default_config, map_role, merge_config, public_config,
    sso_enabled,
)

__all__ = ["ALLOWED_ALGS", "OIDC_SECRET_NAME", "SSOConfigError", "default_config", "map_role", "merge_config",
           "public_config", "sso_enabled"]
