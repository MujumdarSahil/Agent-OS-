"""5.1 Part B: the process's OAuthService for engine-side use (http_request ``auth: {connection}``).

Set once by the server (agentos_server.app.create_app); tests set and reset it. When unset, connection auth fails
closed ("OAuth connections are not configured")."""

from __future__ import annotations

from typing import Any, Optional

_SERVICE: Optional[Any] = None


def set_oauth_service(svc: Optional[Any]) -> None:
    global _SERVICE
    _SERVICE = svc


def get_oauth_service() -> Optional[Any]:
    return _SERVICE
