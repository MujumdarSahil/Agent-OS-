"""5.7a F09: security response headers for the UI and the API.

Pure ASGI (not BaseHTTPMiddleware) so streaming responses (SSE run events) are not buffered. Headers a route
already set are kept.

- Content-Security-Policy: a backstop for XSS in the UI (the built SPA loads only same-origin module scripts; React
  sets inline style attributes, hence 'unsafe-inline' for styles only) and ``frame-ancestors 'none'`` against
  clickjacking of the approve / publish buttons.
- X-Frame-Options: DENY for browsers without CSP frame-ancestors.
- X-Content-Type-Options: nosniff, so JSON carrying untrusted text is never sniffed as HTML.
- Referrer-Policy: no-referrer (run / flow ids in URLs do not leak to linked sites).
- 6.6-pre: Strict-Transport-Security (1 year, includeSubDomains) in server mode with an https AGENTOS_PUBLIC_URL.

FastAPI's /docs and /redoc pages load Swagger/ReDoc from a CDN; they get every header except the CSP.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
    "font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; "
    "form-action 'self'; frame-ancestors 'none'"
)
CSP_EXEMPT_PATHS = ("/docs", "/redoc")

_BASE = (
    (b"x-frame-options", b"DENY"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
)

ASGIApp = Callable[[dict, Callable[[], Awaitable[dict]], Callable[[dict], Awaitable[None]]], Awaitable[None]]


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        add = list(_BASE)
        # 6.6-pre: server mode with an https public URL: browsers must use TLS for this host from now on
        from agentos.core.server_mode import HSTS_VALUE, load_host_policy

        if load_host_policy().https:
            add.append((b"strict-transport-security", HSTS_VALUE))
        if not any(path == p or path.startswith(p + "/") for p in CSP_EXEMPT_PATHS):
            add.append((b"content-security-policy", CSP.encode()))

        async def send_with_headers(message: dict) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or [])
                present = {k.lower() for k, _ in headers}
                headers.extend((k, v) for k, v in add if k not in present)
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)
