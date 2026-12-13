"""5.1 outbound HTTP to OAuth providers and their APIs.

- Offline mode: every provider endpoint is public -> refused with a clear message (D10), before any DNS lookup.
- Every URL goes through ``net_guard.check_url`` (SSRF: private / loopback / link-local refused unless allowlisted).
- Redirects are NOT followed (a provider API answering 3xx is an error), so a bearer token can never be carried to
  another host by this client.
- Response size capped; errors carry only the HTTP status and an AgentOS-written reason, never the provider body.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlencode, urlsplit

from agentos.engine.flows import net_guard
from agentos.engine.flows.net_guard import RawResponse, SSRFBlockedError, check_url

MAX_RESPONSE_BYTES = 12 * 1024 * 1024
TIMEOUT_S = 20.0


class OAuthHTTPError(Exception):
    """A provider call failed (message is AgentOS-written and safe to show / log)."""

    def __init__(self, message: str, status: int = 0, error_code: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.error_code = error_code  # the provider's short OAuth error code (e.g. invalid_grant), if any


@dataclass
class Resp:
    status: int
    body: bytes
    headers: dict[str, str]

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8") or "null")
        except ValueError:
            return None


Rewrite = Callable[[str], str]


class OAuthHttp:
    def __init__(self, allowlist: Iterable[str] = (), resolver: Any = None, sender: Any = None,
                 rewrite: Optional[Rewrite] = None) -> None:
        self.allowlist = list(allowlist)
        self.resolver = resolver
        # None = the network guard's real sender, looked up per request (not bound here or at import), so a test
        # tripwire that patches net_guard.httpx_sender during this module's first import cannot leak into later tests
        self.sender = sender
        self.rewrite = rewrite  # tests only: real provider URL -> local fake provider URL
        self.calls: list[dict[str, Any]] = []  # metadata only (method, host, path); never headers or bodies

    def _offline_check(self, url: str) -> None:
        from agentos.storage.system_settings import is_offline_mode

        if is_offline_mode():
            host = urlsplit(url).hostname or "?"
            raise OAuthHTTPError(f"offline mode: OAuth provider endpoint {host!r} is a public endpoint and is "
                                 "refused (no internet connections allowed)")

    async def request(self, method: str, url: str, *, headers: Optional[dict[str, str]] = None,
                      form: Optional[dict[str, Any]] = None, json_body: Any = None, raw_body: Optional[bytes] = None,
                      query: Optional[dict[str, Any]] = None, max_bytes: int = MAX_RESPONSE_BYTES) -> Resp:
        self._offline_check(url)
        if query:
            url = f"{url}{'&' if urlsplit(url).query else '?'}{urlencode(query)}"
        if self.rewrite is not None:
            url = self.rewrite(url)
        hdrs = {"Accept": "application/json", "User-Agent": "AgentOS-OAuth/5.1", **(headers or {})}
        body: Optional[bytes] = raw_body
        if form is not None:
            body = urlencode({k: v for k, v in form.items() if v is not None}).encode("utf-8")
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        elif json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        try:
            target = check_url(url, self.allowlist, self.resolver)
        except SSRFBlockedError as e:
            raise OAuthHTTPError(f"provider URL refused by the network guard: {e}") from None
        p = urlsplit(target.url)
        pq = (p.path or "/") + (f"?{p.query}" if p.query else "")
        self.calls.append({"method": method, "host": target.host, "path": p.path})
        try:
            raw: RawResponse = await asyncio.to_thread(self.sender or net_guard.httpx_sender, method, target, pq, hdrs,
                                                       body, TIMEOUT_S,
                                                       max_bytes)
        except Exception as e:  # connection errors: type only (messages can echo URLs with codes)
            raise OAuthHTTPError(f"provider request failed ({type(e).__name__})") from None
        if raw.truncated:
            raise OAuthHTTPError("provider response too large", raw.status)
        if 300 <= raw.status < 400:
            raise OAuthHTTPError(f"provider answered with a redirect (HTTP {raw.status}); not followed", raw.status)
        return Resp(raw.status, raw.body, raw.headers)


def oauth_error_code(resp: Resp) -> str:
    """The short OAuth error code (``invalid_grant`` ...), filtered to a safe identifier, or ''."""
    data = resp.json()
    code = data.get("error") if isinstance(data, dict) else None
    if isinstance(code, dict):  # Microsoft Graph {"error": {"code": ...}}
        code = code.get("code")
    code = str(code or "")
    return code if code.replace("_", "").replace(".", "").isalnum() and len(code) <= 60 else ""
