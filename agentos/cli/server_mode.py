"""6.6-pre: explicit server mode (serve AgentOS under a real hostname).

Two modes, selected by ``AGENTOS_PUBLIC_URL``:

- **local** (unset, the default): the Host check stays localhost / 127.0.0.1 only (DNS-rebinding defense);
  ``AGENTOS_PUBLIC_HOSTS`` applies to /hooks and SCIM only. This module does not change local mode.
- **server** (set): allowed hosts are exactly localhost, 127.0.0.1, the host of ``AGENTOS_PUBLIC_URL`` and the extra hosts
  in ``AGENTOS_PUBLIC_HOSTS``. Exact match after lowercasing and IDNA normalization; no wildcards; a port on a public host
  must equal the public URL's port (or the scheme default). The same policy is used for Host, X-Forwarded-Host (trusted
  proxies only), WebSocket Origin and the CSRF Origin/Referer check.

Pure module: no FastAPI imports (used by the server, the worker and ``agentos doctor``). Problems are reported by name
only, never with the offending value.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from typing import Mapping, Optional
from urllib.parse import urlsplit

PUBLIC_URL_ENV = "AGENTOS_PUBLIC_URL"
PUBLIC_HOSTS_ENV = "AGENTOS_PUBLIC_HOSTS"
TRUSTED_PROXIES_ENV = "AGENTOS_TRUSTED_PROXIES"

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1"})
DEFAULT_PORTS = {"https": 443, "http": 80}
HSTS_VALUE = b"max-age=31536000; includeSubDomains"

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_FORBIDDEN = set("@/\\?#%,;[] \t\r\n\x00*")


class ServerModeError(RuntimeError):
    """Server mode is misconfigured; AgentOS refuses to start."""


def normalize_host(raw: Optional[str]) -> Optional[str]:
    """Lowercase + IDNA-normalize a bare hostname; None when it is not a plain DNS name or IPv4 address.

    Rejects userinfo, ports, paths, percent-encoding, whitespace, control characters, wildcards, a trailing dot and
    empty labels.
    """
    if raw is None:
        return None
    value = raw.strip()
    if not value or any(ch in _FORBIDDEN for ch in value) or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None
    if value.endswith(".") or ":" in value:
        return None
    try:
        ascii_host = value.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if len(ascii_host) > 253 or not _HOST_RE.match(ascii_host):
        return None
    return ascii_host


def split_host_port(value: Optional[str]) -> Optional[tuple[str, Optional[int]]]:
    """Parse a Host header value ``host[:port]`` strictly. None when malformed."""
    if value is None:
        return None
    value = value.strip()
    if not value or value.count(":") > 1:
        return None  # IPv6 literals are not served (unchanged from local mode)
    host, sep, port_s = value.partition(":")
    port: Optional[int] = None
    if sep:
        if not _PORT_RE.match(port_s):
            return None
        port = int(port_s)
        if not 1 <= port <= 65535:
            return None
    norm = normalize_host(host)
    if norm is None:
        return None
    return norm, port


@dataclass(frozen=True)
class HostPolicy:
    mode: str  # "local" | "server"
    public_url: Optional[str] = None  # normalized origin, e.g. https://agentos.example.com
    public_scheme: Optional[str] = None
    public_host: Optional[str] = None
    public_port: Optional[int] = None  # effective (explicit or scheme default)
    extra_hosts: frozenset[str] = field(default_factory=frozenset)
    problems: tuple[str, ...] = ()

    @property
    def server(self) -> bool:
        return self.mode == "server"

    @property
    def https(self) -> bool:
        return self.server and self.public_scheme == "https"

    def allowed_hosts(self) -> list[str]:
        hosts = sorted(LOCAL_HOSTS)
        if self.server:
            if self.public_host and self.public_host not in hosts:
                hosts.append(self.public_host)
            hosts.extend(sorted(self.extra_hosts - set(hosts)))
        return hosts

    def _public_names(self) -> frozenset[str]:
        names = set(self.extra_hosts)
        if self.public_host:
            names.add(self.public_host)
        return frozenset(names - LOCAL_HOSTS)

    def allows_host(self, header: Optional[str]) -> bool:
        """Server mode Host / X-Forwarded-Host check (all routes)."""
        if not self.server or self.problems:
            return False
        parsed = split_host_port(header)
        if parsed is None:
            return False
        host, port = parsed
        if host in LOCAL_HOSTS:
            return True
        if host in self._public_names():
            return port is None or port == self.public_port
        return False

    def allows_origin(self, value: Optional[str]) -> bool:
        """Server mode Origin / Referer check: scheme + host + port of an allowed origin."""
        if not self.server or self.problems or not value or value == "null":
            return False
        try:
            parts = urlsplit(value.strip())
            port = parts.port
        except ValueError:
            return False
        if parts.username is not None or parts.password is not None or parts.scheme not in DEFAULT_PORTS:
            return False
        host = normalize_host(parts.hostname or "")
        if host is None:
            return False
        if host in LOCAL_HOSTS:
            return True
        if host not in self._public_names() or parts.scheme != self.public_scheme:
            return False
        return (port or DEFAULT_PORTS[parts.scheme]) == self.public_port


def _parse_public_url(raw: str, problems: list[str]) -> tuple[Optional[str], Optional[str], Optional[int]]:
    raw = raw.strip()
    try:
        p = urlsplit(raw)
        port = p.port
    except ValueError:
        problems.append(f"{PUBLIC_URL_ENV} is not a valid URL")
        return None, None, None
    if p.scheme not in DEFAULT_PORTS:
        problems.append(f"{PUBLIC_URL_ENV} must start with https://")
        return None, None, None
    if p.username is not None or p.password is not None:
        problems.append(f"{PUBLIC_URL_ENV} must not contain credentials")
        return None, None, None
    if p.query or p.fragment or "?" in raw or "#" in raw:
        problems.append(f"{PUBLIC_URL_ENV} must not contain a query or fragment")
        return None, None, None
    if p.path not in ("", "/"):
        problems.append(f"{PUBLIC_URL_ENV} must be an origin (scheme://host[:port]) without a path")
        return None, None, None
    host = normalize_host(p.hostname or "")
    if host is None:
        problems.append(f"{PUBLIC_URL_ENV} has an invalid host name")
        return None, None, None
    if p.scheme == "http" and host not in LOCAL_HOSTS:
        problems.append(f"{PUBLIC_URL_ENV} must use https (http is allowed only for localhost / 127.0.0.1 testing)")
        return None, None, None
    return p.scheme, host, port or DEFAULT_PORTS[p.scheme]


def _check_trusted_proxies(raw: str, problems: list[str]) -> None:
    for token in (t.strip() for t in raw.split(",")):
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue  # proxy_trust ignores (and logs) invalid entries; it never trusts them
        if net.prefixlen == 0:
            problems.append(f"{TRUSTED_PROXIES_ENV} must not trust every address (0.0.0.0/0 or ::/0)")
            return


def build_host_policy(env: Mapping[str, str]) -> HostPolicy:
    raw_url = (env.get(PUBLIC_URL_ENV) or "").strip()
    if not raw_url:
        return HostPolicy(mode="local")
    problems: list[str] = []
    scheme, host, port = _parse_public_url(raw_url, problems)
    extras: set[str] = set()
    for entry in (env.get(PUBLIC_HOSTS_ENV) or "").split(","):
        if not entry.strip():
            continue
        norm = normalize_host(entry)
        if norm is None:
            problems.append(f"{PUBLIC_HOSTS_ENV} has an invalid entry (bare host names only: no scheme, port, "
                            "wildcard or credentials)")
            continue
        extras.add(norm)
    if (env.get("AGENTOS_V1_NO_AUTH") or "").strip() == "1":
        problems.append("AGENTOS_V1_NO_AUTH=1 (unauthenticated v1 routes) is not allowed in server mode")
    if (env.get("AGENTOS_DEV") or "").strip() == "1":
        problems.append("AGENTOS_DEV=1 (development CORS) is not allowed in server mode")
    _check_trusted_proxies(env.get(TRUSTED_PROXIES_ENV) or "", problems)
    public_url = None
    if scheme and host and port:
        default = DEFAULT_PORTS[scheme]
        public_url = f"{scheme}://{host}" + ("" if port == default else f":{port}")
    return HostPolicy(mode="server", public_url=public_url, public_scheme=scheme, public_host=host, public_port=port,
                      extra_hosts=frozenset(extras), problems=tuple(dict.fromkeys(problems)))


_CACHE: dict[tuple[str, ...], HostPolicy] = {}
_KEYS = (PUBLIC_URL_ENV, PUBLIC_HOSTS_ENV, TRUSTED_PROXIES_ENV, "AGENTOS_V1_NO_AUTH", "AGENTOS_DEV")


def load_host_policy(env: Optional[Mapping[str, str]] = None) -> HostPolicy:
    """The policy for the current environment (cached until one of the relevant variables changes)."""
    source = os.environ if env is None else env
    key = tuple(source.get(k, "") or "" for k in _KEYS)
    cached = _CACHE.get(key)
    if cached is None:
        if len(_CACHE) > 64:
            _CACHE.clear()
        cached = _CACHE[key] = build_host_policy(source)
    return cached


def server_mode_problems(env: Optional[Mapping[str, str]] = None) -> list[str]:
    return list(load_host_policy(env).problems)


def enforce_server_mode(env: Optional[Mapping[str, str]] = None) -> HostPolicy:
    """Refuse to start (ServerModeError) when server mode is misconfigured. Local mode always passes."""
    policy = load_host_policy(env)
    if policy.server and policy.problems:
        raise ServerModeError("Server mode refused to start: " + "; ".join(policy.problems))
    return policy


def describe(env: Optional[Mapping[str, str]] = None) -> dict:
    """For ``agentos doctor``: mode, allowed hosts, trusted proxy count, problems (names only)."""
    policy = load_host_policy(env)
    source = os.environ if env is None else env
    proxies = [t for t in (source.get(TRUSTED_PROXIES_ENV) or "").split(",") if t.strip()]
    return {"mode": policy.mode, "public_url": policy.public_url, "allowed_hosts": policy.allowed_hosts(),
            "trusted_proxies": len(proxies), "hsts": policy.https, "problems": list(policy.problems)}
