"""
Local endpoint verification (Milestone 4.4, Rule 1).

A provider counts as local (allowed to receive SECRET data under T-13, or used in offline mode)
ONLY if:
  1. Its base URL host resolves strictly to a loopback address (127.0.0.0/8, ::1/128), verified
     via DNS at CALL time;
  2. OR the admin explicitly marks a private-network host (10/8, 172.16/12, 192.168/16, fc00::/7)
     as a trusted local model server (persisted in system settings, audited).
  3. A public IP is never local, whatever its name, tag or client claims.
  4. In MOCK mode (AGENTOS_MOCK_LLM=1), the built-in scripted mock model (mock/scripted) is
     inherently in-process loopback ($0).
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)

from agentos.engine.flows.net_guard import (
    _embedded_ipv4,
    _normalize_host,
    default_resolver,
    host_matches_allowlist,
)

Resolver = Callable[[str, int], list[str]]

LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
LOOPBACK_V6 = ipaddress.ip_network("::1/128")

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
]


class NotLocalError(Exception):
    """The provider endpoint does not qualify as a verified local model server."""


class VerificationResult(tuple):
    """Result of verify_local_endpoint: unpacks as (ok, reason) for full backwards-compatibility,
    while also exposing .ok, .reason, and .verified_ip attributes (4.4 review)."""

    def __new__(cls, ok: bool, reason: str, verified_ip: Optional[str] = None):
        return super().__new__(cls, (ok, reason))

    def __init__(self, ok: bool, reason: str, verified_ip: Optional[str] = None):
        self.ok = ok
        self.reason = reason
        self.verified_ip = verified_ip


def is_ip_loopback(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if an IP address is within loopback ranges (127.0.0.0/8, ::1)."""
    inner = _embedded_ipv4(ip)
    if inner is not None:
        return inner in LOOPBACK_V4
    if ip.version == 4:
        return ip in LOOPBACK_V4
    return ip in LOOPBACK_V6


def is_ip_private_network(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if an IP address is within RFC 1918 / RFC 4193 private ranges."""
    inner = _embedded_ipv4(ip)
    if inner is not None:
        ip = inner
    for net in PRIVATE_NETWORKS:
        if ip.version == net.version and ip in net:
            return True
    return False


def rewrite_local_http_url(url: Optional[str], verified_ip: Optional[str]) -> Optional[str]:
    """Rewrite an http:// base URL to use the verified IP directly, closing the DNS TOCTOU window.

    For https:// endpoints, rewriting to IP breaks TLS SNI and certificate validation,
    so https:// URLs are returned unchanged (4.4 review).
    """
    if not url or not verified_ip or not str(url).startswith("http://"):
        return url
    raw = str(url).strip()
    parts = urlsplit(raw)
    if not parts.hostname:
        return url
    try:
        # If hostname is already an IP literal, no rewrite needed
        ipaddress.ip_address(parts.hostname.strip("[]"))
        return url
    except ValueError:
        pass

    ip_formatted = f"[{verified_ip}]" if ":" in verified_ip else verified_ip
    netloc = f"{ip_formatted}:{parts.port}" if parts.port else ip_formatted
    if parts.username or parts.password:
        user = parts.username or ""
        pwd = f":{parts.password}" if parts.password else ""
        netloc = f"{user}{pwd}@{netloc}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


# Display-level short cache for UI endpoints (overview, providers, settings).
# CALL-time checks in router_llm do NOT use this cache (that is the security rule).
_DISPLAY_CACHE_TTL_S = 10.0
_display_cache: dict[tuple[str, tuple[str, ...]], tuple[float, VerificationResult]] = {}
_display_cache_lock = threading.Lock()


def get_cached_local_verification(
    url_or_host: Optional[str],
    trusted_private_hosts: Iterable[str] = (),
) -> Optional[VerificationResult]:
    """Return cached display verification result if present and unexpired, else None (no DNS/I/O)."""
    if not url_or_host or not str(url_or_host).strip():
        return VerificationResult(False, "no base URL configured")
    key = (str(url_or_host).strip(), tuple(sorted(trusted_private_hosts)))
    now = time.monotonic()
    with _display_cache_lock:
        if key in _display_cache:
            ts, res = _display_cache[key]
            if now - ts < _DISPLAY_CACHE_TTL_S:
                return res
    return None


def verify_local_endpoint_cached(
    url_or_host: Optional[str],
    trusted_private_hosts: Iterable[str] = (),
) -> VerificationResult:
    """Briefly cached (10s) verify_local_endpoint for UI and status DISPLAY purposes only.
    Prevents repetitive DNS and resolution latency on aggregate endpoints.
    Never used for call-time security checks."""
    cached = get_cached_local_verification(url_or_host, trusted_private_hosts)
    if cached is not None:
        return cached

    res = verify_local_endpoint(url_or_host, trusted_private_hosts=trusted_private_hosts)
    key = (str(url_or_host).strip(), tuple(sorted(trusted_private_hosts)))
    with _display_cache_lock:
        _display_cache[key] = (time.monotonic(), res)
    return res


def clear_display_verification_cache() -> None:
    """Clear display verification cache (for tests)."""
    with _display_cache_lock:
        _display_cache.clear()


def verify_local_endpoint(
    url_or_host: Optional[str],
    trusted_private_hosts: Iterable[str] = (),
    resolver: Optional[Resolver] = None,
) -> VerificationResult:

    """
    Verify whether an endpoint URL or hostname is local at call time.

    Returns:
      VerificationResult(True, reason, verified_ip) if strictly loopback or admin-trusted private host.
      VerificationResult(False, reason, None) if public, untrusted private, resolution failed, or unconfigured.
    """
    if not url_or_host or not str(url_or_host).strip():
        return VerificationResult(False, "no base URL configured")

    raw = str(url_or_host).strip()

    if raw.startswith(("http://", "https://")):
        parts = urlsplit(raw)
        host = _normalize_host(parts.hostname or "")
        port = parts.port or (443 if parts.scheme == "https" else 80)
    else:
        # Host or host:port
        if ":" in raw and not raw.startswith("["):
            h, p = raw.rsplit(":", 1)
            host = _normalize_host(h)
            try:
                port = int(p)
            except ValueError:
                port = 80
        else:
            host = _normalize_host(raw)
            port = 80

    if not host:
        return VerificationResult(False, "no host specified in base URL")

    # Resolve host
    try:
        ip_obj = ipaddress.ip_address(host)
        resolved_ips = [str(ip_obj)]
    except ValueError:
        try:
            res_fn = resolver or default_resolver
            resolved_ips = res_fn(host, port)
        except (OSError, socket.gaierror) as err:
            return VerificationResult(False, f"DNS resolution failed for {host!r}: {err}")

    if not resolved_ips:
        logger.debug("DNS resolution for host %r returned no addresses", host)
        return VerificationResult(False, f"host {host!r} did not resolve to any address")

    logger.debug("Resolved host %r to addresses: %s", host, resolved_ips)

    parsed_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for ip_str in resolved_ips:
        try:
            parsed_ips.append(ipaddress.ip_address(ip_str.split("%", 1)[0]))
        except ValueError:
            return VerificationResult(False, f"unparseable address {ip_str!r}")

    # Check each resolved address
    all_loopback = True
    for ip in parsed_ips:
        if not is_ip_loopback(ip):
            all_loopback = False
            break

    if all_loopback:
        logger.debug("Host %r resolved to loopback: %s", host, resolved_ips)
        return VerificationResult(True, "loopback address", str(parsed_ips[0]))

    # If any resolved IP is public (neither loopback nor private), it is NEVER local
    for ip in parsed_ips:
        if not is_ip_loopback(ip) and not is_ip_private_network(ip):
            logger.debug("Host %r resolved to non-local address %s (resolved_ips: %s)", host, ip, resolved_ips)
            return VerificationResult(False, f"resolves to public IP {ip}")

    # At this point, all IPs are either loopback or private network.
    # A private host counts as local ONLY if explicitly trusted by the admin.
    trusted_list = list(trusted_private_hosts)
    if host_matches_allowlist(host, resolved_ips, trusted_list):
        return VerificationResult(True, f"trusted private host {host}", str(parsed_ips[0]))

    first_private = next((str(ip) for ip in parsed_ips if is_ip_private_network(ip)), resolved_ips[0])
    return VerificationResult(False, f"private host {host} ({first_private}) is not in admin trusted local model servers")
