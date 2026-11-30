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
import socket
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlsplit

from agentos.flows.net_guard import (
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


def verify_local_endpoint(
    url_or_host: Optional[str],
    trusted_private_hosts: Iterable[str] = (),
    resolver: Optional[Resolver] = None,
) -> tuple[bool, str]:
    """
    Verify whether an endpoint URL or hostname is local at call time.

    Returns:
      (True, reason) if strictly loopback or admin-trusted private host.
      (False, reason) if public, untrusted private, resolution failed, or unconfigured.
    """
    if not url_or_host or not str(url_or_host).strip():
        return False, "no base URL configured"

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
        return False, "no host specified in base URL"

    # Resolve host
    try:
        ip_obj = ipaddress.ip_address(host)
        resolved_ips = [str(ip_obj)]
    except ValueError:
        try:
            res_fn = resolver or default_resolver
            resolved_ips = res_fn(host, port)
        except (OSError, socket.gaierror) as err:
            return False, f"DNS resolution failed for {host!r}: {err}"

    if not resolved_ips:
        return False, f"host {host!r} did not resolve to any address"

    parsed_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for ip_str in resolved_ips:
        try:
            parsed_ips.append(ipaddress.ip_address(ip_str.split("%", 1)[0]))
        except ValueError:
            return False, f"unparseable address {ip_str!r}"

    # Check each resolved address
    all_loopback = True
    for ip in parsed_ips:
        if not is_ip_loopback(ip):
            all_loopback = False
            break

    if all_loopback:
        return True, "loopback address"

    # If any resolved IP is public (neither loopback nor private), it is NEVER local
    for ip in parsed_ips:
        if not is_ip_loopback(ip) and not is_ip_private_network(ip):
            return False, f"resolves to public IP {ip}"

    # At this point, all IPs are either loopback or private network.
    # A private host counts as local ONLY if explicitly trusted by the admin.
    trusted_list = list(trusted_private_hosts)
    if host_matches_allowlist(host, resolved_ips, trusted_list):
        return True, f"trusted private host {host}"

    first_private = next((str(ip) for ip in parsed_ips if is_ip_private_network(ip)), resolved_ips[0])
    return False, f"private host {host} ({first_private}) is not in admin trusted local model servers"
