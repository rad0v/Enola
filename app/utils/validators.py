"""
Input validation and SSRF-guard utilities for ReconSuite.
"""
import ipaddress
import re
import socket
from typing import Tuple
from urllib.parse import urlparse

# RFC 1918 + loopback + link-local + reserved ranges to block by default
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),   # link-local / AWS metadata
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9]"
    r"(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,}$"
)

_IP_LIKE_RE = re.compile(r"^[\d\.]+$")


def is_private_ip(addr: str) -> bool:
    """Return True if *addr* resolves to a private/reserved range."""
    try:
        ip = ipaddress.ip_address(addr)
        return any(ip in net for net in _BLOCKED_NETWORKS)
    except ValueError:
        pass
    # addr is a hostname — try to resolve
    try:
        resolved = socket.gethostbyname(addr)
        ip = ipaddress.ip_address(resolved)
        return any(ip in net for net in _BLOCKED_NETWORKS)
    except (socket.gaierror, ValueError):
        return False  # can't resolve — let the scanner handle it


def validate_domain(domain: str) -> Tuple[bool, str]:
    """Validate a bare domain name (no scheme, no path)."""
    domain = domain.strip().lower()
    if not domain:
        return False, "Domain is required."
    if len(domain) > 253:
        return False, "Domain name too long."
    if not _DOMAIN_RE.match(domain):
        return False, f"'{domain}' is not a valid domain name."
    return True, domain


def validate_url(url: str) -> Tuple[bool, str]:
    """Validate a full URL for the fuzzer."""
    url = url.strip()
    if not url:
        return False, "URL is required."
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, "URL must start with http:// or https://."
    if not parsed.netloc:
        return False, "URL has no host."
    return True, url.rstrip("/")


def validate_target(target: str) -> Tuple[bool, str]:
    """Validate an IP address or hostname for the port scanner."""
    target = target.strip()
    if not target:
        return False, "Target is required."
    # Try pure IP
    try:
        ipaddress.ip_address(target)
        return True, target
    except ValueError:
        pass
    # Try hostname/domain
    ok, cleaned = validate_domain(target)
    if ok:
        return True, cleaned
    return False, f"'{target}' is not a valid IP address or hostname."


def check_ssrf(target: str, allow_internal: bool = False) -> Tuple[bool, str]:
    """
    Returns (allowed: bool, reason: str).
    If allow_internal is False and target resolves to a private range,
    return (False, reason).
    """
    if allow_internal:
        return True, ""
    if is_private_ip(target):
        return False, (
            "Target resolves to a private or reserved IP range. "
            "Enable ALLOW_INTERNAL_TARGETS in config to scan internal hosts."
        )
    return True, ""
