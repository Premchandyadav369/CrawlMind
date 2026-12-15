"""
Enterprise Security Module: SSRF Protection, URL Sanitization, and Auth.
"""

import ipaddress
import re
import socket
from urllib.parse import urlparse

from fastapi import HTTPException, Security, status
from fastapi.security.api_key import APIKeyHeader

from crawlmind_api.core.config import settings
from crawlmind_api.core.workspace import workspace_manager

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)
_EXPLICIT_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_UNSAFE_PSEUDO_SCHEME_RE = re.compile(r"^(javascript|data|file|vbscript|ftp):", re.IGNORECASE)


class SSRFValidationError(Exception):
    """Raised when a URL points to an illegal or private network target."""


def normalize_target_url(raw_url: str) -> str:
    """Normalizes bare domains (e.g. 'example.com') to HTTPS while preserving explicit schemes."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise SSRFValidationError("Missing target URL or domain.")
    if _UNSAFE_PSEUDO_SCHEME_RE.match(cleaned) and not _EXPLICIT_SCHEME_RE.match(cleaned):
        return cleaned
    if not _EXPLICIT_SCHEME_RE.match(cleaned):
        cleaned = cleaned.lstrip("/")
        cleaned = f"https://{cleaned}"
    return cleaned


def _is_restricted_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Checks if an IPv4 or IPv6 address belongs to a restricted/internal range."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_restricted_ip(ip_obj.ipv4_mapped)
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def validate_url_safety(url: str) -> str:
    """
    Validates that a URL does not target localhost, private IP ranges (RFC 1918),
    IPv6 local/loopback ranges, cloud metadata endpoints, or invalid schemes.
    Bare public domains like 'example.com' are normalized to 'https://example.com'.
    """
    cleaned_url = normalize_target_url(url)
    parsed = urlparse(cleaned_url)
    if parsed.scheme not in ("http", "https"):
        raise SSRFValidationError(
            f"Invalid scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted."
        )

    hostname = parsed.hostname
    if not hostname:
        raise SSRFValidationError("Missing hostname in target URL.")

    normalized_host = hostname.strip(".").lower()

    # Check explicit domain blocklist
    if normalized_host in settings.BLOCKED_DOMAINS or normalized_host.endswith(".internal"):
        raise SSRFValidationError(f"Access to blocked domain '{hostname}' is restricted.")

    # Optional allowlist enforcement
    if settings.ALLOWED_DOMAINS and normalized_host not in [
        d.lower() for d in settings.ALLOWED_DOMAINS
    ]:
        raise SSRFValidationError(f"Domain '{hostname}' is not in the configured allowlist.")

    # Allow private IPs only if explicitly configured
    if settings.ALLOW_PRIVATE_IPS:
        return cleaned_url

    # Reject literal private IP addresses immediately
    try:
        literal_ip = ipaddress.ip_address(normalized_host)
        if _is_restricted_ip(literal_ip):
            raise SSRFValidationError(
                f"Target host '{hostname}' is a private/restricted IP address."
            )
        return cleaned_url
    except ValueError:
        pass

    # Resolve all A and AAAA records and validate each resolved IP
    try:
        addr_info = socket.getaddrinfo(normalized_host, None)
        for family, _, _, _, sockaddr in addr_info:
            if family in (socket.AF_INET, socket.AF_INET6):
                ip_str = str(sockaddr[0]).split("%")[0]
                ip_obj = ipaddress.ip_address(ip_str)
                if _is_restricted_ip(ip_obj):
                    raise SSRFValidationError(
                        f"Domain '{hostname}' resolves to private/restricted IP address '{ip_str}'."
                    )
    except socket.gaierror:
        # DNS resolution failures are handled gracefully during fetch
        pass

    return cleaned_url


def verify_api_key(api_key: str | None = Security(API_KEY_HEADER)) -> str:
    """Verifies X-API-Key header against configured master key or workspace tenant keys."""
    if not api_key:
        if settings.REQUIRE_API_KEY:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-API-Key header.",
            )
        return "anonymous"

    if api_key == settings.API_KEY:
        return api_key

    for tenant in workspace_manager.tenants.values():
        if api_key in tenant.api_keys:
            return api_key

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid X-API-Key header.",
    )
