"""
Target normalization and SSRF-prevention helpers for scanner inputs.

This module is designed to be safe for use in a public Hugging Face Space:
- No DNS calls are performed at import time.
- DNS resolution is explicit and can be monkeypatched in tests.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Dict, List
from urllib.parse import urlparse, urlunparse

from fastapi import HTTPException, status
import tldextract


# Use an extractor that never fetches the public suffix list over the network.
_extract = tldextract.TLDExtract(suffix_list_urls=None)

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}


def is_ip_literal(host: str) -> bool:
    """Return True if host is an IPv4/IPv6 literal."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_disallowed_hostname(host: str) -> bool:
    """
    Return True for hostnames that should never be scanned.

    Includes localhost-style names and obvious internal-only suffixes.
    """
    host = host.rstrip(".").lower()
    if host == "localhost":
        return True

    disallowed_suffixes = (
        ".localhost",
        ".local",
        ".internal",
        ".corp",
        ".home",
        ".lan",
    )
    return any(host.endswith(suffix) for suffix in disallowed_suffixes)


def _compute_registrable_domain(hostname: str) -> str:
    """
    Compute eTLD+1 (registrable domain) using the public suffix list.
    """
    extracted = _extract(hostname)
    if not extracted.suffix or not extracted.domain:
        # Single-label names or hosts without a recognized public suffix.
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target must be a fully-qualified public domain.",
        )

    registrable_domain = ".".join(part for part in [extracted.domain, extracted.suffix] if part)
    return registrable_domain


def normalize_target(user_input: str) -> Dict[str, str]:
    """
    Normalize and validate a user-provided target.

    Returns a dict structure:
        {
          "input": original,
          "canonical_url": "https://example.com",
          "hostname": "example.com",
          "registrable_domain": "<etld_plus_one>",
          "allowed_hosts": ["example.com", "*.example.com"],
        }
    """
    original = user_input
    if not isinstance(user_input, str) or not user_input.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target is required.",
        )

    text = user_input.strip()

    parsed = urlparse(text)
    if not parsed.scheme:
        # Default to https if scheme missing.
        parsed = urlparse(f"https://{text}")

    if parsed.scheme not in ALLOWED_SCHEMES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only http and https schemes are allowed.",
        )

    # Disallow credentials.
    if parsed.username or parsed.password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Credentials in URL are not allowed.",
        )

    hostname = parsed.hostname or ""
    if not hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target must include a hostname.",
        )

    # Disallow raw IP literals.
    if is_ip_literal(hostname):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Scanning IP literals is not allowed.",
        )

    # Disallow localhost / obvious internal-only hostnames.
    if is_disallowed_hostname(hostname):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Scanning localhost or internal hostnames is not allowed.",
        )

    # Reject single-label names like "dev" or "mybox".
    if "." not in hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target must be a fully-qualified domain name.",
        )

    # Normalize to punycode; some visually-confusable unicode may still pass.
    try:
        host_idna = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Hostname contains invalid unicode.",
        )

    # Port allowlist.
    port = parsed.port
    if port is not None and port not in ALLOWED_PORTS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only ports 80 and 443 are allowed.",
        )

    registrable_domain = _compute_registrable_domain(host_idna)

    # Build canonical URL without path/query/fragment.
    canonical = urlunparse(
        (
            parsed.scheme,
            host_idna if port is None else f"{host_idna}:{port}",
            "",
            "",
            "",
            "",
        )
    )

    return {
        "input": original,
        "canonical_url": canonical,
        "hostname": host_idna,
        "registrable_domain": registrable_domain,
        "allowed_hosts": [registrable_domain, f"*.{registrable_domain}"],
    }


def _is_disallowed_ip(ip: ipaddress._BaseAddress) -> bool:
    """
    Classify IP addresses that must never be scanned.
    """
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        return True

    if isinstance(ip, ipaddress.IPv4Address):
        # Carrier-grade NAT: 100.64.0.0/10
        cgnat_network = ipaddress.ip_network("100.64.0.0/10")
        if ip in cgnat_network:
            return True
    else:
        # Unique local IPv6: fc00::/7
        ula_network = ipaddress.ip_network("fc00::/7")
        if ip in ula_network:
            return True

    return False


def resolve_and_validate_host(hostname: str) -> List[str]:
    """
    Resolve hostname to A/AAAA addresses and reject private or internal ranges.

    This function MAY perform DNS/network calls at runtime, but tests must
    monkeypatch socket.getaddrinfo to avoid external lookups.
    """
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to resolve target hostname.",
        )

    ips: List[str] = []
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            # Skip unrecognized results.
            continue

        if _is_disallowed_ip(ip_obj):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Target resolves to a private or disallowed address.",
            )

        ips.append(ip_str)

    if not ips:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to resolve target hostname.",
        )

    return ips


def enforce_authorization(confirmed: bool) -> None:
    """
    Ensure the user has explicitly authorized scanning this target.
    """
    if not confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authorization required to scan this target.",
        )

