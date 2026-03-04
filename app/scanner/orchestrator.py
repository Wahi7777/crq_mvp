from __future__ import annotations

import datetime as dt
import socket
import ssl
from typing import Any, Dict, Iterable, List
from urllib.parse import urlparse

from app.scanner.parsers import (
    parse_amass_lines,
    parse_httpx_json_lines,
    parse_httpx_lines,
)
from app.scanner.tools import (
    get_tool_version,
    run_amass_enum,
    run_httpx,
    check_email_security,
)


def _now() -> dt.datetime:
    return dt.datetime.utcnow().replace(tzinfo=dt.timezone.utc)


def _iso(dt_value: dt.datetime) -> str:
    return dt_value.isoformat().replace("+00:00", "Z")


def _collect_hosts_from_urls(urls: Iterable[str]) -> List[str]:
    hosts: List[str] = []
    for url in urls:
        parsed = urlparse(url)
        if parsed.hostname:
            hosts.append(parsed.hostname)
    return sorted(set(hosts))


def _probe_tls(hosts: Iterable[str], timeout: float = 5.0) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    seen: set[str] = set()
    context = ssl.create_default_context()
    for host in hosts:
        if host in seen:
            continue
        seen.add(host)
        entry: Dict[str, Any] = {
            "host": host,
            "tls_probe_failed": True,
            "tls_version": None,
            "cert_issuer": None,
            "cert_days_remaining": None,
        }
        try:
            with socket.create_connection((host, 443), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    entry["tls_version"] = ssock.version()
                    cert = ssock.getpeercert()
                    issuer = cert.get("issuer")
                    entry["cert_issuer"] = issuer
                    not_after = cert.get("notAfter")
                    if not_after:
                        try:
                            # Format like 'Jun  1 12:00:00 2026 GMT'
                            exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            exp = exp.replace(tzinfo=dt.timezone.utc)
                            delta = exp - _now()
                            entry["cert_days_remaining"] = delta.days
                        except Exception:
                            entry["cert_days_remaining"] = None
                    entry["tls_probe_failed"] = False
        except Exception:
            entry["tls_probe_failed"] = True
        results.append(entry)
    return results


def _analyze_security_headers(urls: Iterable[str], timeout: float = 5.0) -> List[Dict[str, Any]]:
    import http.client

    results: List[Dict[str, Any]] = []
    for url in urls:
        parsed = urlparse(url)
        if not parsed.scheme or not parsed.hostname:
            continue
        headers = {}
        try:
            conn_class = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            conn = conn_class(parsed.hostname, port=port, timeout=timeout)
            path = parsed.path or "/"
            conn.request("HEAD", path)
            resp = conn.getresponse()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            conn.close()
        except Exception:
            headers = {}

        def has_header(name: str) -> bool:
            return name.lower() in headers

        results.append(
            {
                "url": url,
                "strict_transport_security": has_header("strict-transport-security"),
                "content_security_policy": has_header("content-security-policy"),
                "x_frame_options": has_header("x-frame-options"),
                "x_content_type_options": has_header("x-content-type-options"),
                "referrer_policy": has_header("referrer-policy"),
                "permissions_policy": has_header("permissions-policy"),
            }
        )
    return results


def run_outside_in_scan(target_ctx: Dict[str, Any], profile: str = "passive") -> Dict[str, Any]:
    """
    SAFE PASSIVE outside-in scan.

    Pipeline:
      1) amass (passive DNS)
      2) httpx (HTTP metadata)
      3) HTTP security headers
      4) TLS inspection
      5) DNS email security checks
    """
    hostname = target_ctx.get("hostname")
    canonical_url = target_ctx.get("canonical_url") or f"https://{hostname}"
    registrable_domain = target_ctx.get("registrable_domain") or hostname

    started_at = _now()
    durations: Dict[str, float] = {"amass": 0.0, "httpx": 0.0, "headers": 0.0, "tls": 0.0, "email": 0.0}
    tool_versions: Dict[str, str] = {}
    skipped_tools: List[Dict[str, str]] = []

    # Resolve tool versions/paths up front (best-effort) for passive tools only.
    version_specs = {
        "amass": ("amass", ["-version"]),
        "httpx": ("httpx", ["-version"]),
    }
    for tool_name, (binary, args) in version_specs.items():
        ver = get_tool_version(binary, version_args=args)
        if ver:
            tool_versions[tool_name] = ver
        else:
            skipped_tools.append({"tool": tool_name, "reason": "not installed"})

    subdomains: List[str] = []
    live_urls: List[str] = []
    http_metadata: List[Dict[str, Any]] = []

    # 1) amass on registrable_domain.
    t0 = _now()
    amass_res = run_amass_enum(registrable_domain)
    durations["amass"] = (_now() - t0).total_seconds()
    if amass_res.get("skipped"):
        skipped_tools.append({"tool": "amass", "reason": str(amass_res.get("reason"))})
    else:
        subdomains = parse_amass_lines(amass_res.get("lines", []))

    # 2) httpx on subdomains + root hostname.
    httpx_hosts = set(subdomains)
    if hostname:
        httpx_hosts.add(hostname)
    t0 = _now()
    httpx_res = run_httpx(httpx_hosts)
    durations["httpx"] = (_now() - t0).total_seconds()
    if httpx_res.get("skipped"):
        skipped_tools.append({"tool": "httpx", "reason": str(httpx_res.get("reason"))})
    else:
        lines = httpx_res.get("lines", [])
        live_urls = parse_httpx_lines(lines)
        http_metadata = parse_httpx_json_lines(lines)

    # 3) HTTP security header analysis.
    t0 = _now()
    security_headers = _analyze_security_headers(live_urls)
    durations["headers"] = (_now() - t0).total_seconds()

    # 4) TLS inspection.
    t0 = _now()
    tls_hosts = _collect_hosts_from_urls(live_urls)
    tls_info = _probe_tls(tls_hosts)
    durations["tls"] = (_now() - t0).total_seconds()

    # 5) DNS email security checks (SPF/DMARC, optional DKIM).
    t0 = _now()
    email_security = check_email_security(registrable_domain)
    durations["email"] = (_now() - t0).total_seconds()

    ended_at = _now()

    return {
        "target": {
            "hostname": hostname,
            "canonical_url": canonical_url,
            "registrable_domain": registrable_domain,
        },
        "subdomains": sorted(set(subdomains)),
        "live_urls": sorted(set(live_urls)),
        "http_metadata": http_metadata,
        "security_headers": {"per_url": security_headers},
        "tls": {"per_host": tls_info},
        "email_security": email_security,
        "open_ports": [],
        "vulnerabilities": [],
        "zap_findings": [],
        "scan_metadata": {
            "profile": "passive",
            "started_at": _iso(started_at),
            "ended_at": _iso(ended_at),
            "durations_sec": durations,
            "tool_versions": tool_versions,
            "skipped_tools": skipped_tools,
        },
    }


