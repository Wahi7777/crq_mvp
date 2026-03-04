"""
Derivation of risk features from scanner outputs for use by the likelihood model.
"""

from __future__ import annotations

from typing import Any, Dict, List


DB_PORTS = {1433, 1521, 3306, 5432, 27017}


def _lower_tags(tags: Any) -> List[str]:
    if isinstance(tags, list):
        return [str(t).lower() for t in tags]
    if isinstance(tags, str):
        return [t.strip().lower() for t in tags.split(",") if t.strip()]
    return []


def extract_risk_features(scan_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Convert a normalized scan_result from the outside-in scanner into
    structured risk features. This function is deliberately conservative and
    only uses data present in the scan_result payload.
    """
    subdomains = scan_result.get("subdomains") or []
    live_urls = scan_result.get("live_urls") or []
    open_ports = scan_result.get("open_ports") or []
    vulnerabilities = scan_result.get("vulnerabilities") or []
    zap_findings = scan_result.get("zap_findings") or []
    security_headers = (scan_result.get("security_headers") or {}).get("per_url") or []
    tls_info = (scan_result.get("tls") or {}).get("per_host") or []
    email_security = scan_result.get("email_security") or {}

    # Attack surface counts.
    num_subdomains = len(subdomains)
    num_live_urls = len(live_urls)
    num_open_ports = len(open_ports)

    # Exposure flags.
    rdp_exposed = False
    smb_exposed = False
    ssh_exposed = False
    db_port_exposed = False

    for port_info in open_ports:
        try:
            port = int(port_info.get("port", 0))
        except (TypeError, ValueError):
            continue
        if port == 3389:
            rdp_exposed = True
        elif port == 445:
            smb_exposed = True
        elif port == 22:
            ssh_exposed = True
        elif port in DB_PORTS:
            db_port_exposed = True

    # Nuclei severity counts.
    nuclei_critical = 0
    nuclei_high = 0
    nuclei_medium = 0
    nuclei_low = 0

    admin_panel_signal = False

    for vuln in vulnerabilities:
        severity = str(vuln.get("severity", "")).lower()
        if severity == "critical":
            nuclei_critical += 1
        elif severity == "high":
            nuclei_high += 1
        elif severity == "medium":
            nuclei_medium += 1
        elif severity == "low":
            nuclei_low += 1

        name = str(vuln.get("name", "")).lower()
        tags = _lower_tags(vuln.get("tags"))
        if (
            "panel" in tags
            or "admin" in tags
            or "login" in tags
            or "admin" in name
        ):
            admin_panel_signal = True

    # ZAP web findings counts (risk: High|Medium|Low|Info).
    zap_high = 0
    zap_medium = 0
    zap_low = 0

    for finding in zap_findings:
        risk = str(finding.get("risk", "")).lower()
        if risk == "high":
            zap_high += 1
        elif risk == "medium":
            zap_medium += 1
        elif risk == "low":
            zap_low += 1

    feature_notes: List[str] = []
    if rdp_exposed:
        feature_notes.append("RDP port 3389 reported open in scan results.")
    if smb_exposed:
        feature_notes.append("SMB port 445 reported open in scan results.")
    if db_port_exposed:
        feature_notes.append("Database-related port reported open in scan results.")
    if admin_panel_signal:
        feature_notes.append("Admin panel or login-related nuclei finding detected.")
    if nuclei_critical > 0:
        feature_notes.append(f"{nuclei_critical} critical nuclei finding(s) detected.")

    # Passive web security features.
    header_score = 0.0
    if security_headers:
        per_url_scores: List[float] = []
        for h in security_headers:
            present = 0
            total = 5
            if h.get("strict_transport_security"):
                present += 1
            if h.get("content_security_policy"):
                present += 1
            if h.get("x_frame_options"):
                present += 1
            if h.get("x_content_type_options"):
                present += 1
            if h.get("referrer_policy"):
                present += 1
            per_url_scores.append(present / total)
        if per_url_scores:
            header_score = sum(per_url_scores) / len(per_url_scores)

    http_present = any(
        isinstance(u, str) and u.lower().startswith("http://") for u in live_urls
    )

    # TLS security features.
    def _tls_version_score(version: Any) -> float:
        if not version:
            return 0.0
        v = str(version).upper()
        if "TLSV1.3" in v:
            return 1.0
        if "TLSV1.2" in v:
            return 0.7
        if "TLSV1.1" in v:
            return 0.3
        return 0.0

    tls_scores: List[float] = []
    cert_expiry_risk = False
    for entry in tls_info:
        if entry.get("tls_probe_failed"):
            tls_scores.append(0.0)
            continue
        tls_scores.append(_tls_version_score(entry.get("tls_version")))
        days = entry.get("cert_days_remaining")
        if isinstance(days, (int, float)) and days < 30:
            cert_expiry_risk = True

    tls_score = sum(tls_scores) / len(tls_scores) if tls_scores else 0.0

    # Email security score.
    email_score = 0.0
    if email_security.get("spf_present"):
        email_score += 0.4
    if email_security.get("dmarc_present"):
        email_score += 0.4
    if email_security.get("dkim_present"):
        email_score += 0.2

    # Passive feature notes.
    if not email_security.get("dmarc_present"):
        feature_notes.append("DMARC not detected.")
    if http_present:
        feature_notes.append("HTTP (unencrypted) endpoints detected.")
    if tls_score < 1.0 and tls_scores:
        feature_notes.append("TLS version below TLS1.3 on at least one host.")
    if cert_expiry_risk:
        feature_notes.append("TLS certificate expiring within 30 days.")
    # Check for missing CSP across any URL.
    if security_headers and any(not h.get("content_security_policy") for h in security_headers):
        feature_notes.append("Missing Content Security Policy header on at least one URL.")

    return {
        "attack_surface": {
            "num_subdomains": num_subdomains,
            "num_live_urls": num_live_urls,
            "num_open_ports": num_open_ports,
        },
        "exposures": {
            "rdp_exposed": rdp_exposed,
            "smb_exposed": smb_exposed,
            "ssh_exposed": ssh_exposed,
            "db_port_exposed": db_port_exposed,
            "admin_panel_signal": admin_panel_signal,
        },
        "vuln_counts": {
            "nuclei_critical": nuclei_critical,
            "nuclei_high": nuclei_high,
            "nuclei_medium": nuclei_medium,
            "nuclei_low": nuclei_low,
        },
        "web_findings": {
            "zap_high": zap_high,
            "zap_medium": zap_medium,
            "zap_low": zap_low,
        },
        "web_security": {
            "header_score": header_score,
            "http_present": http_present,
        },
        "tls_security": {
            "tls_score": tls_score,
            "cert_expiry_risk": cert_expiry_risk,
        },
        "email_security": {
            "email_score": email_score,
        },
        "feature_notes": feature_notes,
    }


