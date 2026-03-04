from app.scanner.risk_features import extract_risk_features


def _sample_scan_result() -> dict:
    return {
        "subdomains": ["a.example.com", "b.example.com"],
        "live_urls": [
            "https://example.com",
            "https://admin.example.com/login",
        ],
        "open_ports": [
            {"host": "example.com", "port": 3389, "proto": "tcp", "service": "ms-wbt-server"},
            {"host": "example.com", "port": 22, "proto": "tcp", "service": "ssh"},
            {"host": "example.com", "port": 3306, "proto": "tcp", "service": "mysql"},
        ],
        "vulnerabilities": [
            {
                "tool": "nuclei",
                "severity": "critical",
                "name": "admin-panel-exposure",
                "matched": "https://admin.example.com/login",
                "tags": ["web", "panel"],
                "host": "admin.example.com",
                "url": "https://admin.example.com/login",
            },
            {
                "tool": "nuclei",
                "severity": "medium",
                "name": "some-medium-issue",
                "matched": "https://example.com",
                "tags": ["misc"],
                "host": "example.com",
                "url": "https://example.com",
            },
        ],
        "zap_findings": [
            {"risk": "High", "name": "XSS", "url": "https://example.com", "param": "q", "evidence": "payload"},
            {"risk": "Low", "name": "Info leak", "url": "https://example.com", "param": "", "evidence": "header"},
        ],
    }


def test_extract_risk_features_counts_and_flags() -> None:
    scan = _sample_scan_result()
    feats = extract_risk_features(scan)

    attack_surface = feats["attack_surface"]
    assert attack_surface["num_subdomains"] == 2
    assert attack_surface["num_live_urls"] == 2
    assert attack_surface["num_open_ports"] == 3

    exposures = feats["exposures"]
    assert exposures["rdp_exposed"] is True
    assert exposures["ssh_exposed"] is True
    assert exposures["db_port_exposed"] is True
    assert exposures["smb_exposed"] is False
    assert exposures["admin_panel_signal"] is True


def test_extract_risk_features_vuln_and_web_counts() -> None:
    scan = _sample_scan_result()
    feats = extract_risk_features(scan)

    vuln_counts = feats["vuln_counts"]
    assert vuln_counts["nuclei_critical"] == 1
    assert vuln_counts["nuclei_medium"] == 1
    assert vuln_counts["nuclei_high"] == 0
    assert vuln_counts["nuclei_low"] == 0

    web = feats["web_findings"]
    assert web["zap_high"] == 1
    assert web["zap_low"] == 1
    assert web["zap_medium"] == 0

    notes = feats["feature_notes"]
    # Ensure notes reflect key exposures without being empty.
    assert any("RDP" in n or "RDP" in n.upper() for n in notes)
    assert any("admin" in n.lower() for n in notes)

