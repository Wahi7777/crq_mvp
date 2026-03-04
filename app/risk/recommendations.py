"""
Generate remediation and risk treatment recommendations.

This module combines:
- scan-derived features
- likelihood model
- impact exceedance (p95 annual loss)
to prioritise controls and overlay critical "must-fix" actions.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.risk.exceedance import monte_carlo_exceedance
from app.risk.likelihood import CONTROL_KEYS, compute_likelihood


CONTROL_TITLES: Dict[str, str] = {
    "backups_and_recovery": "Strengthen backups and recovery",
    "patch_management": "Improve vulnerability and patch management",
    "endpoint_protection": "Harden endpoint protection",
    "network_segmentation": "Tighten network segmentation",
    "multi_factor_auth": "Enforce multi-factor authentication",
    "privileged_access_mgmt": "Strengthen privileged access management",
    "email_filtering": "Enhance email and phishing filtering",
    "security_monitoring": "Improve security monitoring and alerting",
    "incident_response": "Improve incident response readiness",
    "employee_training": "Enhance security awareness training",
}


def _effect_label(delta: float, baseline: float) -> str:
    if baseline <= 0.0 or delta <= 0.0:
        return "Low"
    ratio = delta / baseline
    if ratio >= 0.25:
        return "High"
    if ratio >= 0.05:
        return "Med"
    return "Low"


def _control_why(key: str) -> str:
    if key == "backups_and_recovery":
        return "Backups and tested recovery procedures directly limit the financial impact of destructive attacks."
    if key == "patch_management":
        return "Reducing unpatched vulnerabilities lowers the chance of successful exploitation across the attack surface."
    if key == "endpoint_protection":
        return "Endpoint hardening and EDR reduce the likelihood that commodity malware and ransomware succeed."
    if key == "network_segmentation":
        return "Segmentation makes lateral movement and blast radius expansion significantly harder for attackers."
    if key == "multi_factor_auth":
        return "MFA materially reduces account takeover risk, especially for admin and remote access paths."
    if key == "privileged_access_mgmt":
        return "Strong PAM limits how far an attacker can go even after an initial foothold."
    if key == "email_filtering":
        return "Better email controls reduce phishing-based initial access, a major driver for ransomware and breaches."
    if key == "security_monitoring":
        return "Monitoring and alerting improve early detection, reducing dwell time and loss severity."
    if key == "incident_response":
        return "A rehearsed IR capability shortens containment and recovery time during real incidents."
    if key == "employee_training":
        return "Training lowers the odds that users fall for basic social engineering and phishing attempts."
    return "Improving this control reduces likelihood or impact for the selected scenario."


def _dmarch_signal_from_scan(scan_result: Optional[Dict[str, Any]]) -> bool:
    if not scan_result:
        return False
    vulns = scan_result.get("vulnerabilities") or []
    for v in vulns:
        name = str(v.get("name", "")).lower()
        if "dmarc" in name:
            return True
        tags = v.get("tags", [])
        tag_str = ",".join(str(t).lower() for t in tags)
        if "dmarc" in tag_str:
            return True
    return False


def generate_recommendations(
    scenario: str,
    firmographics: Dict[str, float],
    scan_features: Dict[str, Any],
    control_self_assessment: List[float],
    exceedance_n: int = 5_000,
    scan_result: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Generate ranked recommendations based on:
    - p95 annual loss (baseline)
    - marginal effect of improving each control by +1 (capped at 5)
    - scan-driven must-fix overlays
    """
    # 1) Baseline likelihood and p95 impact.
    baseline = compute_likelihood(scenario, scan_features, control_self_assessment)
    p_baseline = baseline["annual_probability"]

    mc_baseline = monte_carlo_exceedance(
        firmographics, scenario, annual_probability=p_baseline, n=exceedance_n
    )
    baseline_p95 = float(mc_baseline["p95"])

    # 2) Marginal effect per control (+1 step).
    control_deltas: List[Dict[str, Any]] = []
    for idx, key in enumerate(CONTROL_KEYS):
        scores_new = list(control_self_assessment)
        current = scores_new[idx] if idx < len(scores_new) else 0.0
        if current >= 5.0:
            continue
        scores_new[idx] = min(5.0, current + 1.0)

        new = compute_likelihood(scenario, scan_features, scores_new)
        p_new = new["annual_probability"]

        mc_new = monte_carlo_exceedance(
            firmographics, scenario, annual_probability=p_new, n=exceedance_n
        )
        new_p95 = float(mc_new["p95"])
        delta = max(0.0, baseline_p95 - new_p95)

        control_deltas.append(
            {
                "key": key,
                "delta": delta,
                "baseline_p95": baseline_p95,
                "new_p95": new_p95,
            }
        )

    control_deltas.sort(key=lambda x: x["delta"], reverse=True)

    recommendations: List[Dict[str, Any]] = []

    # 3) Top 3 control-based recommendations.
    for entry in control_deltas[:3]:
        key = entry["key"]
        title = CONTROL_TITLES.get(key, key.replace("_", " ").title())
        effect_label = _effect_label(entry["delta"], entry["baseline_p95"])
        why = _control_why(key)
        impl = f"Increase the self-assessed maturity for '{key}' by at least one step (towards 5/5) with concrete projects over the next 6–12 months."
        recommendations.append(
            {
                "title": title,
                "why": why,
                "expected_effect": effect_label,
                "implementation_notes": impl,
            }
        )

    # 4) Scan-driven must-fix overlays.
    exposures = scan_features.get("exposures") or {}
    vuln_counts = scan_features.get("vuln_counts") or {}

    def _add_overlay(title: str, why: str, effect: str, impl: str) -> None:
        if any(r["title"] == title for r in recommendations):
            return
        recommendations.append(
            {
                "title": title,
                "why": why,
                "expected_effect": effect,
                "implementation_notes": impl,
            }
        )

    if exposures.get("rdp_exposed"):
        _add_overlay(
            "Restrict and harden RDP exposure",
            "External RDP exposure is a common ransomware entry point and should be tightly controlled.",
            "High",
            "Terminate direct RDP from the internet where possible; otherwise, enforce MFA on all RDP access, tunnel over a VPN with strong auth, and restrict source IPs via allowlists.",
        )

    if vuln_counts.get("nuclei_critical", 0) > 0:
        _add_overlay(
            "Patch or mitigate critical vulnerabilities first",
            "The scan identified one or more critical vulnerabilities that attackers can reliably exploit.",
            "High",
            "Prioritise emergency patching or compensating controls for all critical findings before broader hardening; track them in a dedicated remediation plan with owners and due dates.",
        )

    if _dmarch_signal_from_scan(scan_result):
        _add_overlay(
            "Implement DMARC, SPF, and DKIM for outbound email",
            "Missing DMARC/SPF/DKIM weakens protection against spoofed email and phishing that appears to come from your domain.",
            "Med",
            "Publish SPF and DMARC records in DNS with an initial 'p=none' policy, enable DKIM signing on outbound mail, then gradually move DMARC towards 'quarantine' or 'reject' after monitoring.",
        )

    return recommendations


