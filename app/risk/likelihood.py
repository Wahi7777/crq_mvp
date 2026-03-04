"""
Risk likelihood computations using a simple, monotone logistic model.
"""

from __future__ import annotations

import math
from typing import Any, Dict, List


SCENARIO_BASE_LOGITS: Dict[str, float] = {
    "ransomware": -1.5,
    "data_breach": -1.8,
    "ddos": -2.0,
}

# Simple weights for feature drivers (per scenario).
SCENARIO_WEIGHTS: Dict[str, Dict[str, float]] = {
    "ransomware": {
        "num_open_ports": 0.08,
        "nuclei_critical": 0.6,
        "nuclei_high": 0.35,
        "rdp_exposed": 0.9,
        "smb_exposed": 0.6,
        "db_port_exposed": 0.4,
    },
    "data_breach": {
        "num_open_ports": 0.05,
        "nuclei_critical": 0.7,
        "nuclei_high": 0.45,
        "admin_panel_signal": 0.5,
        "db_port_exposed": 0.6,
    },
    "ddos": {
        "num_live_urls": 0.03,
        "num_open_ports": 0.04,
        "nuclei_high": 0.25,
    },
}

# Per-control coefficients for risk reduction (all positive).
CONTROL_WEIGHTS: Dict[str, float] = {
    # Example control labels; the caller can map indices 0..5 as needed.
    "backups_and_recovery": 0.8,
    "patch_management": 0.7,
    "endpoint_protection": 0.6,
    "network_segmentation": 0.5,
    "multi_factor_auth": 0.7,
    "privileged_access_mgmt": 0.6,
    "email_filtering": 0.4,
    "security_monitoring": 0.6,
    "incident_response": 0.5,
    "employee_training": 0.4,
}

CONTROL_KEYS: List[str] = list(CONTROL_WEIGHTS.keys())


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def _control_effect(score: float, k: float = 0.6) -> float:
    """
    Diminishing-returns control effectiveness:
        eff = 1 - exp(-k * score), score in [0, 5].

    This is monotone increasing in score, so higher scores always reduce risk.
    """
    score_clamped = max(0.0, min(5.0, float(score)))
    return 1.0 - math.exp(-k * score_clamped)


def _extract_feature_value(scan_features: Dict[str, Any], path: List[str]) -> float:
    ctx: Any = scan_features
    for key in path:
        if not isinstance(ctx, dict):
            return 0.0
        ctx = ctx.get(key)
    try:
        return float(ctx) if ctx is not None else 0.0
    except (TypeError, ValueError):
        return 0.0


def _extract_bool(scan_features: Dict[str, Any], path: List[str]) -> bool:
    return bool(_extract_feature_value(scan_features, path))


def compute_likelihood(
    scenario: str,
    scan_features: Dict[str, Any],
    control_self_assessment: List[float],
) -> Dict[str, Any]:
    """
    Compute annual probability for a given scenario using a logistic model.

    The model is constructed to be monotone:
    - Worse scan features (higher counts, more exposures) only increase logit.
    - Better controls (higher scores) only decrease logit via positive weights.
    """
    if scenario not in SCENARIO_BASE_LOGITS:
        raise ValueError(f"Unsupported scenario: {scenario}")

    base_logit = SCENARIO_BASE_LOGITS[scenario]
    weights = SCENARIO_WEIGHTS[scenario]

    # Pull feature values from scan_features.
    attack_surface = scan_features.get("attack_surface") or {}
    exposures = scan_features.get("exposures") or {}
    vuln_counts = scan_features.get("vuln_counts") or {}

    # Flatten relevant features into a dict of numeric values.
    feature_values: Dict[str, float] = {
        "num_subdomains": float(attack_surface.get("num_subdomains", 0)),
        "num_live_urls": float(attack_surface.get("num_live_urls", 0)),
        "num_open_ports": float(attack_surface.get("num_open_ports", 0)),
        "rdp_exposed": 1.0 if exposures.get("rdp_exposed") else 0.0,
        "smb_exposed": 1.0 if exposures.get("smb_exposed") else 0.0,
        "db_port_exposed": 1.0 if exposures.get("db_port_exposed") else 0.0,
        "admin_panel_signal": 1.0 if exposures.get("admin_panel_signal") else 0.0,
        "nuclei_critical": float(vuln_counts.get("nuclei_critical", 0)),
        "nuclei_high": float(vuln_counts.get("nuclei_high", 0)),
        "nuclei_medium": float(vuln_counts.get("nuclei_medium", 0)),
        "nuclei_low": float(vuln_counts.get("nuclei_low", 0)),
    }

    # Exposure contribution: all weights are non-negative → monotone in features.
    exposure_logit = 0.0
    for name, w in weights.items():
        value = feature_values.get(name, 0.0)
        if value <= 0:
            continue
        exposure_logit += w * value

    # Control contribution: each control has a positive coefficient, and
    # eff(score) is monotone increasing → more controls always reduce risk.
    control_logit = 0.0
    for idx, key in enumerate(CONTROL_KEYS):
        weight = CONTROL_WEIGHTS[key]
        score = control_self_assessment[idx] if idx < len(control_self_assessment) else 0.0
        eff = _control_effect(score)
        control_logit += weight * eff

    total_logit = base_logit + exposure_logit - control_logit
    # Clamp probability to a reasonable band for presentation.
    # This ensures we never report vanishingly small scenario probabilities.
    annual_probability = float(_sigmoid(total_logit))
    annual_probability = max(0.02, min(0.99, annual_probability))

    # Driver breakdown.
    drivers: List[Dict[str, Any]] = []
    if exposure_logit != 0.0:
        for name, w in weights.items():
            value = feature_values.get(name, 0.0)
            if value <= 0:
                continue
            contrib = w * value
            if contrib == 0:
                continue
            drivers.append(
                {
                    "name": f"feature:{name}",
                    "direction": "up",
                    "contribution": float(contrib),
                }
            )

    if control_logit != 0.0:
        for idx, key in enumerate(CONTROL_KEYS):
            weight = CONTROL_WEIGHTS[key]
            score = control_self_assessment[idx] if idx < len(control_self_assessment) else 0.0
            eff = _control_effect(score)
            if eff <= 0:
                continue
            contrib = weight * eff
            if contrib == 0:
                continue
            drivers.append(
                {
                    "name": f"control:{key}",
                    "direction": "down",
                    "contribution": float(contrib),
                }
            )

    # Top controls to improve (lowest scores with highest weights first).
    control_summaries: List[Dict[str, Any]] = []
    for idx, key in enumerate(CONTROL_KEYS):
        score = control_self_assessment[idx] if idx < len(control_self_assessment) else 0.0
        control_summaries.append(
            {
                "key": key,
                "score": float(score),
                "weight": CONTROL_WEIGHTS[key],
            }
        )

    control_summaries.sort(key=lambda c: (c["score"], -c["weight"]))
    top_controls_to_improve: List[Dict[str, str]] = []
    for item in control_summaries[:3]:
        reason = f"Control '{item['key']}' has score {item['score']} with relatively high impact weight {item['weight']}."
        top_controls_to_improve.append({"control": item["key"], "reason": reason})

    return {
        "annual_probability": annual_probability,
        "drivers": drivers,
        "top_controls_to_improve": top_controls_to_improve,
    }


