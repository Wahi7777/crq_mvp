"""
Impact cost engine for different cyber scenarios.

Given firmographics, a scenario, and impact assumptions, this module
computes a deterministic total loss and category breakdown.
"""

from __future__ import annotations

from typing import Dict

from app.risk.assumptions import ImpactAssumptions


SCENARIO_CATEGORIES: Dict[str, Dict[str, bool]] = {
    "ransomware": {
        "business_interruption": True,
        "data_restoration": True,
        "incident_response": True,
        "legal_and_notification": True,
        "third_party": True,
        "extortion_and_ransom": True,
    },
    "data_breach": {
        "business_interruption": True,
        "data_restoration": True,
        "incident_response": True,
        "legal_and_notification": True,
        "third_party": True,
    },
    "ddos": {
        "business_interruption": True,
        "incident_response": True,
        "ddos_mitigation": True,
    },
}


def _clamp_non_negative(value: float) -> float:
    return max(0.0, float(value))


def compute_impact(
    firmographics: Dict[str, float],
    scenario: str,
    assumptions: ImpactAssumptions,
) -> Dict[str, float]:
    """
    Compute total impact and category breakdown for a given scenario.

    firmographics should contain:
      - revenue
      - employees
      - customers
      - pii_records
      - endpoints
      - servers
      - working_days
    """
    if scenario not in SCENARIO_CATEGORIES:
        raise ValueError(f"Unsupported scenario: {scenario}")

    revenue = _clamp_non_negative(firmographics.get("revenue", 0.0))
    customers = _clamp_non_negative(firmographics.get("customers", 0.0))
    pii_records = _clamp_non_negative(firmographics.get("pii_records", 0.0))
    endpoints = _clamp_non_negative(firmographics.get("endpoints", 0.0))
    servers = _clamp_non_negative(firmographics.get("servers", 0.0))
    working_days = _clamp_non_negative(firmographics.get("working_days", 0.0)) or 250.0

    categories_flags = SCENARIO_CATEGORIES[scenario]
    breakdown: Dict[str, float] = {}

    # Business interruption: revenue * days_pct * multiplier.
    if categories_flags.get("business_interruption"):
        bi_days = working_days * assumptions.business_interruption_days_pct
        bi_loss = revenue * (bi_days / working_days) * assumptions.business_interruption_revenue_multiplier
        breakdown["business_interruption"] = bi_loss

    # Data restoration: per PII record plus endpoint/server rebuild.
    if categories_flags.get("data_restoration"):
        data_loss = (
            pii_records * assumptions.data_restore_cost_per_record
            + endpoints * assumptions.endpoint_rebuild_cost
            + servers * assumptions.server_rebuild_cost
        )
        breakdown["data_restoration"] = data_loss

    # Incident response & forensics: scale with endpoints and servers.
    if categories_flags.get("incident_response"):
        ir_loss = 0.1 * endpoints * assumptions.endpoint_rebuild_cost + 0.1 * servers * assumptions.server_rebuild_cost
        breakdown["incident_response"] = ir_loss

    # Legal, regulatory and notification: per record, plus % of revenue.
    if categories_flags.get("legal_and_notification"):
        legal_notif_loss = (
            pii_records * (assumptions.legal_cost_per_record + assumptions.notification_cost_per_record)
            + revenue * assumptions.regulatory_fine_pct_revenue
        )
        breakdown["legal_and_notification"] = legal_notif_loss

    # Third party: per customer.
    if categories_flags.get("third_party"):
        third_party_loss = customers * assumptions.third_party_cost_per_customer
        breakdown["third_party"] = third_party_loss

    # Extortion and ransom: % of revenue.
    if categories_flags.get("extortion_and_ransom"):
        ransom_loss = revenue * assumptions.ransomware_ransom_pct_revenue
        breakdown["extortion_and_ransom"] = ransom_loss

    # DDoS mitigation: per working day impacted (reuse BI days assumption).
    if categories_flags.get("ddos_mitigation"):
        ddos_days = working_days * assumptions.business_interruption_days_pct
        ddos_loss = ddos_days * assumptions.ddos_mitigation_cost_per_day
        breakdown["ddos_mitigation"] = ddos_loss

    breakdown = {k: float(_clamp_non_negative(v)) for k, v in breakdown.items()}
    breakdown["total_loss"] = sum(breakdown.values())
    return breakdown

