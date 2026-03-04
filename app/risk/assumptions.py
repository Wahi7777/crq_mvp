"""
Impact modelling assumptions for base vs stressed modes.

These constants encode category-specific multipliers and caps that are used
by the impact cost engine. Values are placeholders that can be calibrated
later to match actuarial views, but the structure is stable.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ImpactAssumptions:
    mode: str = "base"  # "base" or "stressed"

    # Revenue-driven impacts (per year).
    business_interruption_days_pct: float = 0.10
    business_interruption_revenue_multiplier: float = 0.5

    # Data and recovery.
    data_restore_cost_per_record: float = 0.5
    endpoint_rebuild_cost: float = 500.0
    server_rebuild_cost: float = 3000.0

    # Legal, regulatory, and notification.
    legal_cost_per_record: float = 0.2
    notification_cost_per_record: float = 1.0

    # Third-party and fines.
    third_party_cost_per_customer: float = 5.0
    regulatory_fine_pct_revenue: float = 0.02

    # Extortion and negotiation.
    ransomware_ransom_pct_revenue: float = 0.03

    # DDoS mitigation per working day.
    ddos_mitigation_cost_per_day: float = 20_000.0

    def __post_init__(self) -> None:
        mode = self.mode.lower()
        if mode not in ("base", "stressed"):
            raise ValueError(f"Unsupported assumptions mode: {self.mode}")

        if mode == "stressed":
            # Stressed view: higher severities and longer interruptions.
            self.business_interruption_days_pct = 0.20
            self.business_interruption_revenue_multiplier = 0.8
            self.data_restore_cost_per_record *= 2.0
            self.endpoint_rebuild_cost *= 1.5
            self.server_rebuild_cost *= 1.5
            self.legal_cost_per_record *= 2.0
            self.notification_cost_per_record *= 1.5
            self.third_party_cost_per_customer *= 2.0
            self.regulatory_fine_pct_revenue *= 1.5
            self.ransomware_ransom_pct_revenue *= 1.5
            self.ddos_mitigation_cost_per_day *= 1.5

