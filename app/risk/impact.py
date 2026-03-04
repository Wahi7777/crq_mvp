"""
Risk impact computations using scenario-specific cost engine.
"""

from __future__ import annotations

from typing import Dict

from app.risk.assumptions import ImpactAssumptions
from app.risk.cost_engine import compute_impact


def estimate_impact(
    firmographics: Dict[str, float],
    scenario: str,
    mode: str = "base",
) -> Dict[str, float]:
    """
    Estimate financial impact for a given scenario and firmographics.

    Returns a dict with:
      - total_loss: float
      - breakdown: mapping of category -> loss
    """
    assumptions = ImpactAssumptions(mode=mode)
    breakdown = compute_impact(firmographics, scenario, assumptions)
    total_loss = breakdown.pop("total_loss")
    return {"total_loss": total_loss, "breakdown": breakdown}


