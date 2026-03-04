"""
Loss exceedance calculations (e.g. loss exceedance curves) via Monte Carlo.
"""

from __future__ import annotations

import math
import random
from typing import Dict, List, Sequence

from app.risk.assumptions import ImpactAssumptions
from app.risk.cost_engine import compute_impact


def _triangular_sample(base: float, stressed: float) -> float:
    """
    Sample a single value between base and stressed using a triangular
    distribution with mode at the midpoint.
    """
    low = min(base, stressed)
    high = max(base, stressed)
    mode = (base + stressed) / 2.0
    return random.triangular(low, high, mode)


def _quantile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    sorted_vals = sorted(values)
    idx = (len(sorted_vals) - 1) * q
    lower = math.floor(idx)
    upper = math.ceil(idx)
    if lower == upper:
        return sorted_vals[int(idx)]
    frac = idx - lower
    return sorted_vals[lower] * (1 - frac) + sorted_vals[upper] * frac


def monte_carlo_exceedance(
    firmographics: Dict[str, float],
    scenario: str,
    annual_probability: float,
    n: int = 10_000,
) -> Dict[str, object]:
    """
    Run a Monte Carlo simulation of annual loss.

    - For each iteration, sample impact assumptions between base and stressed
      using triangular distributions per parameter.
    - Compute impact total_loss.
    - Combine with likelihood p to produce unconditional annual loss samples:
        with probability (1-p): 0
        with probability p: sampled loss
    """
    n = max(1, int(n))
    p = max(0.0, min(1.0, float(annual_probability)))

    base_assump = ImpactAssumptions(mode="base")
    stressed_assump = ImpactAssumptions(mode="stressed")

    samples: List[float] = []
    for _ in range(n):
        # Draw assumptions per parameter.
        a = ImpactAssumptions(mode="base")
        for field in a.__dataclass_fields__:  # type: ignore[attr-defined]
            if field == "mode":
                continue
            base_val = getattr(base_assump, field)
            stressed_val = getattr(stressed_assump, field)
            sampled_val = _triangular_sample(base_val, stressed_val)
            setattr(a, field, sampled_val)

        # Compute conditional loss severity.
        impact = compute_impact(firmographics, scenario, a)
        loss = float(impact.get("total_loss", 0.0))

        # Apply Bernoulli(p) occurrence.
        if random.random() < p:
            samples.append(loss)
        else:
            samples.append(0.0)

    expected_annual_loss = float(sum(samples) / n)

    # For tail metrics (p50/p95/p99), use the distribution conditional on loss > 0.
    positive_samples = [s for s in samples if s > 0]
    if positive_samples:
        p50 = float(_quantile(positive_samples, 0.5))
        p95 = float(_quantile(positive_samples, 0.95))
        p99 = float(_quantile(positive_samples, 0.99))
    else:
        p50 = p95 = p99 = 0.0

    # Build a simple loss exceedance curve.
    sorted_losses = sorted(samples)
    x_loss: List[float] = []
    y_exceed: List[float] = []
    total = len(sorted_losses)
    for i, loss in enumerate(sorted_losses):
        # Unique x points only.
        if x_loss and loss == x_loss[-1]:
            continue
        prob_exceed = float((total - i) / total)
        x_loss.append(loss)
        y_exceed.append(prob_exceed)

    return {
        "n": n,
        "expected_annual_loss": expected_annual_loss,
        "p50": p50,
        "p95": p95,
        "p99": p99,
        "lec": {
            "x_loss": x_loss,
            "y_exceed_prob": y_exceed,
        },
    }


