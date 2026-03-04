from app.risk.assumptions import ImpactAssumptions
from app.risk.cost_engine import compute_impact
from app.risk.impact import estimate_impact


def _firmographics_fixture() -> dict:
  return {
      "revenue": 100_000_000.0,
      "employees": 1000.0,
      "customers": 50_000.0,
      "pii_records": 1_000_000.0,
      "endpoints": 2000.0,
      "servers": 200.0,
      "working_days": 250.0,
  }


def test_ransomware_base_vs_stressed_total_loss_ordering() -> None:
  firmo = _firmographics_fixture()
  base = compute_impact(firmo, "ransomware", ImpactAssumptions(mode="base"))
  stressed = compute_impact(firmo, "ransomware", ImpactAssumptions(mode="stressed"))

  assert stressed["total_loss"] >= base["total_loss"]


def test_estimate_impact_structure() -> None:
  firmo = _firmographics_fixture()
  result = estimate_impact(firmo, "data_breach", mode="base")

  assert "total_loss" in result
  assert "breakdown" in result
  assert isinstance(result["breakdown"], dict)
  assert result["total_loss"] == sum(result["breakdown"].values())

