from app.risk.exceedance import monte_carlo_exceedance


def _firmographics_fixture() -> dict:
    return {
        "revenue": 50_000_000.0,
        "employees": 500.0,
        "customers": 10_000.0,
        "pii_records": 500_000.0,
        "endpoints": 1000.0,
        "servers": 100.0,
        "working_days": 250.0,
    }


def test_exceedance_output_shape() -> None:
    firmo = _firmographics_fixture()
    result = monte_carlo_exceedance(firmo, "ransomware", annual_probability=0.2, n=500)

    assert result["n"] == 500
    assert "expected_annual_loss" in result
    assert "lec" in result
    lec = result["lec"]
    assert "x_loss" in lec and "y_exceed_prob" in lec
    assert len(lec["x_loss"]) == len(lec["y_exceed_prob"])


def test_exceedance_curve_monotonic() -> None:
    firmo = _firmographics_fixture()
    result = monte_carlo_exceedance(firmo, "data_breach", annual_probability=0.3, n=500)
    lec = result["lec"]
    x = lec["x_loss"]
    y = lec["y_exceed_prob"]

    # x should be sorted ascending, y should be non-increasing.
    assert all(x[i] <= x[i + 1] for i in range(len(x) - 1))
    assert all(y[i] >= y[i + 1] for i in range(len(y) - 1))


def test_percentiles_ordering() -> None:
    firmo = _firmographics_fixture()
    result = monte_carlo_exceedance(firmo, "ddos", annual_probability=0.4, n=800)

    p50 = result["p50"]
    p95 = result["p95"]
    p99 = result["p99"]

    assert p99 >= p95 >= p50

