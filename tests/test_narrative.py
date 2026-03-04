from app.risk.narrative import generate_narrative


def test_generate_narrative_skips_without_key() -> None:
    scenario = "ransomware"
    annual_probability = 0.2
    expected_annual_loss = 1_000_000.0
    p50 = 100_000.0
    p95 = 2_000_000.0
    p99 = 5_000_000.0
    feature_notes = ["Example feature note"]
    recommendations = [
        {"title": "Improve backups", "why": "Reason", "expected_effect": "High", "implementation_notes": "Do X"}
    ]

    result = generate_narrative(
        scenario=scenario,
        annual_probability=annual_probability,
        expected_annual_loss=expected_annual_loss,
        p50=p50,
        p95=p95,
        p99=p99,
        feature_notes=feature_notes,
        top_recommendations=recommendations,
        openai_api_key=None,
    )

    assert result == {"status": "skipped_no_key"}

