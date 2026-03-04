from app.risk.likelihood import compute_likelihood


def _empty_features() -> dict:
    return {
        "attack_surface": {"num_subdomains": 0, "num_live_urls": 0, "num_open_ports": 0},
        "exposures": {
            "rdp_exposed": False,
            "smb_exposed": False,
            "ssh_exposed": False,
            "db_port_exposed": False,
            "admin_panel_signal": False,
        },
        "vuln_counts": {
            "nuclei_critical": 0,
            "nuclei_high": 0,
            "nuclei_medium": 0,
            "nuclei_low": 0,
        },
        "web_findings": {"zap_high": 0, "zap_medium": 0, "zap_low": 0},
    }


def _all_controls(score: float) -> list[float]:
    return [score] * 10


def test_monotonic_in_features_ransomware() -> None:
    scenario = "ransomware"
    controls = _all_controls(0.0)

    base = compute_likelihood(scenario, _empty_features(), controls)["annual_probability"]

    worse_features = _empty_features()
    worse_features["attack_surface"]["num_open_ports"] = 10
    worse_features["vuln_counts"]["nuclei_critical"] = 2
    worse_features["exposures"]["rdp_exposed"] = True

    worse = compute_likelihood(scenario, worse_features, controls)["annual_probability"]

    assert worse >= base


def test_monotonic_in_controls_ransomware() -> None:
    scenario = "ransomware"
    features = _empty_features()
    features["attack_surface"]["num_open_ports"] = 10
    features["vuln_counts"]["nuclei_critical"] = 2

    low_controls = _all_controls(0.0)
    high_controls = _all_controls(5.0)

    p_low = compute_likelihood(scenario, features, low_controls)["annual_probability"]
    p_high = compute_likelihood(scenario, features, high_controls)["annual_probability"]

    assert p_high <= p_low


def test_monotonic_in_features_data_breach() -> None:
    scenario = "data_breach"
    controls = _all_controls(0.0)

    base = compute_likelihood(scenario, _empty_features(), controls)["annual_probability"]

    worse_features = _empty_features()
    worse_features["attack_surface"]["num_open_ports"] = 5
    worse_features["vuln_counts"]["nuclei_high"] = 3
    worse_features["exposures"]["admin_panel_signal"] = True

    worse = compute_likelihood(scenario, worse_features, controls)["annual_probability"]

    assert worse >= base


def test_monotonic_in_controls_data_breach() -> None:
    scenario = "data_breach"
    features = _empty_features()
    features["vuln_counts"]["nuclei_high"] = 3

    low_controls = _all_controls(0.0)
    high_controls = _all_controls(5.0)

    p_low = compute_likelihood(scenario, features, low_controls)["annual_probability"]
    p_high = compute_likelihood(scenario, features, high_controls)["annual_probability"]

    assert p_high <= p_low

