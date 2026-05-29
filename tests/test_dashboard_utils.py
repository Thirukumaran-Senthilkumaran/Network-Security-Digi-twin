from dashboard_utils import calculate_dashboard_summary


def test_dashboard_summary_high_risk(high_risk_diff, high_risk_findings, high_risk_blast):
    summary = calculate_dashboard_summary(high_risk_diff, high_risk_findings, high_risk_blast)

    assert summary["overall_risk"] == "High"
    assert 50 <= summary["score"] <= 100
    assert summary["high_count"] == 3
    assert summary["affected_assets"] == 3
    assert summary["added_count"] == 1
    assert summary["modified_count"] == 2
    assert len(summary["score_drivers"]) > 0


def test_dashboard_summary_low_risk(low_risk_diff, low_risk_findings, low_risk_blast):
    summary = calculate_dashboard_summary(low_risk_diff, low_risk_findings, low_risk_blast)

    assert summary["overall_risk"] in {"Low", "Medium"}
    assert 0 <= summary["score"] <= 30
    assert summary["high_count"] == 0
    assert summary["affected_assets"] == 0
    assert summary["modified_count"] == 1


def test_dashboard_score_is_capped(high_risk_diff, high_risk_findings, high_risk_blast):
    summary = calculate_dashboard_summary(high_risk_diff, high_risk_findings * 5, high_risk_blast * 5)

    assert summary["score"] <= 100


def test_dashboard_score_drivers_have_expected_shape(high_risk_diff, high_risk_findings, high_risk_blast):
    summary = calculate_dashboard_summary(high_risk_diff, high_risk_findings, high_risk_blast)

    for item in summary["score_drivers"]:
        assert "driver" in item
        assert "points" in item
        assert isinstance(item["points"], int)