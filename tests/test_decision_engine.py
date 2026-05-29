from dashboard_utils import calculate_dashboard_summary
from decision_engine import generate_rollout_decision


def test_decision_engine_blocks_high_risk(high_risk_diff, high_risk_findings, high_risk_blast):
    summary = calculate_dashboard_summary(high_risk_diff, high_risk_findings, high_risk_blast)
    decision = generate_rollout_decision(summary, high_risk_findings, high_risk_blast)

    assert decision["decision"] in {"Block Rollout", "Review Before Rollout"}
    assert "reason" in decision
    assert isinstance(decision["reason"], str)
    assert len(decision["reason"]) > 0


def test_decision_engine_low_risk(low_risk_diff, low_risk_findings, low_risk_blast):
    summary = calculate_dashboard_summary(low_risk_diff, low_risk_findings, low_risk_blast)
    decision = generate_rollout_decision(summary, low_risk_findings, low_risk_blast)

    assert decision["decision"] in {"Low-Risk Change", "Review Before Rollout"}
    assert "reason" in decision


def test_decision_engine_any_to_any_blocks():
    summary = {
        "overall_risk": "High",
        "score": 80,
        "high_count": 1,
        "medium_count": 0,
        "affected_assets": 3,
        "added_count": 1,
        "modified_count": 1,
        "removed_count": 0,
        "score_drivers": [
            {"driver": "any_to_any_ip_exposure", "points": 50}
        ],
    }

    decision = generate_rollout_decision(summary, [], [])

    assert decision["decision"] == "Block Rollout"


def test_decision_engine_broad_ip_review_or_block():
    summary = {
        "overall_risk": "High",
        "score": 55,
        "high_count": 1,
        "medium_count": 1,
        "affected_assets": 2,
        "added_count": 1,
        "modified_count": 1,
        "removed_count": 0,
        "score_drivers": [
            {"driver": "broad_ip_exposure", "points": 35}
        ],
    }

    decision = generate_rollout_decision(summary, [], [])

    assert decision["decision"] in {"Block Rollout", "Review Before Rollout"}