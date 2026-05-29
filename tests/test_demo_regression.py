from parser_utils import parse_config_text
from diff_engine import compare_rules
from risk_engine import assess_risk
from blast_radius import estimate_blast_radius
from dashboard_utils import calculate_dashboard_summary
from decision_engine import generate_rollout_decision


HIGH_RISK_BASELINE = """access-list 100 deny tcp any host 192.168.1.30 eq 3389
access-list 100 permit udp any host 192.168.1.40 eq 53
access-list 100 deny ip any host 192.168.1.50
"""

HIGH_RISK_CHANGED = """access-list 100 permit tcp any host 192.168.1.30 eq 3389
access-list 100 permit udp any host 192.168.1.40 eq 53
access-list 100 permit ip any host 192.168.1.50
access-list 100 permit tcp any host 192.168.1.60 eq 22
"""

MEDIUM_RISK_BASELINE = """access-list 101 permit tcp 10.0.0.0/24 host 192.168.2.10 eq 8080
access-list 101 permit udp 10.0.0.0/24 host 192.168.2.20 eq 53
"""

MEDIUM_RISK_CHANGED = """access-list 101 permit tcp any host 192.168.2.10 eq 8080
access-list 101 permit udp 10.0.0.0/24 host 192.168.2.20 eq 53
"""

LOW_RISK_BASELINE = """access-list 102 permit tcp any host 192.168.3.10 eq 443
access-list 102 permit tcp any host 192.168.3.20 eq 22
"""

LOW_RISK_CHANGED = """access-list 102 permit tcp 10.0.0.0/24 host 192.168.3.10 eq 443
access-list 102 permit tcp 10.0.0.0/24 host 192.168.3.20 eq 22
"""


def run_pipeline(baseline_text, changed_text):
    baseline_result = parse_config_text(baseline_text)
    changed_result = parse_config_text(changed_text)

    baseline_rules = baseline_result["rules"]
    changed_rules = changed_result["rules"]

    diff_result = compare_rules(baseline_rules, changed_rules)
    risk_findings = assess_risk(diff_result)
    blast_radius_findings = estimate_blast_radius(diff_result)
    summary = calculate_dashboard_summary(diff_result, risk_findings, blast_radius_findings)
    decision = generate_rollout_decision(summary, risk_findings, blast_radius_findings)

    return {
        "baseline_result": baseline_result,
        "changed_result": changed_result,
        "baseline_rules": baseline_rules,
        "changed_rules": changed_rules,
        "diff_result": diff_result,
        "risk_findings": risk_findings,
        "blast_radius_findings": blast_radius_findings,
        "summary": summary,
        "decision": decision,
    }


def test_high_risk_demo_regression():
    result = run_pipeline(HIGH_RISK_BASELINE, HIGH_RISK_CHANGED)

    summary = result["summary"]
    decision = result["decision"]

    assert result["baseline_result"]["parser_confidence"] in {"High", "Medium"}
    assert result["changed_result"]["parser_confidence"] in {"High", "Medium"}

    assert summary["score"] >= 45
    assert summary["overall_risk"] == "High"
    assert summary["high_count"] >= 1
    assert summary["affected_assets"] >= 2
    assert decision["decision"] in {"Block Rollout", "Review Before Rollout"}

    # Stronger expectation for this specific scenario
    assert any(
        driver["driver"] in {"rdp_exposure", "ssh_exposure", "broad_ip_exposure", "any_to_any_ip_exposure"}
        for driver in summary["score_drivers"]
    )


def test_medium_risk_demo_regression():
    result = run_pipeline(MEDIUM_RISK_BASELINE, MEDIUM_RISK_CHANGED)

    summary = result["summary"]
    decision = result["decision"]

    assert result["baseline_result"]["parser_confidence"] in {"High", "Medium"}
    assert result["changed_result"]["parser_confidence"] in {"High", "Medium"}

    assert 15 <= summary["score"] < 45
    assert summary["overall_risk"] == "Medium"
    assert decision["decision"] == "Review Before Rollout"


def test_low_risk_demo_regression():
    result = run_pipeline(LOW_RISK_BASELINE, LOW_RISK_CHANGED)

    summary = result["summary"]
    decision = result["decision"]

    assert result["baseline_result"]["parser_confidence"] in {"High", "Medium"}
    assert result["changed_result"]["parser_confidence"] in {"High", "Medium"}

    assert summary["score"] < 15
    assert summary["overall_risk"] == "Low"
    assert decision["decision"] == "Low-Risk Change"