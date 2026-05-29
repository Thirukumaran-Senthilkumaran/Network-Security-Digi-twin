from parser_utils import parse_config_text, detect_format_type
from diff_engine import compare_rules
from risk_engine import assess_risk
from blast_radius import estimate_blast_radius
from acl_sequence_engine import detect_acl_sequence_warnings
from dashboard_utils import calculate_dashboard_summary
from recommendation_engine import generate_recommendations
from decision_engine import generate_rollout_decision
from report_utils import summarize_protocols, get_highest_concern, get_decision_drivers


def calculate_parser_confidence(baseline_result, changed_result):
    if baseline_result["parser_confidence"] == "High" and changed_result["parser_confidence"] == "High":
        return "High"

    if (
        baseline_result["parser_confidence"] in ["High", "Medium"]
        and changed_result["parser_confidence"] in ["High", "Medium"]
    ):
        return "Medium"

    return "Low"


def run_analysis_pipeline(baseline_text, changed_text):
    """
    End-to-end analysis pipeline.

    Returns:
        {
            "baseline_result": ...,
            "changed_result": ...,
            "analysis": {...} or None,
            "errors": [...]
        }
    """
    baseline_result = parse_config_text(baseline_text)
    changed_result = parse_config_text(changed_text)

    baseline_rules = baseline_result["rules"]
    changed_rules = changed_result["rules"]

    errors = []
    if not baseline_rules:
        errors.append("No supported baseline rules were detected. Check the baseline file format.")
    if not changed_rules:
        errors.append("No supported changed rules were detected. Check the changed file format.")

    if errors:
        return {
            "baseline_result": baseline_result,
            "changed_result": changed_result,
            "analysis": None,
            "errors": errors,
        }

    diff_result = compare_rules(baseline_rules, changed_rules)
    risk_findings = assess_risk(diff_result)
    blast_radius_findings = estimate_blast_radius(diff_result)
    acl_sequence_warnings = detect_acl_sequence_warnings(changed_rules)
    dashboard_summary = calculate_dashboard_summary(diff_result, risk_findings, blast_radius_findings)
    recommendations = generate_recommendations(risk_findings, blast_radius_findings)
    rollout_decision = generate_rollout_decision(dashboard_summary, risk_findings, blast_radius_findings)

    detected_format = detect_format_type(baseline_rules + changed_rules)
    protocol_summary = summarize_protocols(baseline_rules, changed_rules)
    highest_concern = get_highest_concern(risk_findings, blast_radius_findings, acl_sequence_warnings)
    decision_drivers = get_decision_drivers(diff_result, risk_findings, blast_radius_findings, acl_sequence_warnings)
    parser_confidence = calculate_parser_confidence(baseline_result, changed_result)

    analysis = {
        "baseline_rules": baseline_rules,
        "changed_rules": changed_rules,
        "diff_result": diff_result,
        "risk_findings": risk_findings,
        "blast_radius_findings": blast_radius_findings,
        "acl_sequence_warnings": acl_sequence_warnings,
        "dashboard_summary": dashboard_summary,
        "recommendations": recommendations,
        "rollout_decision": rollout_decision,
        "detected_format": detected_format,
        "protocol_summary": protocol_summary,
        "highest_concern": highest_concern,
        "decision_drivers": decision_drivers,
        "parser_confidence": parser_confidence,
    }

    return {
        "baseline_result": baseline_result,
        "changed_result": changed_result,
        "analysis": analysis,
        "errors": [],
    }