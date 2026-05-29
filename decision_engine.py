def generate_rollout_decision(summary, risk_findings=None, blast_radius_findings=None):
    """
    Uses weighted score + aligned structured score drivers.
    """
    risk_findings = risk_findings or []
    blast_radius_findings = blast_radius_findings or []

    overall_risk = str(summary.get("overall_risk", "Low"))
    score = int(summary.get("score", 0))
    high_count = int(summary.get("high_count", 0))
    medium_count = int(summary.get("medium_count", 0))
    affected_assets = int(summary.get("affected_assets", 0))
    added_count = int(summary.get("added_count", 0))
    modified_count = int(summary.get("modified_count", 0))
    score_drivers = summary.get("score_drivers", [])

    driver_names = {str(item.get("driver", "")) for item in score_drivers}

    def has_driver(*names):
        return any(name in driver_names for name in names)

    # Hard block conditions
    if has_driver("any_to_any_ip_exposure"):
        return {
            "decision": "Block Rollout",
            "reason": "Any-to-any IP exposure was detected, which creates unrestricted network reachability."
        }

    if has_driver("broad_ip_exposure") and score >= 45:
        return {
            "decision": "Block Rollout",
            "reason": "Broad IP reachability was introduced and materially increases segmentation risk."
        }

    if has_driver("rdp_exposure", "ssh_exposure", "public_admin_exposure") and has_driver("public_source_exposure"):
        return {
            "decision": "Block Rollout",
            "reason": "Sensitive administrative access appears reachable from broad or public source scope."
        }

    if has_driver("deny_to_allow_transition") and high_count >= 1 and score >= 45:
        return {
            "decision": "Block Rollout",
            "reason": "A previously blocked path was opened and the weighted risk score is high."
        }

    if high_count >= 2:
        return {
            "decision": "Block Rollout",
            "reason": "Multiple high-severity findings were detected in the proposed change."
        }

    if score >= 70:
        return {
            "decision": "Block Rollout",
            "reason": "The weighted risk score is extremely high and indicates strong rollout risk."
        }

    if overall_risk == "High" and affected_assets >= 2:
        return {
            "decision": "Block Rollout",
            "reason": "High-risk changes affect multiple assets and should not proceed without remediation."
        }

    # Review conditions
    if score >= 40:
        return {
            "decision": "Review Before Rollout",
            "reason": "The weighted risk score indicates material risk that should be reviewed before deployment."
        }

    if overall_risk == "High":
        return {
            "decision": "Review Before Rollout",
            "reason": "High-risk changes were detected and require validation before rollout."
        }

    if medium_count >= 2:
        return {
            "decision": "Review Before Rollout",
            "reason": "Multiple medium-risk findings were detected and should be reviewed before deployment."
        }

    if affected_assets >= 2 and (added_count > 0 or modified_count > 0):
        return {
            "decision": "Review Before Rollout",
            "reason": "The change affects multiple assets and should be validated before rollout."
        }

    if has_driver("source_scope_widened", "source_widened_to_any", "destination_scope_widened", "protocol_widened", "service_scope_widened"):
        return {
            "decision": "Review Before Rollout",
            "reason": "Access scope appears to have widened and should be validated before deployment."
        }

    if has_driver("high_blast_radius", "multiple_high_blast_radius"):
        return {
            "decision": "Review Before Rollout",
            "reason": "Blast radius indicates meaningful downstream impact and should be validated before rollout."
        }

    if overall_risk == "Medium":
        return {
            "decision": "Review Before Rollout",
            "reason": "Moderate-risk changes were detected. Validation and restricted rollout are recommended."
        }

    # Low-risk / safe
    if score <= 10 and high_count == 0 and affected_assets <= 1:
        return {
            "decision": "Low-Risk Change",
            "reason": "Only limited or narrowing changes were detected and no major exposure patterns were found."
        }

    return {
        "decision": "Low-Risk Change",
        "reason": "No major exposure patterns were detected in the current comparison."
    }