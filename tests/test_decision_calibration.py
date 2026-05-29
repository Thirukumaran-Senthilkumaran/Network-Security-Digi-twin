from dashboard_utils import calculate_dashboard_summary
from decision_engine import generate_rollout_decision


def test_score_band_low_maps_to_low_risk_change():
    diff_result = {
        "added": [],
        "removed": [],
        "modified": [
            {
                "rule_id": "102_1",
                "before": {
                    "action": "allow",
                    "source": "any",
                    "destination": "192.168.3.10",
                    "port": "443",
                    "protocol": "tcp",
                },
                "after": {
                    "action": "allow",
                    "source": "10.0.0.0/24",
                    "destination": "192.168.3.10",
                    "port": "443",
                    "protocol": "tcp",
                },
                "change_category": "restricted_access",
                "change_flags": ["source_narrowed"],
            }
        ],
    }

    risk_findings = []
    blast_radius_findings = []

    summary = calculate_dashboard_summary(diff_result, risk_findings, blast_radius_findings)
    decision = generate_rollout_decision(summary, risk_findings, blast_radius_findings)

    assert summary["score"] < 15
    assert summary["overall_risk"] == "Low"
    assert decision["decision"] == "Low-Risk Change"


def test_score_band_medium_maps_to_review():
    diff_result = {
        "added": [],
        "removed": [],
        "modified": [
            {
                "rule_id": "101_1",
                "before": {
                    "action": "allow",
                    "source": "10.0.0.0/24",
                    "destination": "192.168.2.10",
                    "port": "8080",
                    "protocol": "tcp",
                },
                "after": {
                    "action": "allow",
                    "source": "any",
                    "destination": "192.168.2.10",
                    "port": "8080",
                    "protocol": "tcp",
                },
                "change_category": "broadened_access",
                "change_flags": ["source_widened"],
            }
        ],
    }

    risk_findings = [
        {
            "severity": "Medium",
            "rule_id": "101_1",
            "issue": "Source scope widened",
            "details": "Rule 101_1 widened source scope for access to 192.168.2.10.",
            "why_it_matters": "This broadens who can reach the destination.",
            "finding_code": "source_scope_widened",
        }
    ]

    blast_radius_findings = [
        {
            "rule_id": "101_1",
            "impact_level": "Medium",
            "affected_asset": "192.168.2.10",
            "exposure_type": "Broader source scope exposure",
            "blast_radius": "Larger source population can now reach the destination",
            "summary": "192.168.2.10 is now reachable from a broader source scope.",
            "why_it_matters": "This expands who can reach the destination.",
            "exposure_code": "source_scope_widened",
        }
    ]

    summary = calculate_dashboard_summary(diff_result, risk_findings, blast_radius_findings)
    decision = generate_rollout_decision(summary, risk_findings, blast_radius_findings)

    assert 15 <= summary["score"] < 45
    assert summary["overall_risk"] == "Medium"
    assert decision["decision"] == "Review Before Rollout"


def test_score_band_high_maps_to_block_or_review():
    diff_result = {
        "added": [
            {
                "rule_id": "100_4",
                "action": "allow",
                "source": "any",
                "destination": "192.168.1.60",
                "port": "22",
                "protocol": "tcp",
            }
        ],
        "removed": [],
        "modified": [
            {
                "rule_id": "100_1",
                "before": {
                    "action": "deny",
                    "source": "any",
                    "destination": "192.168.1.30",
                    "port": "3389",
                    "protocol": "tcp",
                },
                "after": {
                    "action": "allow",
                    "source": "any",
                    "destination": "192.168.1.30",
                    "port": "3389",
                    "protocol": "tcp",
                },
                "change_category": "broadened_access",
                "change_flags": ["action_deny_to_allow"],
            }
        ],
    }

    risk_findings = [
        {
            "severity": "High",
            "rule_id": "100_1",
            "issue": "Previously denied TCP traffic is now allowed on port 3389 (RDP)",
            "details": "Rule 100_1 changed from deny to allow for TCP traffic from any to 192.168.1.30 on port 3389 (RDP).",
            "why_it_matters": "This exposes a previously protected RDP service.",
            "finding_code": "rdp_public_exposure",
        },
        {
            "severity": "High",
            "rule_id": "100_4",
            "issue": "New public-facing sensitive TCP exposure on port 22 (SSH)",
            "details": "Rule 100_4 allows TCP access from any source to 192.168.1.60 on port 22 (SSH).",
            "why_it_matters": "This exposes SSH to untrusted sources.",
            "finding_code": "ssh_public_exposure",
        },
    ]

    blast_radius_findings = [
        {
            "rule_id": "100_1",
            "impact_level": "High",
            "affected_asset": "192.168.1.30",
            "exposure_type": "Public TCP exposure (RDP)",
            "blast_radius": "Single destination directly exposed from any source",
            "summary": "192.168.1.30 is exposed to public TCP access on port 3389 (RDP).",
            "why_it_matters": "This exposes a sensitive TCP service.",
            "exposure_code": "public_tcp_exposure",
        },
        {
            "rule_id": "100_4",
            "impact_level": "High",
            "affected_asset": "192.168.1.60",
            "exposure_type": "Public TCP exposure (SSH)",
            "blast_radius": "Single destination directly exposed from any source",
            "summary": "192.168.1.60 is exposed to public TCP access on port 22 (SSH).",
            "why_it_matters": "This exposes SSH broadly.",
            "exposure_code": "public_tcp_exposure",
        },
    ]

    summary = calculate_dashboard_summary(diff_result, risk_findings, blast_radius_findings)
    decision = generate_rollout_decision(summary, risk_findings, blast_radius_findings)

    assert summary["score"] >= 45
    assert summary["overall_risk"] == "High"
    assert decision["decision"] in {"Block Rollout", "Review Before Rollout"}