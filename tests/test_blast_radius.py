from blast_radius import estimate_blast_radius


def test_blast_radius_added_public_ssh():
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
        "modified": [],
    }

    findings = estimate_blast_radius(diff_result)

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "100_4"
    assert findings[0]["impact_level"] == "High"
    assert findings[0]["affected_asset"] == "192.168.1.60"
    assert "SSH" in findings[0]["exposure_type"] or "Public TCP exposure" in findings[0]["exposure_type"]
    assert findings[0]["exposure_code"] == "public_tcp_exposure"


def test_blast_radius_added_broad_ip():
    diff_result = {
        "added": [
            {
                "rule_id": "100_3",
                "action": "allow",
                "source": "any",
                "destination": "192.168.1.50",
                "port": "any",
                "protocol": "ip",
            }
        ],
        "removed": [],
        "modified": [],
    }

    findings = estimate_blast_radius(diff_result)

    assert len(findings) == 1
    assert findings[0]["impact_level"] == "High"
    assert findings[0]["affected_asset"] == "192.168.1.50"
    assert findings[0]["exposure_code"] == "broad_ip_exposure"


def test_blast_radius_added_any_to_any_ip():
    diff_result = {
        "added": [
            {
                "rule_id": "100_9",
                "action": "allow",
                "source": "any",
                "destination": "any",
                "port": "any",
                "protocol": "ip",
            }
        ],
        "removed": [],
        "modified": [],
    }

    findings = estimate_blast_radius(diff_result)

    assert len(findings) == 1
    assert findings[0]["impact_level"] == "High"
    assert findings[0]["affected_asset"] == "multiple"
    assert findings[0]["exposure_code"] == "any_to_any_ip_exposure"


def test_blast_radius_modified_deny_to_allow_rdp():
    diff_result = {
        "added": [],
        "removed": [],
        "modified": [
            {
                "rule_id": "100_1",
                "before": {
                    "rule_id": "100_1",
                    "action": "deny",
                    "source": "any",
                    "destination": "192.168.1.30",
                    "port": "3389",
                    "protocol": "tcp",
                },
                "after": {
                    "rule_id": "100_1",
                    "action": "allow",
                    "source": "any",
                    "destination": "192.168.1.30",
                    "port": "3389",
                    "protocol": "tcp",
                },
                "change_reason": "Action changed: deny → allow",
                "change_category": "broadened_access",
                "change_flags": ["action_deny_to_allow"],
                "source_scope": "unchanged",
                "destination_scope": "unchanged",
                "protocol_scope": "unchanged",
                "port_scope": "unchanged",
            }
        ],
    }

    findings = estimate_blast_radius(diff_result)

    assert len(findings) >= 1
    first = findings[0]
    assert first["rule_id"] == "100_1"
    assert first["impact_level"] == "High"
    assert first["affected_asset"] == "192.168.1.30"
    assert first["exposure_code"] == "previous_protection_removed"


def test_blast_radius_modified_source_widened_to_any():
    diff_result = {
        "added": [],
        "removed": [],
        "modified": [
            {
                "rule_id": "101_1",
                "before": {
                    "rule_id": "101_1",
                    "action": "allow",
                    "source": "10.0.0.0/24",
                    "destination": "192.168.2.10",
                    "port": "8080",
                    "protocol": "tcp",
                },
                "after": {
                    "rule_id": "101_1",
                    "action": "allow",
                    "source": "any",
                    "destination": "192.168.2.10",
                    "port": "8080",
                    "protocol": "tcp",
                },
                "change_reason": "Source scope widened: 10.0.0.0/24 → any",
                "change_category": "broadened_access",
                "change_flags": ["source_widened"],
                "source_scope": "widened",
                "destination_scope": "unchanged",
                "protocol_scope": "unchanged",
                "port_scope": "unchanged",
            }
        ],
    }

    findings = estimate_blast_radius(diff_result)

    assert len(findings) >= 1
    first = findings[0]
    assert first["rule_id"] == "101_1"
    assert first["affected_asset"] == "192.168.2.10"
    assert first["exposure_code"] in {"source_scope_widened", "public_tcp_exposure", "broad_service_exposure"}


def test_blast_radius_no_findings_for_non_allow_added_rule():
    diff_result = {
        "added": [
            {
                "rule_id": "200_1",
                "action": "deny",
                "source": "any",
                "destination": "192.168.9.9",
                "port": "22",
                "protocol": "tcp",
            }
        ],
        "removed": [],
        "modified": [],
    }

    findings = estimate_blast_radius(diff_result)

    assert findings == []