from network_utils import (
    compare_endpoint_scope,
    compare_protocol_scope,
    compare_port_scope,
    classify_change,
    explain_change,
)


def test_compare_endpoint_scope_any_to_subnet_is_narrowed():
    assert compare_endpoint_scope("any", "10.0.0.0/24") == "narrowed"


def test_compare_endpoint_scope_subnet_to_any_is_widened():
    assert compare_endpoint_scope("10.0.0.0/24", "any") == "widened"


def test_compare_endpoint_scope_smaller_subnet_to_larger_subnet_is_widened():
    assert compare_endpoint_scope("10.0.0.0/24", "10.0.0.0/16") == "widened"


def test_compare_endpoint_scope_larger_subnet_to_smaller_subnet_is_narrowed():
    assert compare_endpoint_scope("10.0.0.0/16", "10.0.0.0/24") == "narrowed"


def test_compare_protocol_scope_tcp_to_ip_is_widened():
    assert compare_protocol_scope("tcp", "ip") == "widened"


def test_compare_protocol_scope_ip_to_tcp_is_narrowed():
    assert compare_protocol_scope("ip", "tcp") == "narrowed"


def test_compare_port_scope_specific_to_any_is_widened():
    assert compare_port_scope("tcp", "443", "tcp", "any") == "widened"


def test_compare_port_scope_any_to_specific_is_narrowed():
    assert compare_port_scope("tcp", "any", "tcp", "443") == "narrowed"


def test_classify_change_source_widened(before_rule_source_narrow, after_rule_source_wide):
    result = classify_change(before_rule_source_narrow, after_rule_source_wide)

    assert result["category"] == "broadened_access"
    assert "source_widened" in result["flags"]
    assert result["source_scope"] == "widened"


def test_classify_change_deny_to_allow_ssh(before_rule_deny_ssh, after_rule_allow_ssh):
    result = classify_change(before_rule_deny_ssh, after_rule_allow_ssh)

    assert result["category"] == "broadened_access"
    assert "action_deny_to_allow" in result["flags"]


def test_classify_change_restricted_access_not_broadened():
    before = {
        "rule_id": "1",
        "action": "allow",
        "source": "any",
        "destination": "192.168.1.10",
        "port": "443",
        "protocol": "tcp",
    }
    after = {
        "rule_id": "1",
        "action": "allow",
        "source": "10.0.0.0/24",
        "destination": "192.168.1.10",
        "port": "443",
        "protocol": "tcp",
    }

    result = classify_change(before, after)

    assert result["category"] == "restricted_access"
    assert "source_narrowed" in result["flags"]


def test_explain_change_contains_source_widened(before_rule_source_narrow, after_rule_source_wide):
    change_info = classify_change(before_rule_source_narrow, after_rule_source_wide)
    explanation = explain_change(before_rule_source_narrow, after_rule_source_wide, change_info)

    assert "Source scope widened" in explanation