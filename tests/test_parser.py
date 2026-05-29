from parser_utils import parse_config_text, detect_format_type


def test_parse_format1(format1_config):
    result = parse_config_text(format1_config)

    assert result["matched_lines"] == 2
    assert result["ignored_count"] == 0
    assert result["parser_confidence"] == "High"
    assert len(result["rules"]) == 2
    assert result["rules"][0]["format_type"] == "format_1"
    assert result["rules"][0]["rule_id"] == "1"
    assert result["rules"][0]["action"] == "allow"
    assert result["rules"][1]["action"] == "deny"


def test_parse_format2(format2_config):
    result = parse_config_text(format2_config)

    assert result["matched_lines"] == 2
    assert result["ignored_count"] == 0
    assert result["parser_confidence"] == "High"
    assert len(result["rules"]) == 2
    assert result["rules"][0]["format_type"] == "format_2"
    assert result["rules"][0]["has_explicit_id"] is False


def test_parse_format3(format3_config):
    result = parse_config_text(format3_config)

    assert result["matched_lines"] == 2
    assert result["ignored_count"] == 0
    assert result["parser_confidence"] == "High"
    assert len(result["rules"]) == 2
    assert result["rules"][0]["format_type"] == "format_3"
    assert result["rules"][0]["rule_id"] == "10"


def test_parse_cisco_acl(cisco_acl_config):
    # v0.2.2: numbered Cisco ACLs now go through the richer cisco_ios parser.
    result = parse_config_text(cisco_acl_config)

    assert result["matched_lines"] == 3
    assert result["parser_confidence"] in {"High", "Medium"}
    assert len(result["rules"]) == 3
    assert all(rule["format_type"] == "cisco_ios" for rule in result["rules"])
    assert result["rules"][0]["protocol"] == "tcp"
    assert result["rules"][1]["protocol"] == "udp"
    assert result["rules"][2]["protocol"] == "ip"


def test_parse_ignored_lines(mixed_invalid_config):
    result = parse_config_text(mixed_invalid_config)

    assert result["matched_lines"] == 2
    assert result["ignored_count"] == 2
    assert result["parser_confidence"] in {"Medium", "Low"}
    assert len(result["ignored_lines"]) == 2


def test_detect_single_format(format1_config):
    result = parse_config_text(format1_config)
    detected = detect_format_type(result["rules"])

    assert detected == "Normalized Rule Format v1"


def test_detect_mixed_format(format1_config, cisco_acl_config):
    r1 = parse_config_text(format1_config)["rules"]
    r2 = parse_config_text(cisco_acl_config)["rules"]

    detected = detect_format_type(r1 + r2)

    assert detected.startswith("Mixed:")
    assert "Normalized Rule Format v1" in detected
    assert "Cisco IOS / IOS-XE" in detected


def test_parse_ignored_lines_remains_for_non_cisco_text(mixed_invalid_config):
    # When the config does NOT look like Cisco IOS, the legacy parser handles it
    # and reports ignored lines. Cisco markers are too sparse here so the
    # heuristic correctly delegates to the legacy line-by-line parser.
    result = parse_config_text(mixed_invalid_config)
    assert result["matched_lines"] >= 1