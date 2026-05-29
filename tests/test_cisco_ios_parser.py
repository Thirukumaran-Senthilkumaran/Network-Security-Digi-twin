"""Tests for the Cisco IOS parser (v0.2.2 / Cisco depth)."""

import pytest

from parser_utils import parse_config_text, detect_format_type
from parsers.cisco_ios import (
    CiscoIOSParser,
    _looks_like_cisco_ios,
    _wildcard_to_cidr_prefix,
    _format_address_with_mask,
    parse_cisco_ios_acls,
)


# ---------------------------------------------------------------------------
# Wildcard mask helpers
# ---------------------------------------------------------------------------

class TestWildcardMaskHelpers:
    def test_class_c_wildcard_becomes_slash_24(self):
        assert _wildcard_to_cidr_prefix("0.0.0.255") == 24

    def test_class_b_wildcard_becomes_slash_16(self):
        assert _wildcard_to_cidr_prefix("0.0.255.255") == 16

    def test_zero_wildcard_is_host(self):
        assert _wildcard_to_cidr_prefix("0.0.0.0") == 32

    def test_non_contiguous_wildcard_returns_none(self):
        assert _wildcard_to_cidr_prefix("0.0.255.0") is None

    def test_format_address_drops_zero_wildcard(self):
        assert _format_address_with_mask("192.168.1.10", "0.0.0.0") == "192.168.1.10"

    def test_format_address_emits_cidr(self):
        assert _format_address_with_mask("10.0.0.0", "0.0.0.255") == "10.0.0.0/24"

    def test_format_address_falls_back_for_non_contiguous(self):
        assert _format_address_with_mask("10.0.0.0", "0.0.255.0") == "10.0.0.0 0.0.255.0"


# ---------------------------------------------------------------------------
# Cisco detection heuristic
# ---------------------------------------------------------------------------

class TestLooksLikeCiscoIos:
    def test_two_markers_match(self):
        text = """hostname r1
        interface GigabitEthernet0/0
        """
        assert _looks_like_cisco_ios(text) is True

    def test_no_markers_does_not_match(self):
        text = """rule 1 allow 10.0.0.0/24 192.168.1.10 443
        """
        assert _looks_like_cisco_ios(text) is False

    def test_single_marker_does_not_match(self):
        text = "interface eth0\n"
        assert _looks_like_cisco_ios(text) is False


# ---------------------------------------------------------------------------
# Numbered ACLs
# ---------------------------------------------------------------------------

class TestNumberedExtendedAcls:
    def test_simple_permit_tcp_eq(self):
        cfg = "access-list 100 permit tcp any host 192.168.1.10 eq 443"
        rules = parse_cisco_ios_acls(cfg)
        assert len(rules) == 1
        rule = rules[0]
        assert rule["action"] == "allow"
        assert rule["protocol"] == "tcp"
        assert rule["source"] == "any"
        assert rule["destination"] == "192.168.1.10"
        assert rule["port"] == "443"
        assert rule["format_type"] == "cisco_ios"

    def test_deny_with_wildcard_mask(self):
        cfg = "access-list 100 deny ip 10.10.0.0 0.0.255.255 any"
        rules = parse_cisco_ios_acls(cfg)
        assert len(rules) == 1
        assert rules[0]["action"] == "deny"
        assert rules[0]["source"] == "10.10.0.0/16"
        assert rules[0]["destination"] == "any"
        assert rules[0]["protocol"] == "ip"

    def test_port_range_operator(self):
        cfg = "access-list 110 permit udp any host 192.168.1.20 range 1000 2000"
        rules = parse_cisco_ios_acls(cfg)
        assert rules[0]["port"] == "1000-2000"

    def test_port_gt_operator(self):
        cfg = "access-list 110 permit tcp any host 192.168.1.20 gt 1024"
        rules = parse_cisco_ios_acls(cfg)
        assert rules[0]["port"] == ">1024"

    def test_multiple_aces_get_unique_rule_ids(self):
        cfg = "\n".join(
            [
                "access-list 100 permit tcp any host 1.1.1.1 eq 80",
                "access-list 100 permit tcp any host 1.1.1.1 eq 443",
                "access-list 100 deny ip any any",
            ]
        )
        rules = parse_cisco_ios_acls(cfg)
        assert [rule["rule_id"] for rule in rules] == [
            "acl-100-1",
            "acl-100-2",
            "acl-100-3",
        ]


class TestNumberedStandardAcls:
    def test_permit_network_with_wildcard(self):
        cfg = "access-list 10 permit 10.0.0.0 0.0.0.255"
        rules = parse_cisco_ios_acls(cfg)
        assert len(rules) == 1
        assert rules[0]["action"] == "allow"
        assert rules[0]["source"] == "10.0.0.0/24"
        assert rules[0]["destination"] == "any"
        assert rules[0]["protocol"] == "ip"

    def test_deny_any(self):
        cfg = "access-list 10 deny any"
        rules = parse_cisco_ios_acls(cfg)
        assert rules[0]["action"] == "deny"
        assert rules[0]["source"] == "any"


# ---------------------------------------------------------------------------
# Named ACLs
# ---------------------------------------------------------------------------

class TestNamedExtendedAcls:
    def test_named_extended_acl_block(self):
        cfg = "\n".join(
            [
                "ip access-list extended WEB-INBOUND",
                " permit tcp any host 192.168.1.10 eq 443",
                " permit tcp any host 192.168.1.10 eq 80",
                " deny ip any any log",
                "!",
            ]
        )
        rules = parse_cisco_ios_acls(cfg)
        assert len(rules) == 3
        assert all(rule["rule_id"].startswith("acl-WEB-INBOUND-") for rule in rules)
        assert rules[0]["port"] == "443"
        assert rules[1]["port"] == "80"
        assert rules[2]["action"] == "deny"
        assert rules[2]["protocol"] == "ip"

    def test_named_acl_terminates_on_bang(self):
        cfg = "\n".join(
            [
                "ip access-list extended FIRST",
                " permit tcp any any eq 22",
                "!",
                "ip access-list extended SECOND",
                " permit tcp any any eq 443",
            ]
        )
        rules = parse_cisco_ios_acls(cfg)
        assert len(rules) == 2
        assert rules[0]["rule_id"] == "acl-FIRST-1"
        assert rules[1]["rule_id"] == "acl-SECOND-1"


class TestNamedStandardAcls:
    def test_named_standard_acl(self):
        cfg = "\n".join(
            [
                "ip access-list standard MGMT-ALLOWED",
                " permit 10.0.0.0 0.0.0.255",
                " deny any",
            ]
        )
        rules = parse_cisco_ios_acls(cfg)
        assert len(rules) == 2
        assert rules[0]["source"] == "10.0.0.0/24"
        assert rules[1]["action"] == "deny"


# ---------------------------------------------------------------------------
# Object-group flagging
# ---------------------------------------------------------------------------

class TestObjectGroupFlagging:
    def test_unresolved_object_group_flagged(self):
        cfg = "access-list 100 permit tcp object-group WEB-CLIENTS host 192.168.1.10 eq 443"
        rules = parse_cisco_ios_acls(cfg)
        assert rules[0]["unresolved_object_group"] is True
        assert rules[0]["source"].startswith("object-group:")


# ---------------------------------------------------------------------------
# Integration via parse_config_text
# ---------------------------------------------------------------------------

REALISTIC_CISCO_CONFIG = """
hostname edge-fw-01
!
interface GigabitEthernet0/0
 description WAN
 ip address 203.0.113.10 255.255.255.0
 ip access-group OUTSIDE-IN in
!
ip access-list extended OUTSIDE-IN
 permit tcp any host 203.0.113.20 eq 443
 permit tcp any host 203.0.113.20 eq 80
 permit udp any host 203.0.113.30 eq 53
 deny ip any any log
!
access-list 100 permit tcp 10.10.0.0 0.0.255.255 any eq 22
access-list 100 deny ip any any
!
"""


class TestParserUtilsIntegration:
    def test_parse_config_text_picks_cisco_ios_for_realistic_config(self):
        result = parse_config_text(REALISTIC_CISCO_CONFIG)
        assert result["parser_confidence"] in ("High", "Medium")
        assert result["matched_lines"] == 6
        assert all(rule["format_type"] == "cisco_ios" for rule in result["rules"])

    def test_detect_format_type_reports_cisco_ios(self):
        result = parse_config_text(REALISTIC_CISCO_CONFIG)
        assert detect_format_type(result["rules"]) == "Cisco IOS / IOS-XE"

    def test_legacy_demo_format_still_works(self):
        legacy = "rule 1 allow 10.0.0.0/24 192.168.1.10 443"
        result = parse_config_text(legacy)
        assert result["rules"], "Legacy v0.1.0 format must still parse."
        assert result["rules"][0]["rule_id"] == "1"

    def test_can_parse_method(self):
        parser = CiscoIOSParser()
        assert parser.can_parse(REALISTIC_CISCO_CONFIG) is True
        assert parser.can_parse("rule 1 allow any any 80") is False
