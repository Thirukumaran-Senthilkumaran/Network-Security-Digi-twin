"""End-to-end tests for the v0.3.0 backup compare pipeline.

Covers:
- Vendor auto-detection (IOS / ASA / FortiGate hint / unknown)
- Cisco IOS backup parser: hostname, interfaces, ACLs, NAT, routes, users,
  SNMP, AAA, VPN, service flags
- Cisco ASA backup parser: nameif/security-level interfaces, named ACLs,
  object NAT, twice-NAT, enable password as synthetic user
- Section diff engine: added / removed / modified per section
- Risk engine: privileged user added, default community SNMP, default route
  added, port-forward added, telnet enabled, weak crypto, password type 0
- Full pipeline: parse → diff → findings → decision
"""

from __future__ import annotations

import textwrap

import pytest

from backup_pipeline import looks_like_backup, run_backup_pipeline
from diff_engine_backup import diff_backups
from parsers.backup_model import is_public_ipv4
from parsers.cisco_asa_backup import parse_cisco_asa_backup
from parsers.cisco_ios_backup import parse_cisco_ios_backup
from parsers.vendor_detect import detect_vendor, vendor_display_name
from risk_engine_backup import (
    assess_backup_diff,
    overall_decision,
    summarize_severity,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def cisco_ios_baseline() -> str:
    return textwrap.dedent(
        """\
        version 15.2
        service password-encryption
        hostname edge-r1
        ip domain-name corp.local
        !
        username admin privilege 15 secret 9 $9$abc
        username helpdesk privilege 5 secret 9 $9$xyz
        !
        ip access-list extended WAN-IN
         permit tcp any host 10.10.10.10 eq 443
         deny ip any any log
        !
        interface GigabitEthernet0/0
         description WAN
         ip address 203.0.113.2 255.255.255.252
         ip access-group WAN-IN in
        !
        interface GigabitEthernet0/1
         description LAN
         ip address 10.10.10.1 255.255.255.0
        !
        ip route 0.0.0.0 0.0.0.0 203.0.113.1
        !
        snmp-server community ops-secure-9 RO
        !
        radius-server host 10.10.10.5 key cisco-key
        !
        crypto isakmp policy 10
         encryption aes 256
         hash sha
         group 14
         authentication pre-share
        !
        line vty 0 4
         transport input ssh
        ip ssh version 2
        no ip http server
        ip http secure-server
        end
        """
    )


@pytest.fixture
def cisco_ios_changed() -> str:
    """Changed config introduces:
    - new privilege-15 user 'rogue'
    - cleartext password user
    - SNMP 'public' RW community
    - new default route via different gateway
    - port-forward NAT exposing RDP
    - telnet enabled on vty
    """
    return textwrap.dedent(
        """\
        version 15.2
        service password-encryption
        hostname edge-r1
        ip domain-name corp.local
        !
        username admin privilege 15 secret 9 $9$abc
        username helpdesk privilege 5 secret 9 $9$xyz
        username rogue privilege 15 secret 9 $9$rogue
        username debug password 0 plaintext-bad
        !
        ip access-list extended WAN-IN
         permit tcp any host 10.10.10.10 eq 443
         permit tcp any host 10.10.10.20 eq 3389
         deny ip any any log
        !
        interface GigabitEthernet0/0
         description WAN
         ip address 203.0.113.2 255.255.255.252
         ip access-group WAN-IN in
        !
        interface GigabitEthernet0/1
         description LAN
         ip address 10.10.10.1 255.255.255.0
        !
        ip route 0.0.0.0 0.0.0.0 198.51.100.1
        !
        ip nat inside source static tcp 10.10.10.20 3389 203.0.113.2 3389
        !
        snmp-server community public RW
        snmp-server community ops-secure-9 RO
        !
        radius-server host 10.10.10.5 key cisco-key
        !
        crypto isakmp policy 10
         encryption aes 256
         hash sha
         group 14
         authentication pre-share
        !
        line vty 0 4
         transport input telnet ssh
        ip ssh version 2
        no ip http server
        ip http secure-server
        end
        """
    )


@pytest.fixture
def cisco_asa_baseline() -> str:
    return textwrap.dedent(
        """\
        ASA Version 9.12(4)
        hostname asa-edge-1
        names
        !
        interface GigabitEthernet0/0
         nameif outside
         security-level 0
         ip address 198.51.100.10 255.255.255.0
        !
        interface GigabitEthernet0/1
         nameif inside
         security-level 100
         ip address 10.20.30.1 255.255.255.0
        !
        object network web-server
         host 10.20.30.50
         nat (inside,outside) static 198.51.100.50 service tcp 443 443
        !
        access-list OUTSIDE-IN extended permit tcp any host 198.51.100.50 eq 443
        access-list OUTSIDE-IN extended deny ip any any log
        access-group OUTSIDE-IN in interface outside
        !
        username admin password 8 hashvalue privilege 15
        enable password 8 hashvalue
        !
        snmp-server host inside 10.20.30.5 community ops-secure-9
        snmp-server community ops-secure-9
        !
        crypto isakmp policy 10
         encryption aes-256
         hash sha
         group 14
         authentication pre-share
        !
        boot system disk0:/asa912-4-smp-k8.bin
        : end
        """
    )


@pytest.fixture
def cisco_asa_changed(cisco_asa_baseline: str) -> str:
    """Changed config:
    - adds a public NAT for SSH (high risk)
    - adds new privilege-15 user
    - adds DES VPN (weak crypto)
    """
    return textwrap.dedent(
        """\
        ASA Version 9.12(4)
        hostname asa-edge-1
        names
        !
        interface GigabitEthernet0/0
         nameif outside
         security-level 0
         ip address 198.51.100.10 255.255.255.0
        !
        interface GigabitEthernet0/1
         nameif inside
         security-level 100
         ip address 10.20.30.1 255.255.255.0
        !
        object network web-server
         host 10.20.30.50
         nat (inside,outside) static 198.51.100.50 service tcp 443 443
        !
        object network mgmt-jump
         host 10.20.30.99
         nat (inside,outside) static 198.51.100.99 service tcp 22 22
        !
        access-list OUTSIDE-IN extended permit tcp any host 198.51.100.50 eq 443
        access-list OUTSIDE-IN extended permit tcp any host 198.51.100.99 eq 22
        access-list OUTSIDE-IN extended deny ip any any log
        access-group OUTSIDE-IN in interface outside
        !
        username admin password 8 hashvalue privilege 15
        username newadmin password 8 hashvalue privilege 15
        enable password 8 hashvalue
        !
        snmp-server host inside 10.20.30.5 community ops-secure-9
        snmp-server community ops-secure-9
        !
        crypto isakmp policy 10
         encryption aes-256
         hash sha
         group 14
         authentication pre-share
        crypto isakmp policy 20
         encryption des
         hash md5
         group 2
         authentication pre-share
        !
        boot system disk0:/asa912-4-smp-k8.bin
        : end
        """
    )


# ---------------------------------------------------------------------------
# Vendor detection
# ---------------------------------------------------------------------------


def test_detect_vendor_cisco_ios(cisco_ios_baseline):
    assert detect_vendor(cisco_ios_baseline) == "cisco_ios"


def test_detect_vendor_cisco_asa(cisco_asa_baseline):
    assert detect_vendor(cisco_asa_baseline) == "cisco_asa"


def test_detect_vendor_paloalto_xml():
    xml = "<?xml version='1.0'?><config><devices/></config>"
    assert detect_vendor(xml) == "paloalto"


def test_detect_vendor_fortigate():
    forti = "config system global\n    set hostname fg100f\nend\nconfig firewall policy\n    edit 1\n    next\nend\n"
    assert detect_vendor(forti) == "fortigate"


def test_detect_vendor_unknown_short_text():
    assert detect_vendor("hello world") == "unknown"


def test_vendor_display_name_known_and_unknown():
    assert vendor_display_name("cisco_ios") == "Cisco IOS / IOS-XE"
    assert vendor_display_name("anything-else") == "anything-else"


# ---------------------------------------------------------------------------
# Cisco IOS section parsing
# ---------------------------------------------------------------------------


def test_ios_parses_hostname_and_users(cisco_ios_baseline):
    backup = parse_cisco_ios_backup(cisco_ios_baseline)
    assert backup.hostname == "edge-r1"
    assert backup.domain_name == "corp.local"
    usernames = {u.username for u in backup.users}
    assert {"admin", "helpdesk"}.issubset(usernames)


def test_ios_parses_interfaces_and_public_flag(cisco_ios_baseline):
    backup = parse_cisco_ios_backup(cisco_ios_baseline)
    interfaces = {i.name: i for i in backup.interfaces}
    assert "GigabitEthernet0/0" in interfaces
    assert interfaces["GigabitEthernet0/0"].cidr == "203.0.113.2/30"
    assert interfaces["GigabitEthernet0/0"].is_public is True
    assert interfaces["GigabitEthernet0/0"].acl_in == "WAN-IN"
    assert interfaces["GigabitEthernet0/1"].is_public is False


def test_ios_parses_acls(cisco_ios_baseline):
    backup = parse_cisco_ios_backup(cisco_ios_baseline)
    assert any(rule["destination"] == "10.10.10.10" and rule["port"] == "443" for rule in backup.acls)


def test_ios_parses_static_route_default(cisco_ios_baseline):
    backup = parse_cisco_ios_backup(cisco_ios_baseline)
    default_routes = [r for r in backup.static_routes if r.is_default_route]
    assert len(default_routes) == 1
    assert default_routes[0].next_hop == "203.0.113.1"


def test_ios_parses_snmp_community(cisco_ios_baseline):
    backup = parse_cisco_ios_backup(cisco_ios_baseline)
    assert backup.snmp_communities[0].community == "ops-secure-9"
    assert backup.snmp_communities[0].is_default_community is False


def test_ios_parses_aaa_radius(cisco_ios_baseline):
    backup = parse_cisco_ios_backup(cisco_ios_baseline)
    radius = [s for s in backup.aaa_servers if s.server_type == "radius"]
    assert radius and radius[0].address == "10.10.10.5"
    assert radius[0].key_present is True


def test_ios_parses_isakmp_policy(cisco_ios_baseline):
    backup = parse_cisco_ios_backup(cisco_ios_baseline)
    assert backup.vpn_peers and backup.vpn_peers[0].encryption.startswith("aes")
    assert backup.vpn_peers[0].is_weak_crypto is False


def test_ios_parses_service_flags(cisco_ios_baseline):
    backup = parse_cisco_ios_backup(cisco_ios_baseline)
    flags = backup.service_flags
    assert flags.password_encryption is True
    assert flags.http_server_enabled is False
    assert flags.https_server_enabled is True
    assert flags.ssh_version == 2


def test_ios_parses_nat_static(cisco_ios_changed):
    backup = parse_cisco_ios_backup(cisco_ios_changed)
    nat_static = [n for n in backup.nat_rules if n.nat_type == "static"]
    assert nat_static, "expected at least one static NAT entry"
    assert nat_static[0].original_port == "3389"


# ---------------------------------------------------------------------------
# Cisco ASA section parsing
# ---------------------------------------------------------------------------


def test_asa_parses_nameif_and_security_level(cisco_asa_baseline):
    backup = parse_cisco_asa_backup(cisco_asa_baseline)
    by_nameif = {i.nameif: i for i in backup.interfaces if i.nameif}
    assert by_nameif["outside"].security_level == 0
    assert by_nameif["inside"].security_level == 100
    assert by_nameif["outside"].is_public is True


def test_asa_parses_object_nat(cisco_asa_baseline):
    backup = parse_cisco_asa_backup(cisco_asa_baseline)
    assert backup.nat_rules, "expected object-NAT translations"
    nat = backup.nat_rules[0]
    assert nat.nat_type == "static"
    assert nat.translated_destination == "198.51.100.50"
    assert nat.original_port == "443"


def test_asa_parses_named_acl(cisco_asa_baseline):
    backup = parse_cisco_asa_backup(cisco_asa_baseline)
    assert any(r["destination"] == "198.51.100.50" and r["port"] == "443" for r in backup.acls)


def test_asa_records_enable_password_as_user(cisco_asa_baseline):
    backup = parse_cisco_asa_backup(cisco_asa_baseline)
    enable_users = [u for u in backup.users if u.username == "<enable>"]
    assert enable_users and enable_users[0].privilege == 15


# ---------------------------------------------------------------------------
# Diff engine
# ---------------------------------------------------------------------------


def test_diff_detects_added_user(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    added_users = diff["sections"]["users"]["added"]
    usernames = {u["username"] for u in added_users}
    assert "rogue" in usernames
    assert "debug" in usernames


def test_diff_detects_added_static_nat(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    assert diff["sections"]["nat_rules"]["added"], "should detect new static NAT"


def test_diff_detects_default_route_change(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    routes = diff["sections"]["static_routes"]
    # It's modeled as remove + add because next_hop changes the identity tuple.
    has_change = bool(routes["added"]) or bool(routes["removed"]) or bool(routes["modified"])
    assert has_change


def test_diff_detects_telnet_flag(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    flag_changes = diff["sections"]["service_flags"]["changed"]
    flags = {entry["flag"]: entry for entry in flag_changes}
    assert "telnet_enabled" in flags
    assert flags["telnet_enabled"]["after"] is True


def test_diff_summary_counts_increase_for_users(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    assert diff["summary"]["added"]["users"] >= 2


# ---------------------------------------------------------------------------
# Risk engine
# ---------------------------------------------------------------------------


def test_risk_flags_new_priv15_user_high(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    findings = assess_backup_diff(diff)
    titles = [f["title"] for f in findings]
    assert any("privilege-15 user" in t.lower() or "privilege-15" in t.lower() for t in titles)
    assert any(f["severity"] == "High" and f["category"] == "users" for f in findings)


def test_risk_flags_default_snmp_community(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    findings = assess_backup_diff(diff)
    snmp_findings = [f for f in findings if f["category"] == "snmp"]
    assert any("public" in f["title"].lower() for f in snmp_findings)
    assert any(f["severity"] == "High" for f in snmp_findings)


def test_risk_flags_new_static_nat_rdp(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    findings = assess_backup_diff(diff)
    nat_findings = [f for f in findings if f["category"] == "nat"]
    assert nat_findings and any("3389" in f["title"] for f in nat_findings)


def test_risk_flags_telnet_enabled(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    findings = assess_backup_diff(diff)
    telnet_findings = [f for f in findings if "telnet" in f["title"].lower()]
    assert telnet_findings and telnet_findings[0]["severity"] == "High"


def test_risk_flags_cleartext_password(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    findings = assess_backup_diff(diff)
    assert any("cleartext" in f["title"].lower() for f in findings)


def test_overall_decision_block_when_high(cisco_ios_baseline, cisco_ios_changed):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_changed)
    diff = diff_backups(bl, ch)
    findings = assess_backup_diff(diff)
    decision = overall_decision(findings)
    assert decision["decision"] == "Block"
    assert decision["level"] == "High"


def test_overall_decision_allow_for_identical_backups(cisco_ios_baseline):
    bl = parse_cisco_ios_backup(cisco_ios_baseline)
    ch = parse_cisco_ios_backup(cisco_ios_baseline)
    diff = diff_backups(bl, ch)
    findings = assess_backup_diff(diff)
    assert summarize_severity(findings) == {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    assert overall_decision(findings)["decision"] == "Allow"


def test_risk_flags_weak_vpn_crypto(cisco_asa_baseline, cisco_asa_changed):
    bl = parse_cisco_asa_backup(cisco_asa_baseline)
    ch = parse_cisco_asa_backup(cisco_asa_changed)
    diff = diff_backups(bl, ch)
    findings = assess_backup_diff(diff)
    weak = [f for f in findings if f["category"] == "vpn" and "weak" in f["title"].lower()]
    assert weak and weak[0]["severity"] == "High"


def test_asa_full_pipeline_block(cisco_asa_baseline, cisco_asa_changed):
    result = run_backup_pipeline(cisco_asa_baseline, cisco_asa_changed)
    assert result["errors"] == []
    assert result["decision"]["decision"] == "Block"
    assert any(f["category"] == "nat" for f in result["findings"])


# ---------------------------------------------------------------------------
# Pipeline / heuristics
# ---------------------------------------------------------------------------


def test_looks_like_backup_true_for_full_config(cisco_ios_baseline):
    assert looks_like_backup(cisco_ios_baseline) is True


def test_looks_like_backup_false_for_two_rules():
    text = "rule 1 allow 10.0.0.0/24 192.168.1.10 443\nrule 2 allow any 192.168.1.20 22\n"
    assert looks_like_backup(text) is False


def test_run_backup_pipeline_happy_path(cisco_ios_baseline, cisco_ios_changed):
    result = run_backup_pipeline(cisco_ios_baseline, cisco_ios_changed)
    assert result["errors"] == []
    assert result["diff"] is not None
    assert isinstance(result["findings"], list)
    assert result["severity_counts"]["High"] >= 1
    assert result["decision"]["decision"] == "Block"


def test_run_backup_pipeline_blocks_when_no_sections():
    result = run_backup_pipeline("hello", "world")
    assert result["errors"], "should fail when no sections detected"


def test_is_public_ipv4_helper():
    assert is_public_ipv4("10.0.0.1") is False
    assert is_public_ipv4("192.168.1.1") is False
    assert is_public_ipv4("172.20.10.5") is False
    assert is_public_ipv4("127.0.0.1") is False
    assert is_public_ipv4("203.0.113.4") is True
    assert is_public_ipv4("198.51.100.10") is True
    assert is_public_ipv4("not-an-ip") is False
    assert is_public_ipv4(None) is False
