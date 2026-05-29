"""Tests for the FortiGate / FortiOS backup parser (v0.3.0b).

Covers:
- Block AST parser (config/end + edit/next, nested blocks)
- Address + service resolution (built-ins + custom)
- Section extractors: interfaces, policies, VIPs, routes, admins, SNMP, VPN
- Vendor detection routes FortiGate text to the new parser
- Diff engine + risk engine work end-to-end with FortiGate backups
"""

from __future__ import annotations

import textwrap

import pytest

from backup_pipeline import looks_like_backup, run_backup_pipeline
from diff_engine_backup import diff_backups
from parsers.fortigate_backup import (
    parse_fortigate_backup,
    parse_fortigate_blocks,
    _build_address_table,
    _build_service_table,
    _looks_like_fortigate,
)
from parsers.vendor_detect import detect_vendor
from risk_engine_backup import assess_backup_diff, overall_decision


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def fortigate_baseline() -> str:
    return textwrap.dedent(
        """\
        #config-version=FGT100F-7.2.5-FW-build1517
        config system global
            set hostname "FG-edge-1"
            set timezone "Asia/Kolkata"
        end
        config system interface
            edit "port1"
                set vdom "root"
                set ip 198.51.100.10 255.255.255.0
                set allowaccess ping https
                set type physical
                set alias "wan"
            next
            edit "port2"
                set vdom "root"
                set ip 10.20.30.1 255.255.255.0
                set allowaccess ping https ssh
                set type physical
                set alias "lan"
            next
        end
        config firewall address
            edit "all"
                set subnet 0.0.0.0 0.0.0.0
            next
            edit "WEB-SERVER"
                set type ipmask
                set subnet 10.20.30.50 255.255.255.255
            next
            edit "OFFICE-LAN"
                set type ipmask
                set subnet 10.20.30.0 255.255.255.0
            next
        end
        config firewall service custom
            edit "HTTPS-CUSTOM"
                set protocol TCP
                set tcp-portrange 443
            next
        end
        config firewall vip
            edit "WEB-VIP"
                set extip 198.51.100.50
                set extintf "port1"
                set mappedip "10.20.30.50"
                set protocol tcp
                set extport 443
                set mappedport 443
            next
        end
        config firewall policy
            edit 1
                set name "WAN-IN-WEB"
                set srcintf "port1"
                set dstintf "port2"
                set srcaddr "all"
                set dstaddr "WEB-SERVER"
                set action accept
                set service "HTTPS"
            next
            edit 2
                set name "LAN-OUT"
                set srcintf "port2"
                set dstintf "port1"
                set srcaddr "OFFICE-LAN"
                set dstaddr "all"
                set action accept
                set service "ALL"
            next
        end
        config router static
            edit 1
                set dst 0.0.0.0 0.0.0.0
                set gateway 198.51.100.1
                set device "port1"
            next
        end
        config system admin
            edit "admin"
                set accprofile "super_admin"
                set password ENC encryptedhash
            next
            edit "helpdesk"
                set accprofile "prof_helpdesk"
                set password ENC encryptedhash
            next
        end
        config system snmp community
            edit 1
                set name "ops-secure-9"
                set status enable
            next
        end
        config vpn ipsec phase1-interface
            edit "VPN-PEER-1"
                set interface "port1"
                set proposal aes256-sha256 aes128-sha1
                set dhgrp 14
                set ike-version 2
                set remote-gw 203.0.113.5
                set psksecret ENC encryptedhash
            next
        end
        """
    )


@pytest.fixture
def fortigate_changed() -> str:
    """Adds:
    - new admin (super_admin) → high
    - default community 'public' SNMP → high
    - new VIP exposing SSH (port 22) → high
    - new firewall policy (allowed 'all' → 'all' on SSH) → broad
    - new IPsec peer with weak crypto (DES + MD5 + DH-2)
    """
    return textwrap.dedent(
        """\
        #config-version=FGT100F-7.2.5-FW-build1517
        config system global
            set hostname "FG-edge-1"
            set timezone "Asia/Kolkata"
        end
        config system interface
            edit "port1"
                set vdom "root"
                set ip 198.51.100.10 255.255.255.0
                set allowaccess ping https
                set type physical
                set alias "wan"
            next
            edit "port2"
                set vdom "root"
                set ip 10.20.30.1 255.255.255.0
                set allowaccess ping https ssh
                set type physical
                set alias "lan"
            next
        end
        config firewall address
            edit "all"
                set subnet 0.0.0.0 0.0.0.0
            next
            edit "WEB-SERVER"
                set type ipmask
                set subnet 10.20.30.50 255.255.255.255
            next
            edit "MGMT-JUMP"
                set type ipmask
                set subnet 10.20.30.99 255.255.255.255
            next
            edit "OFFICE-LAN"
                set type ipmask
                set subnet 10.20.30.0 255.255.255.0
            next
        end
        config firewall service custom
            edit "HTTPS-CUSTOM"
                set protocol TCP
                set tcp-portrange 443
            next
        end
        config firewall vip
            edit "WEB-VIP"
                set extip 198.51.100.50
                set extintf "port1"
                set mappedip "10.20.30.50"
                set protocol tcp
                set extport 443
                set mappedport 443
            next
            edit "SSH-VIP"
                set extip 198.51.100.99
                set extintf "port1"
                set mappedip "10.20.30.99"
                set protocol tcp
                set extport 22
                set mappedport 22
            next
        end
        config firewall policy
            edit 1
                set name "WAN-IN-WEB"
                set srcintf "port1"
                set dstintf "port2"
                set srcaddr "all"
                set dstaddr "WEB-SERVER"
                set action accept
                set service "HTTPS"
            next
            edit 2
                set name "LAN-OUT"
                set srcintf "port2"
                set dstintf "port1"
                set srcaddr "OFFICE-LAN"
                set dstaddr "all"
                set action accept
                set service "ALL"
            next
            edit 3
                set name "WAN-IN-SSH"
                set srcintf "port1"
                set dstintf "port2"
                set srcaddr "all"
                set dstaddr "MGMT-JUMP"
                set action accept
                set service "SSH"
            next
        end
        config router static
            edit 1
                set dst 0.0.0.0 0.0.0.0
                set gateway 198.51.100.1
                set device "port1"
            next
        end
        config system admin
            edit "admin"
                set accprofile "super_admin"
                set password ENC encryptedhash
            next
            edit "helpdesk"
                set accprofile "prof_helpdesk"
                set password ENC encryptedhash
            next
            edit "rogue"
                set accprofile "super_admin"
                set password ENC encryptedhash
            next
        end
        config system snmp community
            edit 1
                set name "ops-secure-9"
                set status enable
            next
            edit 2
                set name "public"
                set status enable
            next
        end
        config vpn ipsec phase1-interface
            edit "VPN-PEER-1"
                set interface "port1"
                set proposal aes256-sha256 aes128-sha1
                set dhgrp 14
                set ike-version 2
                set remote-gw 203.0.113.5
                set psksecret ENC encryptedhash
            next
            edit "VPN-WEAK"
                set interface "port1"
                set proposal des-md5
                set dhgrp 2
                set ike-version 1
                set remote-gw 203.0.113.99
                set psksecret ENC encryptedhash
            next
        end
        """
    )


# ---------------------------------------------------------------------------
# Block AST parser
# ---------------------------------------------------------------------------


def test_blocks_are_parsed_with_nesting():
    text = textwrap.dedent(
        """\
        config system global
            set hostname "FG-1"
        end
        config firewall policy
            edit 1
                set name "p1"
                set service "HTTPS"
                config inner-block
                    edit "x"
                        set status enable
                    next
                end
            next
        end
        """
    )
    blocks = parse_fortigate_blocks(text)
    names = [b.name for b in blocks]
    assert "system global" in names
    assert "firewall policy" in names
    policy_block = next(b for b in blocks if b.name == "firewall policy")
    assert len(policy_block.entries) == 1
    entry = policy_block.entries[0]
    assert entry.entry_id == "1"
    assert entry.settings["service"] == ["HTTPS"]
    assert "inner-block" in entry.subblocks
    assert entry.subblocks["inner-block"].entries[0].settings["status"] == ["enable"]


def test_set_with_quoted_multi_word_value():
    text = 'config system global\n    set hostname "FG with space"\nend\n'
    blocks = parse_fortigate_blocks(text)
    assert blocks[0].settings["hostname"] == ["FG with space"]


def test_set_with_multiple_values_returns_list():
    text = 'config x\n    edit 1\n        set proposal aes256-sha256 aes128-sha1\n    next\nend\n'
    blocks = parse_fortigate_blocks(text)
    assert blocks[0].entries[0].settings["proposal"] == ["aes256-sha256", "aes128-sha1"]


def test_unset_clears_field():
    text = 'config x\n    edit 1\n        set foo bar\n        unset foo\n    next\nend\n'
    blocks = parse_fortigate_blocks(text)
    assert "foo" not in blocks[0].entries[0].settings


# ---------------------------------------------------------------------------
# Address + service tables
# ---------------------------------------------------------------------------


def test_address_table_resolves_ipmask_and_iprange(fortigate_baseline):
    blocks = parse_fortigate_blocks(fortigate_baseline)
    table = _build_address_table(blocks)
    assert table["all"] == "any"
    assert table["WEB-SERVER"] == "10.20.30.50"
    assert table["OFFICE-LAN"] == "10.20.30.0/24"


def test_service_table_includes_builtins_and_custom(fortigate_baseline):
    blocks = parse_fortigate_blocks(fortigate_baseline)
    services = _build_service_table(blocks)
    assert services["HTTPS"] == ("tcp", "443")
    assert services["SSH"] == ("tcp", "22")
    assert services["RDP"] == ("tcp", "3389")
    assert services["HTTPS-CUSTOM"] == ("tcp", "443")


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


def test_detect_vendor_fortigate(fortigate_baseline):
    assert detect_vendor(fortigate_baseline) == "fortigate"
    assert _looks_like_fortigate(fortigate_baseline) is True


def test_looks_like_backup_for_fortigate(fortigate_baseline):
    assert looks_like_backup(fortigate_baseline) is True


# ---------------------------------------------------------------------------
# Section parsing
# ---------------------------------------------------------------------------


def test_parses_hostname_and_version(fortigate_baseline):
    backup = parse_fortigate_backup(fortigate_baseline)
    assert backup.hostname == "FG-edge-1"
    assert backup.version and "FGT100F" in backup.version


def test_parses_interfaces_with_public_flag(fortigate_baseline):
    backup = parse_fortigate_backup(fortigate_baseline)
    by_name = {i.name: i for i in backup.interfaces}
    assert "port1" in by_name and "port2" in by_name
    assert by_name["port1"].cidr == "198.51.100.10/24"
    assert by_name["port1"].is_public is True
    assert by_name["port2"].is_public is False
    assert by_name["port2"].nameif == "lan"


def test_parses_policies_with_name_resolution(fortigate_baseline):
    backup = parse_fortigate_backup(fortigate_baseline)
    rules_by_dest = {r["destination"]: r for r in backup.acls}
    assert "10.20.30.50" in rules_by_dest
    web_rule = rules_by_dest["10.20.30.50"]
    assert web_rule["action"] == "allow"
    assert web_rule["protocol"] == "tcp"
    assert web_rule["port"] == "443"
    assert web_rule["format_type"] == "fortigate"


def test_parses_vip_as_static_nat(fortigate_baseline):
    backup = parse_fortigate_backup(fortigate_baseline)
    assert backup.nat_rules
    vip = backup.nat_rules[0]
    assert vip.nat_type == "static"
    assert vip.translated_destination == "10.20.30.50"
    assert vip.original_destination == "198.51.100.50"
    assert vip.original_port == "443"


def test_parses_static_routes(fortigate_baseline):
    backup = parse_fortigate_backup(fortigate_baseline)
    defaults = [r for r in backup.static_routes if r.is_default_route]
    assert defaults and defaults[0].next_hop == "198.51.100.1"
    assert defaults[0].interface == "port1"


def test_parses_admins(fortigate_baseline):
    backup = parse_fortigate_backup(fortigate_baseline)
    by_username = {u.username: u for u in backup.users}
    assert "admin" in by_username and "helpdesk" in by_username
    assert by_username["admin"].privilege == 15
    assert by_username["helpdesk"].privilege is None
    assert by_username["admin"].secret_type == "encrypted"


def test_parses_snmp_community(fortigate_baseline):
    backup = parse_fortigate_backup(fortigate_baseline)
    assert backup.snmp_communities[0].community == "ops-secure-9"


def test_parses_vpn_ipsec(fortigate_baseline):
    backup = parse_fortigate_backup(fortigate_baseline)
    assert backup.vpn_peers
    peer = backup.vpn_peers[0]
    assert peer.peer_id == "VPN-PEER-1"
    assert peer.peer_address == "203.0.113.5"
    assert peer.encryption == "aes256"
    assert peer.hashing == "sha256"
    assert peer.dh_group == "14"
    assert peer.is_weak_crypto is False
    assert peer.psk_present is True


def test_parses_object_groups_for_addresses_and_services(fortigate_baseline):
    backup = parse_fortigate_backup(fortigate_baseline)
    network_groups = {g.name: g for g in backup.object_groups if g.group_type == "network"}
    assert "WEB-SERVER" in network_groups
    service_groups = {g.name: g for g in backup.object_groups if g.group_type == "service"}
    assert "HTTPS-CUSTOM" in service_groups


# ---------------------------------------------------------------------------
# Diff + risk + pipeline (end-to-end)
# ---------------------------------------------------------------------------


def test_diff_detects_added_admin(fortigate_baseline, fortigate_changed):
    bl = parse_fortigate_backup(fortigate_baseline)
    ch = parse_fortigate_backup(fortigate_changed)
    diff = diff_backups(bl, ch)
    added = {u["username"] for u in diff["sections"]["users"]["added"]}
    assert "rogue" in added


def test_diff_detects_default_snmp_community(fortigate_baseline, fortigate_changed):
    bl = parse_fortigate_backup(fortigate_baseline)
    ch = parse_fortigate_backup(fortigate_changed)
    diff = diff_backups(bl, ch)
    added = {s["community"] for s in diff["sections"]["snmp_communities"]["added"]}
    assert "public" in added


def test_diff_detects_new_ssh_vip(fortigate_baseline, fortigate_changed):
    bl = parse_fortigate_backup(fortigate_baseline)
    ch = parse_fortigate_backup(fortigate_changed)
    diff = diff_backups(bl, ch)
    nat_added = diff["sections"]["nat_rules"]["added"]
    assert any(n.get("original_port") == "22" for n in nat_added)


def test_diff_detects_weak_vpn_added(fortigate_baseline, fortigate_changed):
    bl = parse_fortigate_backup(fortigate_baseline)
    ch = parse_fortigate_backup(fortigate_changed)
    diff = diff_backups(bl, ch)
    vpn_added = diff["sections"]["vpn_peers"]["added"]
    assert any(p["peer_id"] == "VPN-WEAK" for p in vpn_added)


def test_risk_block_decision_for_fortigate(fortigate_baseline, fortigate_changed):
    bl = parse_fortigate_backup(fortigate_baseline)
    ch = parse_fortigate_backup(fortigate_changed)
    diff = diff_backups(bl, ch)
    findings = assess_backup_diff(diff)
    decision = overall_decision(findings)
    assert decision["decision"] == "Block"

    titles = [f["title"].lower() for f in findings]
    assert any("privilege-15 user" in t or "rogue" in t for t in titles), titles
    assert any("public" in t and "snmp" in t.lower() for t in titles), titles
    assert any("22" in t for t in titles), titles
    assert any("weak" in t for t in titles), titles


def test_run_backup_pipeline_e2e_fortigate(fortigate_baseline, fortigate_changed):
    result = run_backup_pipeline(fortigate_baseline, fortigate_changed)
    assert result["errors"] == []
    assert result["baseline_backup"].vendor == "fortigate"
    assert result["decision"]["decision"] == "Block"
    assert result["severity_counts"]["High"] >= 3


def test_run_backup_pipeline_identical_fortigate_allows(fortigate_baseline):
    result = run_backup_pipeline(fortigate_baseline, fortigate_baseline)
    assert result["errors"] == []
    assert result["decision"]["decision"] == "Allow"
    assert result["severity_counts"]["High"] == 0


def test_fortigate_pipeline_handles_empty_text():
    result = run_backup_pipeline("", "")
    assert result["errors"], "expected error for empty input"


def test_fortigate_minimal_config_still_parses():
    text = textwrap.dedent(
        """\
        config system global
            set hostname "minimal-fg"
        end
        config firewall policy
            edit 1
                set srcaddr "all"
                set dstaddr "all"
                set service "HTTPS"
                set action accept
            next
        end
        """
    )
    backup = parse_fortigate_backup(text)
    assert backup.hostname == "minimal-fg"
    assert backup.acls and backup.acls[0]["port"] == "443"
