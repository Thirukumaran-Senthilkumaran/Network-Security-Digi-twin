"""Tests for MikroTik RouterOS `/export` text backup parser (v0.3.0e)."""

from __future__ import annotations

import textwrap

import pytest

from backup_pipeline import looks_like_backup, parse_backup_text, run_backup_pipeline
from diff_engine_backup import diff_backups
from parsers.mikrotik_backup import (
    looks_like_mikrotik,
    parse_mikrotik_backup,
    parse_routeros_props,
)
from parsers.vendor_detect import detect_vendor, vendor_display_name
from risk_engine_backup import assess_backup_diff, overall_decision


@pytest.fixture
def mikrotik_baseline() -> str:
    return textwrap.dedent(
        """\
        # jan/01/2026 12:00:00 by RouterOS 7.18
        /system identity
        set name=edge-mik

        /interface ethernet
        set [ find default-name=ether1 ] name=WAN comment=Uplink
        set [ find default-name=ether2 ] name=LAN

        /ip address
        add address=203.0.113.10/30 interface=WAN network=203.0.113.8
        add address=192.168.88.1/24 interface=LAN network=192.168.88.0

        /ip firewall filter
        add chain=input action=accept protocol=tcp dst-port=22 comment=SSH
        add chain=forward action=accept connection-state=established,related
        add chain=forward action=accept src-address=192.168.88.0/24 dst-address=0.0.0.0/0
        add chain=forward action=drop comment=default-deny

        /ip firewall nat
        add chain=srcnat out-interface=WAN action=masquerade
        add chain=dstnat action=dst-nat to-addresses=192.168.88.50 to-ports=443 protocol=tcp dst-address=203.0.113.10 in-interface=WAN

        /ip route
        add dst-address=0.0.0.0/0 gateway=203.0.113.9 distance=1

        /user
        add name=admin group=full password="=hashed="

        /snmp community
        add name=ops-secure addresses=192.168.88.0/24

        /radius
        add address=192.168.88.2 secret=radsecret service=login

        /ip ipsec peer
        add name=peer1 address=198.51.100.5 secret=pskhere exchange-mode=ike2

        /ip service
        set telnet disabled=yes
        set ftp disabled=yes
        set www disabled=no
        set www-ssl disabled=no
        """
    )


@pytest.fixture
def mikrotik_changed(mikrotik_baseline: str) -> str:
    extra = textwrap.dedent(
        """\
        /user
        add name=intruder group=full password="x"

        /snmp community
        add name=public addresses=0.0.0.0/0 write-access=yes

        /ip service
        set telnet disabled=no

        /ip firewall filter
        add chain=forward action=accept protocol=tcp dst-port=3389 src-address=0.0.0.0/0 dst-address=192.168.88.50 comment=RDP-test
        """
    )
    return mikrotik_baseline + "\n" + extra


def test_parse_routeros_props_commas_in_value():
    d = parse_routeros_props("connection-state=established,related chain=forward")
    assert d["connection-state"] == "established,related"
    assert d["chain"] == "forward"


def test_looks_like_mikrotik(mikrotik_baseline: str):
    assert looks_like_mikrotik(mikrotik_baseline) is True


def test_detect_vendor_mikrotik(mikrotik_baseline: str):
    assert detect_vendor(mikrotik_baseline) == "mikrotik"
    assert vendor_display_name("mikrotik") == "MikroTik RouterOS"


def test_looks_like_backup_mikrotik(mikrotik_baseline: str):
    assert looks_like_backup(mikrotik_baseline) is True


def test_parse_backup_text_dispatches(mikrotik_baseline: str):
    b = parse_backup_text(mikrotik_baseline)
    assert b.vendor == "mikrotik"
    assert b.hostname == "edge-mik"
    assert "RouterOS" in (b.version or "")


def test_parse_sections(mikrotik_baseline: str):
    b = parse_mikrotik_backup(mikrotik_baseline)
    assert b.vendor == "mikrotik"
    assert len(b.interfaces) >= 2
    wan = next(i for i in b.interfaces if i.name == "WAN")
    assert wan.cidr and "203.0.113" in wan.cidr
    assert any(r.get("format_type") == "mikrotik" for r in b.acls)
    drop = next(r for r in b.acls if r.get("action") == "deny")
    assert drop["policy_name"] == "default-deny"
    nat_static = [n for n in b.nat_rules if n.nat_type == "static" and n.direction == "inbound"]
    assert len(nat_static) == 1
    assert nat_static[0].original_destination == "203.0.113.10"
    dyn = [n for n in b.nat_rules if n.nat_type == "dynamic"]
    assert len(dyn) == 1
    assert b.static_routes and b.static_routes[0].next_hop == "203.0.113.9"
    admin = next(u for u in b.users if u.username == "admin")
    assert admin.privilege == 15
    assert b.snmp_communities[0].community == "ops-secure"
    assert b.aaa_servers[0].address == "192.168.88.2"
    assert b.vpn_peers[0].psk_present is True
    assert b.service_flags.telnet_enabled is False


def test_diff_users_snmp_services(mikrotik_baseline: str, mikrotik_changed: str):
    bl = parse_mikrotik_backup(mikrotik_baseline)
    ch = parse_mikrotik_backup(mikrotik_changed)
    d = diff_backups(bl, ch)
    sec = d["sections"]
    assert sec["users"].get("added")
    assert sec["snmp_communities"].get("added")
    findings = assess_backup_diff(d)
    titles = " ".join(f.get("title", "") for f in findings)
    assert "intruder" in titles or "privilege" in titles.lower()
    assert "public" in titles.lower() or "SNMP" in titles
    assert "telnet" in titles.lower()


def test_pipeline_e2e(mikrotik_baseline: str, mikrotik_changed: str):
    result = run_backup_pipeline(mikrotik_baseline, mikrotik_changed)
    assert not result["errors"]
    assert result["baseline_backup"].vendor == "mikrotik"
    assert result["decision"] is not None
    decision = overall_decision(result["findings"])
    assert decision is not None


def test_pipeline_identical_ok(mikrotik_baseline: str):
    result = run_backup_pipeline(mikrotik_baseline, mikrotik_baseline)
    assert not result["errors"]
    assert result["findings"] == [] or result["decision"] is not None


def test_empty_config():
    b = parse_mikrotik_backup("")
    assert b.parser_confidence == "Low"
