"""End-to-end tests for the Sophos SFOS / XG backup parser (v0.3.0c).

Covers:
- XML detection routes Sophos text to the new parser (and not Palo Alto)
- Address + service resolution tables
- Section parsing: hostname/version, interfaces (with public-IP marking),
  IPHost / IPHostGroup, Services, FirewallRule with name resolution,
  NATRule, StaticRoute (default-route detection), Login (priv-15 from
  Administrator profile), SNMPCommunity, IPSecConnection (weak-crypto detection),
  SystemServices flags (SSHv1, Telnet, HTTP, HTTPS).
- Diff engine: added admin user, default 'public' SNMP, added inbound
  RDP NAT, added weak IPsec peer, added permit-SSH FirewallRule.
- Risk engine: priv-15 user, default community, RDP NAT, weak crypto,
  Telnet enabled.
- Full pipeline: parse → diff → risk → decision = Block, identical = Allow.
"""

from __future__ import annotations

import textwrap

import pytest

from backup_pipeline import looks_like_backup, run_backup_pipeline
from diff_engine_backup import diff_backups
from parsers.sophos_backup import (
    _build_address_table,
    _build_service_table,
    _looks_like_sophos,
    _parse_xml_root,
    parse_sophos_backup,
)
from parsers.vendor_detect import detect_vendor
from risk_engine_backup import assess_backup_diff, overall_decision


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def sophos_baseline() -> str:
    return textwrap.dedent(
        """\
        <?xml version="1.0" encoding="UTF-8"?>
        <Configuration APIVersion="1900">
          <System>
            <Hostname>SF-edge-01</Hostname>
            <DeviceName>XG-115W</DeviceName>
            <SFOSVersion>SFOS 19.5.2</SFOSVersion>
            <SystemServices>
              <SSHv1>Disable</SSHv1>
              <Telnet>Disable</Telnet>
              <HTTP>Disable</HTTP>
              <HTTPS>Enable</HTTPS>
            </SystemServices>
          </System>
          <Interface>
            <Configuration>
              <Name>Port1</Name>
              <Zone>WAN</Zone>
              <IPAddress>203.0.113.10</IPAddress>
              <NetMask>255.255.255.252</NetMask>
              <Description>Primary WAN uplink</Description>
            </Configuration>
            <Configuration>
              <Name>Port2</Name>
              <Zone>LAN</Zone>
              <IPAddress>192.168.10.1</IPAddress>
              <NetMask>255.255.255.0</NetMask>
            </Configuration>
          </Interface>
          <IPHost>
            <Name>WEB-SERVER</Name>
            <HostType>IP</HostType>
            <IPAddress>192.168.10.50</IPAddress>
          </IPHost>
          <IPHost>
            <Name>OFFICE-LAN</Name>
            <HostType>Network</HostType>
            <IPAddress>192.168.10.0</IPAddress>
            <Subnet>255.255.255.0</Subnet>
          </IPHost>
          <IPHostGroup>
            <Name>INTERNAL-NETS</Name>
            <HostList>
              <Host>OFFICE-LAN</Host>
            </HostList>
          </IPHostGroup>
          <Services>
            <Name>HTTPS-CUSTOM</Name>
            <Type>TCPorUDP</Type>
            <ServiceDetails>
              <ServiceDetail>
                <Protocol>TCP</Protocol>
                <DestinationPort>443</DestinationPort>
              </ServiceDetail>
            </ServiceDetails>
          </Services>
          <FirewallRule>
            <Name>WAN-IN-WEB</Name>
            <Status>Enable</Status>
            <Action>Accept</Action>
            <NetworkPolicy>
              <SourceZones>
                <Zone>WAN</Zone>
              </SourceZones>
              <DestinationZones>
                <Zone>LAN</Zone>
              </DestinationZones>
              <SourceNetworks>
                <Network>Any</Network>
              </SourceNetworks>
              <DestinationNetworks>
                <Network>WEB-SERVER</Network>
              </DestinationNetworks>
              <Services>
                <Service>HTTPS</Service>
              </Services>
            </NetworkPolicy>
          </FirewallRule>
          <FirewallRule>
            <Name>LAN-OUT-ANY</Name>
            <Status>Enable</Status>
            <Action>Accept</Action>
            <NetworkPolicy>
              <SourceZones>
                <Zone>LAN</Zone>
              </SourceZones>
              <DestinationZones>
                <Zone>WAN</Zone>
              </DestinationZones>
              <SourceNetworks>
                <Network>OFFICE-LAN</Network>
              </SourceNetworks>
              <DestinationNetworks>
                <Network>Any</Network>
              </DestinationNetworks>
              <Services>
                <Service>Any</Service>
              </Services>
            </NetworkPolicy>
          </FirewallRule>
          <NATRule>
            <Name>WEB-DNAT</Name>
            <OriginalDestinationNetworks>
              <Network>OFFICE-LAN</Network>
            </OriginalDestinationNetworks>
            <TranslatedDestination>WEB-SERVER</TranslatedDestination>
            <InboundInterface>Port1</InboundInterface>
            <OriginalServices>
              <Service>HTTPS</Service>
            </OriginalServices>
          </NATRule>
          <StaticRoute>
            <Destination>0.0.0.0</Destination>
            <Netmask>0.0.0.0</Netmask>
            <Gateway>203.0.113.9</Gateway>
            <Interface>Port1</Interface>
          </StaticRoute>
          <Login>
            <Username>admin</Username>
            <Profile>Administrator</Profile>
            <Password>encryptedhash</Password>
          </Login>
          <Login>
            <Username>helpdesk</Username>
            <Profile>Audit Admin</Profile>
            <Password>encryptedhash</Password>
          </Login>
          <SNMPCommunity>
            <Name>ops-secure-9</Name>
            <Community>secure-string</Community>
            <Access>RO</Access>
          </SNMPCommunity>
          <RADIUSServer>
            <Name>radius-1</Name>
            <ServerIP>10.0.0.20</ServerIP>
            <SharedSecret>shared-key</SharedSecret>
          </RADIUSServer>
          <IPSecConnection>
            <Name>VPN-HQ</Name>
            <RemoteHost>198.51.100.50</RemoteHost>
            <IKEVersion>2</IKEVersion>
            <Encryption>AES256</Encryption>
            <AuthHash>SHA256</AuthHash>
            <DHGroup>14</DHGroup>
            <PSKKey>encryptedpsk</PSKKey>
          </IPSecConnection>
        </Configuration>
        """
    )


@pytest.fixture
def sophos_changed() -> str:
    """Adds:
    - new admin 'rogue' (Administrator → priv 15) → high
    - default community 'public' SNMP → high
    - new inbound NAT exposing RDP (3389) → high
    - new IPsec peer with weak crypto (DES + MD5 + DH-2) → high
    - new firewall rule allowing SSH inbound from any → broad
    - Telnet enabled in SystemServices
    """
    return textwrap.dedent(
        """\
        <?xml version="1.0" encoding="UTF-8"?>
        <Configuration APIVersion="1900">
          <System>
            <Hostname>SF-edge-01</Hostname>
            <DeviceName>XG-115W</DeviceName>
            <SFOSVersion>SFOS 19.5.2</SFOSVersion>
            <SystemServices>
              <SSHv1>Disable</SSHv1>
              <Telnet>Enable</Telnet>
              <HTTP>Disable</HTTP>
              <HTTPS>Enable</HTTPS>
            </SystemServices>
          </System>
          <Interface>
            <Configuration>
              <Name>Port1</Name>
              <Zone>WAN</Zone>
              <IPAddress>203.0.113.10</IPAddress>
              <NetMask>255.255.255.252</NetMask>
            </Configuration>
            <Configuration>
              <Name>Port2</Name>
              <Zone>LAN</Zone>
              <IPAddress>192.168.10.1</IPAddress>
              <NetMask>255.255.255.0</NetMask>
            </Configuration>
          </Interface>
          <IPHost>
            <Name>WEB-SERVER</Name>
            <HostType>IP</HostType>
            <IPAddress>192.168.10.50</IPAddress>
          </IPHost>
          <IPHost>
            <Name>OFFICE-LAN</Name>
            <HostType>Network</HostType>
            <IPAddress>192.168.10.0</IPAddress>
            <Subnet>255.255.255.0</Subnet>
          </IPHost>
          <IPHost>
            <Name>JUMP-HOST</Name>
            <HostType>IP</HostType>
            <IPAddress>192.168.10.99</IPAddress>
          </IPHost>
          <IPHost>
            <Name>RDP-HOST</Name>
            <HostType>IP</HostType>
            <IPAddress>192.168.10.200</IPAddress>
          </IPHost>
          <Services>
            <Name>HTTPS-CUSTOM</Name>
            <Type>TCPorUDP</Type>
            <ServiceDetails>
              <ServiceDetail>
                <Protocol>TCP</Protocol>
                <DestinationPort>443</DestinationPort>
              </ServiceDetail>
            </ServiceDetails>
          </Services>
          <FirewallRule>
            <Name>WAN-IN-WEB</Name>
            <Status>Enable</Status>
            <Action>Accept</Action>
            <NetworkPolicy>
              <SourceZones><Zone>WAN</Zone></SourceZones>
              <DestinationZones><Zone>LAN</Zone></DestinationZones>
              <SourceNetworks><Network>Any</Network></SourceNetworks>
              <DestinationNetworks><Network>WEB-SERVER</Network></DestinationNetworks>
              <Services><Service>HTTPS</Service></Services>
            </NetworkPolicy>
          </FirewallRule>
          <FirewallRule>
            <Name>LAN-OUT-ANY</Name>
            <Status>Enable</Status>
            <Action>Accept</Action>
            <NetworkPolicy>
              <SourceZones><Zone>LAN</Zone></SourceZones>
              <DestinationZones><Zone>WAN</Zone></DestinationZones>
              <SourceNetworks><Network>OFFICE-LAN</Network></SourceNetworks>
              <DestinationNetworks><Network>Any</Network></DestinationNetworks>
              <Services><Service>Any</Service></Services>
            </NetworkPolicy>
          </FirewallRule>
          <FirewallRule>
            <Name>WAN-IN-SSH</Name>
            <Status>Enable</Status>
            <Action>Accept</Action>
            <NetworkPolicy>
              <SourceZones><Zone>WAN</Zone></SourceZones>
              <DestinationZones><Zone>LAN</Zone></DestinationZones>
              <SourceNetworks><Network>Any</Network></SourceNetworks>
              <DestinationNetworks><Network>JUMP-HOST</Network></DestinationNetworks>
              <Services><Service>SSH</Service></Services>
            </NetworkPolicy>
          </FirewallRule>
          <NATRule>
            <Name>WEB-DNAT</Name>
            <OriginalDestinationNetworks>
              <Network>OFFICE-LAN</Network>
            </OriginalDestinationNetworks>
            <TranslatedDestination>WEB-SERVER</TranslatedDestination>
            <InboundInterface>Port1</InboundInterface>
            <OriginalServices><Service>HTTPS</Service></OriginalServices>
          </NATRule>
          <NATRule>
            <Name>RDP-DNAT</Name>
            <OriginalDestinationNetworks>
              <Network>OFFICE-LAN</Network>
            </OriginalDestinationNetworks>
            <TranslatedDestination>RDP-HOST</TranslatedDestination>
            <InboundInterface>Port1</InboundInterface>
            <OriginalServices><Service>RDP</Service></OriginalServices>
          </NATRule>
          <StaticRoute>
            <Destination>0.0.0.0</Destination>
            <Netmask>0.0.0.0</Netmask>
            <Gateway>203.0.113.9</Gateway>
            <Interface>Port1</Interface>
          </StaticRoute>
          <Login>
            <Username>admin</Username>
            <Profile>Administrator</Profile>
            <Password>encryptedhash</Password>
          </Login>
          <Login>
            <Username>helpdesk</Username>
            <Profile>Audit Admin</Profile>
            <Password>encryptedhash</Password>
          </Login>
          <Login>
            <Username>rogue</Username>
            <Profile>Administrator</Profile>
            <Password>encryptedhash</Password>
          </Login>
          <SNMPCommunity>
            <Name>ops-secure-9</Name>
            <Community>secure-string</Community>
            <Access>RO</Access>
          </SNMPCommunity>
          <SNMPCommunity>
            <Name>public-comm</Name>
            <Community>public</Community>
            <Access>RO</Access>
          </SNMPCommunity>
          <RADIUSServer>
            <Name>radius-1</Name>
            <ServerIP>10.0.0.20</ServerIP>
            <SharedSecret>shared-key</SharedSecret>
          </RADIUSServer>
          <IPSecConnection>
            <Name>VPN-HQ</Name>
            <RemoteHost>198.51.100.50</RemoteHost>
            <IKEVersion>2</IKEVersion>
            <Encryption>AES256</Encryption>
            <AuthHash>SHA256</AuthHash>
            <DHGroup>14</DHGroup>
            <PSKKey>encryptedpsk</PSKKey>
          </IPSecConnection>
          <IPSecConnection>
            <Name>VPN-WEAK</Name>
            <RemoteHost>198.51.100.99</RemoteHost>
            <IKEVersion>1</IKEVersion>
            <Encryption>DES</Encryption>
            <AuthHash>MD5</AuthHash>
            <DHGroup>2</DHGroup>
            <PSKKey>encryptedpsk</PSKKey>
          </IPSecConnection>
        </Configuration>
        """
    )


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


def test_detect_vendor_routes_to_sophos(sophos_baseline):
    assert detect_vendor(sophos_baseline) == "sophos"
    assert _looks_like_sophos(sophos_baseline) is True


def test_detect_does_not_confuse_paloalto_with_sophos():
    pan = '<?xml version="1.0"?><config><devices><entry/></devices></config>'
    assert detect_vendor(pan) == "paloalto"


def test_looks_like_backup_for_sophos(sophos_baseline):
    assert looks_like_backup(sophos_baseline) is True


# ---------------------------------------------------------------------------
# XML walker + tables
# ---------------------------------------------------------------------------


def test_xml_root_handles_response_wrapper():
    text = '<?xml version="1.0"?><Response><Configuration><System><Hostname>x</Hostname></System></Configuration></Response>'
    root = _parse_xml_root(text)
    assert root is not None
    assert root.tag == "Configuration"
    assert root.find(".//Hostname").text == "x"


def test_address_table_resolves_ip_network_and_any(sophos_baseline):
    root = _parse_xml_root(sophos_baseline)
    table = _build_address_table(root)
    assert table["WEB-SERVER"] == "192.168.10.50"
    assert table["OFFICE-LAN"] == "192.168.10.0/24"
    assert table["Any"] == "any"
    assert table["INTERNAL-NETS"] == "192.168.10.0/24"


def test_service_table_includes_builtins_and_custom(sophos_baseline):
    root = _parse_xml_root(sophos_baseline)
    table = _build_service_table(root)
    assert table["HTTPS"] == ("tcp", "443")
    assert table["SSH"] == ("tcp", "22")
    assert table["RDP"] == ("tcp", "3389")
    assert table["HTTPS-CUSTOM"] == ("tcp", "443")


# ---------------------------------------------------------------------------
# Section parsing
# ---------------------------------------------------------------------------


def test_parses_hostname_and_version(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    assert backup.hostname == "SF-edge-01"
    assert backup.version and "SFOS" in backup.version


def test_parses_interfaces_with_public_flag(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    by_name = {i.name: i for i in backup.interfaces}
    assert "Port1" in by_name and "Port2" in by_name
    assert by_name["Port1"].cidr == "203.0.113.10/30"
    assert by_name["Port1"].is_public is True
    assert by_name["Port1"].nameif == "WAN"
    assert by_name["Port2"].is_public is False
    assert by_name["Port2"].nameif == "LAN"


def test_parses_firewall_rule_with_resolved_destination(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    rules_by_dest = {r["destination"]: r for r in backup.acls}
    assert "192.168.10.50" in rules_by_dest
    web_rule = rules_by_dest["192.168.10.50"]
    assert web_rule["action"] == "allow"
    assert web_rule["protocol"] == "tcp"
    assert web_rule["port"] == "443"
    assert web_rule["format_type"] == "sophos"


def test_parses_dnat_as_inbound_static(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    assert backup.nat_rules
    nat = backup.nat_rules[0]
    assert nat.nat_type == "static"
    assert nat.direction == "inbound"
    assert nat.translated_destination == "192.168.10.50"
    assert nat.interface_in == "Port1"


def test_parses_default_static_route(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    defaults = [r for r in backup.static_routes if r.is_default_route]
    assert defaults
    assert defaults[0].next_hop == "203.0.113.9"
    assert defaults[0].interface == "Port1"


def test_parses_admin_with_priv_15_from_administrator_profile(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    by_username = {u.username: u for u in backup.users}
    assert "admin" in by_username
    assert by_username["admin"].privilege == 15
    assert by_username["admin"].secret_type == "encrypted"
    assert by_username["admin"].role == "Administrator"
    assert by_username["helpdesk"].privilege is None


def test_parses_snmp_community(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    assert backup.snmp_communities
    snmp = backup.snmp_communities[0]
    assert snmp.community == "secure-string"
    assert snmp.access == "RO"


def test_parses_radius_with_shared_secret(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    radius = [s for s in backup.aaa_servers if s.server_type == "radius"]
    assert radius and radius[0].address == "10.0.0.20"
    assert radius[0].key_present is True


def test_parses_ipsec_strong_crypto(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    assert backup.vpn_peers
    peer = backup.vpn_peers[0]
    assert peer.peer_id == "VPN-HQ"
    assert peer.peer_address == "198.51.100.50"
    assert peer.encryption == "aes256"
    assert peer.hashing == "sha256"
    assert peer.dh_group == "14"
    assert peer.is_weak_crypto is False
    assert peer.psk_present is True


def test_parses_object_groups_for_addresses_and_services(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    network_groups = {g.name: g for g in backup.object_groups if g.group_type == "network"}
    assert "WEB-SERVER" in network_groups
    assert "INTERNAL-NETS" in network_groups
    service_groups = {g.name: g for g in backup.object_groups if g.group_type == "service"}
    assert "HTTPS-CUSTOM" in service_groups


def test_parses_system_services_flags_baseline(sophos_baseline):
    backup = parse_sophos_backup(sophos_baseline)
    flags = backup.service_flags
    assert flags.telnet_enabled is False
    assert flags.https_server_enabled is True
    assert flags.http_server_enabled is False


# ---------------------------------------------------------------------------
# Diff + risk + pipeline (end-to-end)
# ---------------------------------------------------------------------------


def test_diff_detects_added_admin(sophos_baseline, sophos_changed):
    bl = parse_sophos_backup(sophos_baseline)
    ch = parse_sophos_backup(sophos_changed)
    diff = diff_backups(bl, ch)
    added = {u["username"] for u in diff["sections"]["users"]["added"]}
    assert "rogue" in added


def test_diff_detects_default_snmp_public(sophos_baseline, sophos_changed):
    bl = parse_sophos_backup(sophos_baseline)
    ch = parse_sophos_backup(sophos_changed)
    diff = diff_backups(bl, ch)
    added_communities = {s["community"] for s in diff["sections"]["snmp_communities"]["added"]}
    assert "public" in added_communities


def test_diff_detects_new_rdp_dnat(sophos_baseline, sophos_changed):
    bl = parse_sophos_backup(sophos_baseline)
    ch = parse_sophos_backup(sophos_changed)
    diff = diff_backups(bl, ch)
    nat_added = diff["sections"]["nat_rules"]["added"]
    assert any("RDP" in (n.get("original_port") or "") or n.get("translated_destination") == "192.168.10.200" for n in nat_added)


def test_diff_detects_weak_vpn_added(sophos_baseline, sophos_changed):
    bl = parse_sophos_backup(sophos_baseline)
    ch = parse_sophos_backup(sophos_changed)
    diff = diff_backups(bl, ch)
    vpn_added = diff["sections"]["vpn_peers"]["added"]
    assert any(p["peer_id"] == "VPN-WEAK" for p in vpn_added)


def test_diff_detects_telnet_enabled_change(sophos_baseline, sophos_changed):
    bl = parse_sophos_backup(sophos_baseline)
    ch = parse_sophos_backup(sophos_changed)
    diff = diff_backups(bl, ch)
    flags_changed = diff["sections"]["service_flags"]["changed"]
    telnet_changes = [c for c in flags_changed if c.get("flag") == "telnet_enabled"]
    assert telnet_changes
    assert telnet_changes[0]["before"] is False
    assert telnet_changes[0]["after"] is True


def test_risk_block_decision_for_sophos(sophos_baseline, sophos_changed):
    bl = parse_sophos_backup(sophos_baseline)
    ch = parse_sophos_backup(sophos_changed)
    diff = diff_backups(bl, ch)
    findings = assess_backup_diff(diff)
    decision = overall_decision(findings)
    assert decision["decision"] == "Block"

    titles = [f["title"].lower() for f in findings]
    assert any("privilege-15" in t or "rogue" in t for t in titles), titles
    assert any("public" in t and "snmp" in t for t in titles), titles
    assert any("weak" in t for t in titles), titles
    assert any("telnet" in t for t in titles), titles


def test_run_backup_pipeline_e2e_sophos(sophos_baseline, sophos_changed):
    result = run_backup_pipeline(sophos_baseline, sophos_changed)
    assert result["errors"] == []
    assert result["baseline_backup"].vendor == "sophos"
    assert result["decision"]["decision"] == "Block"
    assert result["severity_counts"]["High"] >= 3


def test_run_backup_pipeline_identical_sophos_allows(sophos_baseline):
    result = run_backup_pipeline(sophos_baseline, sophos_baseline)
    assert result["errors"] == []
    assert result["decision"]["decision"] == "Allow"
    assert result["severity_counts"]["High"] == 0


def test_sophos_pipeline_handles_empty_text():
    result = run_backup_pipeline("", "")
    assert result["errors"], "expected error for empty input"


def test_sophos_minimal_config_still_parses():
    text = textwrap.dedent(
        """\
        <?xml version="1.0"?>
        <Configuration>
          <System>
            <Hostname>minimal-sf</Hostname>
          </System>
          <FirewallRule>
            <Name>r1</Name>
            <Action>Accept</Action>
            <NetworkPolicy>
              <SourceNetworks><Network>Any</Network></SourceNetworks>
              <DestinationNetworks><Network>Any</Network></DestinationNetworks>
              <Services><Service>HTTPS</Service></Services>
            </NetworkPolicy>
          </FirewallRule>
        </Configuration>
        """
    )
    backup = parse_sophos_backup(text)
    assert backup.hostname == "minimal-sf"
    assert backup.acls and backup.acls[0]["port"] == "443"


def test_sophos_malformed_xml_returns_low_confidence():
    """Truncated XML should not crash; should set Low confidence + warning."""
    text = "<Configuration><System><Hostname>broken"
    backup = parse_sophos_backup(text)
    assert backup.parser_confidence == "Low"
    assert backup.parse_warnings
