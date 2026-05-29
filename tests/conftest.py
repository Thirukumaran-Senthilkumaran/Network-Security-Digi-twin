import pytest


@pytest.fixture
def format1_config():
    return """rule 1 allow 10.0.0.0/24 192.168.1.10 443
rule 2 deny any 192.168.1.20 22
"""


@pytest.fixture
def format2_config():
    return """allow 10.0.0.0/24 192.168.1.10 443
deny any 192.168.1.20 22
"""


@pytest.fixture
def format3_config():
    return """rule 10 allow src=10.0.0.0/24 dst=192.168.1.10 port=443
rule 20 deny src=any dst=192.168.1.20 port=22
"""


@pytest.fixture
def cisco_acl_config():
    return """access-list 100 permit tcp any host 192.168.1.30 eq 3389
access-list 100 permit udp any host 192.168.1.40 eq 53
access-list 100 deny ip any host 192.168.1.50
"""


@pytest.fixture
def mixed_invalid_config():
    return """access-list 100 permit tcp any host 192.168.1.30 eq 3389
this is invalid line
rule 2 allow 10.0.0.0/24 192.168.1.20 443
another unsupported thing
"""


@pytest.fixture
def before_rule_source_narrow():
    return {
        "rule_id": "1",
        "action": "allow",
        "source": "10.0.0.0/24",
        "destination": "192.168.1.10",
        "port": "443",
        "protocol": "tcp",
    }


@pytest.fixture
def after_rule_source_wide():
    return {
        "rule_id": "1",
        "action": "allow",
        "source": "any",
        "destination": "192.168.1.10",
        "port": "443",
        "protocol": "tcp",
    }


@pytest.fixture
def before_rule_deny_ssh():
    return {
        "rule_id": "100_1",
        "action": "deny",
        "source": "any",
        "destination": "192.168.1.60",
        "port": "22",
        "protocol": "tcp",
    }


@pytest.fixture
def after_rule_allow_ssh():
    return {
        "rule_id": "100_1",
        "action": "allow",
        "source": "any",
        "destination": "192.168.1.60",
        "port": "22",
        "protocol": "tcp",
    }


@pytest.fixture
def high_risk_diff():
    return {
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
            },
            {
                "rule_id": "100_3",
                "before": {
                    "rule_id": "100_3",
                    "action": "deny",
                    "source": "any",
                    "destination": "192.168.1.50",
                    "port": "any",
                    "protocol": "ip",
                },
                "after": {
                    "rule_id": "100_3",
                    "action": "allow",
                    "source": "any",
                    "destination": "192.168.1.50",
                    "port": "any",
                    "protocol": "ip",
                },
                "change_reason": "Action changed: deny → allow",
                "change_category": "broadened_access",
                "change_flags": ["action_deny_to_allow"],
                "source_scope": "unchanged",
                "destination_scope": "unchanged",
                "protocol_scope": "unchanged",
                "port_scope": "unchanged",
            },
        ],
    }


@pytest.fixture
def high_risk_findings():
    return [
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
            "rule_id": "100_3",
            "issue": "Previously denied IP traffic is now allowed",
            "details": "Rule 100_3 changed from deny to allow for IP traffic from any to 192.168.1.50.",
            "why_it_matters": "This broadens IP access.",
            "finding_code": "broad_ip_exposure",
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


@pytest.fixture
def high_risk_blast():
    return [
        {
            "rule_id": "100_1",
            "impact_level": "High",
            "affected_asset": "192.168.1.30",
            "exposure_type": "Public TCP exposure (RDP)",
            "blast_radius": "Single destination directly exposed from any source",
            "summary": "192.168.1.30 is exposed to public TCP access on port 3389 (RDP).",
            "why_it_matters": "This could expose a sensitive TCP service.",
            "exposure_code": "public_tcp_exposure",
        },
        {
            "rule_id": "100_3",
            "impact_level": "High",
            "affected_asset": "192.168.1.50",
            "exposure_type": "Broad IP exposure",
            "blast_radius": "Destination reachable from any source over all IP traffic",
            "summary": "192.168.1.50 is reachable from any source over broad IP access.",
            "why_it_matters": "This introduces broad layer-3 reachability.",
            "exposure_code": "broad_ip_exposure",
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


@pytest.fixture
def low_risk_diff():
    return {
        "added": [],
        "removed": [],
        "modified": [
            {
                "rule_id": "102_1",
                "before": {
                    "rule_id": "102_1",
                    "action": "allow",
                    "source": "any",
                    "destination": "192.168.3.10",
                    "port": "443",
                    "protocol": "tcp",
                },
                "after": {
                    "rule_id": "102_1",
                    "action": "allow",
                    "source": "10.0.0.0/24",
                    "destination": "192.168.3.10",
                    "port": "443",
                    "protocol": "tcp",
                },
                "change_reason": "Source scope narrowed: any → 10.0.0.0/24",
                "change_category": "restricted_access",
                "change_flags": ["source_narrowed"],
                "source_scope": "narrowed",
                "destination_scope": "unchanged",
                "protocol_scope": "unchanged",
                "port_scope": "unchanged",
            }
        ],
    }


@pytest.fixture
def low_risk_findings():
    return []


@pytest.fixture
def low_risk_blast():
    return []