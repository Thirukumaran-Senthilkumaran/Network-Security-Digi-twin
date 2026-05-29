from service_catalog import (
    normalize_protocol,
    normalize_port,
    get_service_name,
    is_admin_service,
    is_sensitive_service,
    is_broad_ip_rule,
)


def test_normalize_protocol():
    assert normalize_protocol(" TCP ") == "tcp"
    assert normalize_protocol("Udp") == "udp"
    assert normalize_protocol("IP") == "ip"


def test_normalize_port():
    assert normalize_port(" 22 ") == "22"
    assert normalize_port(3389) == "3389"
    assert normalize_port("ANY") == "any"


def test_get_service_name_tcp():
    assert get_service_name("tcp", "22") == "SSH"
    assert get_service_name("tcp", "3389") == "RDP"
    assert get_service_name("tcp", "443") == "HTTPS"


def test_get_service_name_udp():
    assert get_service_name("udp", "53") == "DNS"
    assert get_service_name("udp", "161") == "SNMP"
    assert get_service_name("udp", "123") == "NTP"


def test_get_service_name_unknown():
    assert get_service_name("tcp", "9999") is None
    assert get_service_name("udp", "9999") is None
    assert get_service_name("ip", "any") is None


def test_is_admin_service():
    assert is_admin_service("tcp", "22") is True
    assert is_admin_service("tcp", "23") is True
    assert is_admin_service("tcp", "3389") is True
    assert is_admin_service("tcp", "5900") is True
    assert is_admin_service("tcp", "443") is False
    assert is_admin_service("udp", "22") is False


def test_is_sensitive_service_tcp():
    assert is_sensitive_service("tcp", "22") is True
    assert is_sensitive_service("tcp", "3389") is True
    assert is_sensitive_service("tcp", "443") is True
    assert is_sensitive_service("tcp", "9999") is False


def test_is_sensitive_service_udp():
    assert is_sensitive_service("udp", "53") is True
    assert is_sensitive_service("udp", "161") is True
    assert is_sensitive_service("udp", "514") is True
    assert is_sensitive_service("udp", "9999") is False


def test_is_broad_ip_rule():
    assert is_broad_ip_rule("ip") is True
    assert is_broad_ip_rule(" IP ") is True
    assert is_broad_ip_rule("tcp") is False
    assert is_broad_ip_rule("udp") is False