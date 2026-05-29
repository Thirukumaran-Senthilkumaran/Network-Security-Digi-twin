def normalize_protocol(protocol):
    return str(protocol).strip().lower()


def normalize_port(port):
    return str(port).strip().lower()


TCP_SERVICE_MAP = {
    "22": "SSH",
    "23": "Telnet",
    "80": "HTTP",
    "443": "HTTPS",
    "445": "SMB",
    "139": "NetBIOS",
    "3389": "RDP",
    "3306": "MySQL",
    "5432": "PostgreSQL",
    "1433": "MSSQL",
    "1521": "Oracle DB",
    "5900": "VNC",
}

UDP_SERVICE_MAP = {
    "53": "DNS",
    "67": "DHCP Server",
    "68": "DHCP Client",
    "69": "TFTP",
    "123": "NTP",
    "161": "SNMP",
    "162": "SNMP Trap",
    "500": "IKE",
    "514": "Syslog",
}

ADMIN_TCP_PORTS = {"22", "23", "3389", "5900"}
SENSITIVE_TCP_PORTS = set(TCP_SERVICE_MAP.keys())
SENSITIVE_UDP_PORTS = set(UDP_SERVICE_MAP.keys())


def get_service_name(protocol, port):
    protocol = normalize_protocol(protocol)
    port = normalize_port(port)

    if protocol == "tcp":
        return TCP_SERVICE_MAP.get(port)
    if protocol == "udp":
        return UDP_SERVICE_MAP.get(port)
    return None


def is_admin_service(protocol, port):
    protocol = normalize_protocol(protocol)
    port = normalize_port(port)
    return protocol == "tcp" and port in ADMIN_TCP_PORTS


def is_sensitive_service(protocol, port):
    protocol = normalize_protocol(protocol)
    port = normalize_port(port)

    if protocol == "tcp":
        return port in SENSITIVE_TCP_PORTS
    if protocol == "udp":
        return port in SENSITIVE_UDP_PORTS
    return False


def is_broad_ip_rule(protocol):
    return normalize_protocol(protocol) == "ip"