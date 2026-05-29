def parse_os_release_block(text: str) -> dict:
    result = {}
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        result[key.strip()] = value.strip().strip('"')
    return result


def parse_ip_brief_block(text: str) -> list[dict]:
    rows = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line:
            continue

        parts = line.split()
        if len(parts) < 3:
            continue

        iface = parts[0]
        oper_state = parts[1]
        addresses = parts[2:]

        rows.append(
            {
                "interface": iface,
                "state": oper_state,
                "addresses": addresses,
            }
        )
    return rows


def parse_routes_block(text: str) -> list[str]:
    routes = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if line:
            routes.append(line)
    return routes


def parse_listening_services_block(text: str) -> list[str]:
    services = []
    for line in str(text or "").splitlines():
        line = line.rstrip()
        if not line:
            continue
        services.append(line)
    return services


def parse_ssh_enrichment(enrichment: dict) -> dict:
    return {
        "hostname": str(enrichment.get("ssh_hostname", "")).strip(),
        "os_release": parse_os_release_block(enrichment.get("ssh_os_release", "")),
        "ip_brief": parse_ip_brief_block(enrichment.get("ssh_ip_addr", "")),
        "routes": parse_routes_block(enrichment.get("ssh_routes", "")),
        "listening_services": parse_listening_services_block(enrichment.get("ssh_listening", "")),
    }