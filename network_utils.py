import ipaddress


def normalize_endpoint(value):
    return str(value).strip().lower()


def is_any(value):
    return normalize_endpoint(value) == "any"


def parse_network(value):
    """
    Best-effort parser for:
    - any
    - host IP
    - plain IP
    - CIDR subnet
    Returns:
        "any" | IPv4Address | IPv4Network | None
    """
    value = normalize_endpoint(value)

    if value == "any":
        return "any"

    try:
        if "/" in value:
            return ipaddress.ip_network(value, strict=False)
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def endpoint_scope_rank(value):
    value = normalize_endpoint(value)

    if value == "any":
        return 4

    parsed = parse_network(value)
    if parsed is None:
        return 0

    if isinstance(parsed, ipaddress.IPv4Address):
        return 1

    if isinstance(parsed, ipaddress.IPv4Network):
        prefix = parsed.prefixlen
        if prefix <= 16:
            return 3
        return 2

    return 0


def compare_endpoint_scope(before, after):
    """
    Returns:
      - widened
      - narrowed
      - unchanged
      - changed
      - unknown
    """
    before = normalize_endpoint(before)
    after = normalize_endpoint(after)

    if before == after:
        return "unchanged"

    if before == "any" and after != "any":
        return "narrowed"

    if before != "any" and after == "any":
        return "widened"

    before_parsed = parse_network(before)
    after_parsed = parse_network(after)

    if before_parsed is None or after_parsed is None:
        return "changed"

    if isinstance(before_parsed, ipaddress.IPv4Address) and isinstance(after_parsed, ipaddress.IPv4Address):
        return "changed"

    if isinstance(before_parsed, ipaddress.IPv4Address) and isinstance(after_parsed, ipaddress.IPv4Network):
        if before_parsed in after_parsed:
            return "widened"
        return "changed"

    if isinstance(before_parsed, ipaddress.IPv4Network) and isinstance(after_parsed, ipaddress.IPv4Address):
        if after_parsed in before_parsed:
            return "narrowed"
        return "changed"

    if isinstance(before_parsed, ipaddress.IPv4Network) and isinstance(after_parsed, ipaddress.IPv4Network):
        if before_parsed == after_parsed:
            return "unchanged"
        if before_parsed.subnet_of(after_parsed):
            return "widened"
        if after_parsed.subnet_of(before_parsed):
            return "narrowed"
        return "changed"

    return "unknown"


def compare_protocol_scope(before_protocol, after_protocol):
    before_protocol = str(before_protocol).lower()
    after_protocol = str(after_protocol).lower()

    if before_protocol == after_protocol:
        return "unchanged"

    if before_protocol in ["tcp", "udp"] and after_protocol == "ip":
        return "widened"

    if before_protocol == "ip" and after_protocol in ["tcp", "udp"]:
        return "narrowed"

    return "changed"


def compare_port_scope(before_protocol, before_port, after_protocol, after_port):
    before_protocol = str(before_protocol).lower()
    after_protocol = str(after_protocol).lower()
    before_port = str(before_port).lower()
    after_port = str(after_port).lower()

    if before_protocol == after_protocol and before_port == after_port:
        return "unchanged"

    if after_protocol == "ip":
        return "widened"

    if before_port == "any" and after_port != "any":
        return "narrowed"

    if before_port != "any" and after_port == "any":
        return "widened"

    return "changed"


def classify_change(before_rule, after_rule):
    """
    Structured classification of rule change.
    """
    before_action = str(before_rule.get("action", "")).lower()
    after_action = str(after_rule.get("action", "")).lower()

    before_protocol = str(before_rule.get("protocol", "tcp")).lower()
    after_protocol = str(after_rule.get("protocol", "tcp")).lower()

    before_source = before_rule.get("source", "")
    after_source = after_rule.get("source", "")

    before_destination = before_rule.get("destination", "")
    after_destination = after_rule.get("destination", "")

    before_port = before_rule.get("port", "any")
    after_port = after_rule.get("port", "any")

    source_scope = compare_endpoint_scope(before_source, after_source)
    destination_scope = compare_endpoint_scope(before_destination, after_destination)
    protocol_scope = compare_protocol_scope(before_protocol, after_protocol)
    port_scope = compare_port_scope(before_protocol, before_port, after_protocol, after_port)

    flags = []

    if before_action != after_action:
        if before_action == "deny" and after_action == "allow":
            flags.append("action_deny_to_allow")
        elif before_action == "allow" and after_action == "deny":
            flags.append("action_allow_to_deny")
        else:
            flags.append("action_changed")

    if source_scope == "widened":
        flags.append("source_widened")
    elif source_scope == "narrowed":
        flags.append("source_narrowed")
    elif source_scope == "changed":
        flags.append("source_changed")

    if destination_scope == "widened":
        flags.append("destination_widened")
    elif destination_scope == "narrowed":
        flags.append("destination_narrowed")
    elif destination_scope == "changed":
        flags.append("destination_changed")

    if protocol_scope == "widened":
        flags.append("protocol_widened")
    elif protocol_scope == "narrowed":
        flags.append("protocol_narrowed")
    elif protocol_scope == "changed":
        flags.append("protocol_changed")

    if port_scope == "widened":
        flags.append("service_scope_widened")
    elif port_scope == "narrowed":
        flags.append("service_scope_narrowed")
    elif port_scope == "changed":
        flags.append("port_changed")

    broadening_flags = {
        "action_deny_to_allow",
        "source_widened",
        "destination_widened",
        "protocol_widened",
        "service_scope_widened",
    }
    narrowing_flags = {
        "action_allow_to_deny",
        "source_narrowed",
        "destination_narrowed",
        "protocol_narrowed",
        "service_scope_narrowed",
    }

    has_broadening = any(flag in broadening_flags for flag in flags)
    has_narrowing = any(flag in narrowing_flags for flag in flags)

    if has_broadening:
        category = "broadened_access"
    elif has_narrowing:
        category = "restricted_access"
    else:
        category = "modified"

    return {
        "category": category,
        "flags": flags,
        "source_scope": source_scope,
        "destination_scope": destination_scope,
        "protocol_scope": protocol_scope,
        "port_scope": port_scope,
    }


def explain_change(before_rule, after_rule, change_info):
    reasons = []

    before_action = str(before_rule.get("action", "")).lower()
    after_action = str(after_rule.get("action", "")).lower()

    before_protocol = str(before_rule.get("protocol", "tcp")).lower()
    after_protocol = str(after_rule.get("protocol", "tcp")).lower()

    before_source = str(before_rule.get("source", "")).lower()
    after_source = str(after_rule.get("source", "")).lower()

    before_destination = str(before_rule.get("destination", "")).lower()
    after_destination = str(after_rule.get("destination", "")).lower()

    before_port = str(before_rule.get("port", "any")).lower()
    after_port = str(after_rule.get("port", "any")).lower()

    flags = change_info.get("flags", [])

    if before_action != after_action:
        reasons.append(f"Action changed: {before_action} → {after_action}")

    if "source_widened" in flags:
        reasons.append(f"Source scope widened: {before_source} → {after_source}")
    elif "source_narrowed" in flags:
        reasons.append(f"Source scope narrowed: {before_source} → {after_source}")
    elif "source_changed" in flags:
        reasons.append(f"Source changed: {before_source} → {after_source}")

    if "destination_widened" in flags:
        reasons.append(f"Destination scope widened: {before_destination} → {after_destination}")
    elif "destination_narrowed" in flags:
        reasons.append(f"Destination scope narrowed: {before_destination} → {after_destination}")
    elif "destination_changed" in flags:
        reasons.append(f"Destination changed: {before_destination} → {after_destination}")

    if "protocol_widened" in flags:
        reasons.append(f"Protocol scope widened: {before_protocol} → {after_protocol}")
    elif "protocol_narrowed" in flags:
        reasons.append(f"Protocol scope narrowed: {before_protocol} → {after_protocol}")
    elif "protocol_changed" in flags:
        reasons.append(f"Protocol changed: {before_protocol} → {after_protocol}")

    if "service_scope_widened" in flags:
        reasons.append(f"Service scope widened: {before_port} → {after_port}")
    elif "service_scope_narrowed" in flags:
        reasons.append(f"Service scope narrowed: {before_port} → {after_port}")
    elif "port_changed" in flags:
        reasons.append(f"Port changed: {before_port} → {after_port}")

    if not reasons:
        reasons.append("Rule content changed")

    return " | ".join(reasons)