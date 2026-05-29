def _rule_protocol(rule):
    return str(rule.get("protocol", "tcp")).lower()


def _rule_action(rule):
    return str(rule.get("action", "")).lower()


def _rule_source(rule):
    return str(rule.get("source", "")).lower()


def _rule_destination(rule):
    return str(rule.get("destination", "")).lower()


def _rule_port(rule):
    return str(rule.get("port", "any")).lower()


def _is_any(value):
    return str(value).lower() == "any"


def _same_or_broader_protocol(earlier_protocol, later_protocol):
    if earlier_protocol == "ip":
        return True
    return earlier_protocol == later_protocol


def _same_or_broader_source(earlier_source, later_source):
    if _is_any(earlier_source):
        return True
    return earlier_source == later_source


def _same_or_broader_destination(earlier_destination, later_destination):
    if _is_any(earlier_destination):
        return True
    return earlier_destination == later_destination


def _same_or_broader_port(earlier_rule, later_rule):
    earlier_protocol = _rule_protocol(earlier_rule)
    later_protocol = _rule_protocol(later_rule)

    if earlier_protocol == "ip":
        return True

    earlier_port = _rule_port(earlier_rule)
    later_port = _rule_port(later_rule)

    if earlier_port == "any":
        return True

    return earlier_port == later_port


def _covers(earlier_rule, later_rule):
    return (
        _same_or_broader_protocol(_rule_protocol(earlier_rule), _rule_protocol(later_rule))
        and _same_or_broader_source(_rule_source(earlier_rule), _rule_source(later_rule))
        and _same_or_broader_destination(_rule_destination(earlier_rule), _rule_destination(later_rule))
        and _same_or_broader_port(earlier_rule, later_rule)
    )


def detect_acl_sequence_warnings(rules):
    """
    Best-effort ACL sequence warnings.
    This does NOT fully emulate vendor ACL behavior.
    It only flags obvious broad-rule and shadowing risks.
    """
    warnings = []

    if not rules:
        return warnings

    # Only meaningfully apply to Cisco ACL subset for now
    cisco_rules = [r for r in rules if str(r.get("format_type", "")) == "cisco_acl"]

    if not cisco_rules:
        return warnings

    # Rule-by-rule sequence checks
    for i, rule in enumerate(cisco_rules):
        rule_id = rule.get("rule_id", f"rule_{i+1}")
        action = _rule_action(rule)
        protocol = _rule_protocol(rule)
        source = _rule_source(rule)
        destination = _rule_destination(rule)
        port = _rule_port(rule)

        # Direct red-flag: permit ip any any
        if action == "allow" and protocol == "ip" and source == "any" and destination == "any":
            warnings.append({
                "severity": "High",
                "rule_id": rule_id,
                "warning": "Broad any-to-any IP allow detected in ACL order",
                "details": f"Rule {rule_id} allows IP traffic from any source to any destination.",
                "why_it_matters": "A broad early IP allow can make later restrictive rules ineffective and severely weaken segmentation."
            })

        # Broad public admin/service permit
        if action == "allow" and source == "any" and protocol in ["tcp", "udp"]:
            if port in ["22", "23", "3389", "445", "161"]:
                warnings.append({
                    "severity": "High",
                    "rule_id": rule_id,
                    "warning": "Potentially dangerous broad service permit appears in ACL order",
                    "details": f"Rule {rule_id} allows {protocol.upper()} service traffic from any source on port {port}.",
                    "why_it_matters": "A broad early permit for a sensitive service may override the intended protection effect of later rules."
                })

    # Shadowing / overlap checks
    for i in range(len(cisco_rules)):
        earlier = cisco_rules[i]
        earlier_id = earlier.get("rule_id", f"rule_{i+1}")

        for j in range(i + 1, len(cisco_rules)):
            later = cisco_rules[j]
            later_id = later.get("rule_id", f"rule_{j+1}")

            if _covers(earlier, later):
                earlier_action = _rule_action(earlier)
                later_action = _rule_action(later)

                # Broad permit before later deny
                if earlier_action == "allow" and later_action == "deny":
                    warnings.append({
                        "severity": "High",
                        "rule_id": f"{earlier_id} -> {later_id}",
                        "warning": "Earlier broad permit may shadow later deny",
                        "details": f"Rule {earlier_id} appears broad enough to match traffic before later deny rule {later_id}.",
                        "why_it_matters": "If an earlier broader permit matches first, the later deny may never take effect."
                    })

                # Exact/near duplicate action overlap
                elif earlier_action == later_action:
                    warnings.append({
                        "severity": "Medium",
                        "rule_id": f"{earlier_id} -> {later_id}",
                        "warning": "Earlier rule may overlap or make later rule redundant",
                        "details": f"Rule {earlier_id} appears broad enough to cover later rule {later_id}.",
                        "why_it_matters": "Overlapping rules can create policy confusion, hide intent, and make ACL maintenance less reliable."
                    })

                # Earlier deny before later permit can also be noteworthy
                elif earlier_action == "deny" and later_action == "allow":
                    warnings.append({
                        "severity": "Medium",
                        "rule_id": f"{earlier_id} -> {later_id}",
                        "warning": "Earlier deny may block traffic before later allow is evaluated",
                        "details": f"Rule {earlier_id} appears broad enough to match traffic before later allow rule {later_id}.",
                        "why_it_matters": "This can create an ineffective allow rule and lead to policy misunderstandings."
                    })

    # Deduplicate warnings
    deduped = []
    seen = set()
    for item in warnings:
        key = (item["rule_id"], item["warning"], item["details"])
        if key not in seen:
            seen.add(key)
            deduped.append(item)

    return deduped