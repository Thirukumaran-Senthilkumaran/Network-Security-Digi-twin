from service_catalog import (
    get_service_name,
    is_admin_service,
    is_sensitive_service,
    is_broad_ip_rule,
)


def assess_risk(diff_result):
    findings = []

    def protocol_of(rule):
        return str(rule.get("protocol", "tcp")).lower()

    def port_of(rule):
        return str(rule.get("port", "any")).lower()

    def source_of(rule):
        return str(rule.get("source", "")).lower()

    def destination_of(rule):
        return str(rule.get("destination", "")).lower()

    def action_of(rule):
        return str(rule.get("action", "")).lower()

    def add_finding(severity, rule_id, issue, details, why_it_matters, finding_code):
        findings.append({
            "severity": severity,
            "rule_id": rule_id,
            "issue": issue,
            "details": details,
            "why_it_matters": why_it_matters,
            "finding_code": finding_code,
        })

    for rule in diff_result["added"]:
        protocol = protocol_of(rule)
        port = port_of(rule)
        source = source_of(rule)
        destination = destination_of(rule)
        action = action_of(rule)
        service_name = get_service_name(protocol, port)

        if action != "allow":
            continue

        if is_broad_ip_rule(protocol):
            if source == "any" and destination == "any":
                add_finding(
                    "High",
                    rule["rule_id"],
                    "New broad any-to-any IP allow rule",
                    f"Rule {rule['rule_id']} allows IP traffic from any source to any destination.",
                    "This is a major segmentation weakness because it creates unrestricted network reachability across the environment.",
                    "any_to_any_ip_exposure"
                )
            elif source == "any":
                add_finding(
                    "High",
                    rule["rule_id"],
                    "New broad IP allow rule from any source",
                    f"Rule {rule['rule_id']} allows IP traffic from any source to {destination}.",
                    "This weakens boundary control and may allow broad layer-3 reachability to the destination.",
                    "broad_ip_exposure"
                )

        elif source == "any" and is_admin_service(protocol, port):
            add_finding(
                "High",
                rule["rule_id"],
                f"New public-facing sensitive {protocol.upper()} exposure on port {port} ({service_name})",
                f"Rule {rule['rule_id']} allows {protocol.upper()} access from any source to {destination} on port {port} ({service_name}).",
                f"This exposes a sensitive administrative service ({service_name}) to untrusted sources and increases the likelihood of unauthorized access.",
                f"{service_name.lower()}_public_exposure" if service_name else "admin_public_exposure"
            )

        elif source == "any" and is_sensitive_service(protocol, port):
            add_finding(
                "Medium",
                rule["rule_id"],
                f"New public-facing sensitive {protocol.upper()} exposure on port {port} ({service_name})",
                f"Rule {rule['rule_id']} allows {protocol.upper()} access from any source to {destination} on port {port} ({service_name}).",
                f"This exposes a sensitive service ({service_name}) more broadly than intended.",
                f"{service_name.lower()}_public_exposure" if service_name else "sensitive_public_exposure"
            )

        elif source == "any":
            add_finding(
                "Medium",
                rule["rule_id"],
                f"New broad {protocol.upper()} allow rule from any source",
                f"Rule {rule['rule_id']} allows {protocol.upper()} traffic from any source to {destination} on port {port}.",
                "This broadens the externally reachable attack surface and may expose services more widely than intended.",
                "broad_allow_rule"
            )

    for item in diff_result["modified"]:
        after = item["after"]

        after_protocol = protocol_of(after)
        after_port = port_of(after)
        after_source = source_of(after)
        after_destination = destination_of(after)

        change_category = item.get("change_category", "modified")
        change_flags = item.get("change_flags", [])
        service_name = get_service_name(after_protocol, after_port)

        if "action_deny_to_allow" in change_flags:
            if is_broad_ip_rule(after_protocol):
                if after_source == "any" and after_destination == "any":
                    add_finding(
                        "High",
                        item["rule_id"],
                        "Previously denied any-to-any IP traffic is now allowed",
                        f"Rule {item['rule_id']} changed from deny to allow for IP traffic from any source to any destination.",
                        "This creates unrestricted reachability and materially weakens segmentation.",
                        "any_to_any_ip_exposure"
                    )
                else:
                    add_finding(
                        "High",
                        item["rule_id"],
                        "Previously denied IP traffic is now allowed",
                        f"Rule {item['rule_id']} changed from deny to allow for IP traffic from {after_source} to {after_destination}.",
                        "This broadens layer-3 access and may weaken segmentation between trusted and untrusted network zones.",
                        "broad_ip_exposure"
                    )

            elif is_admin_service(after_protocol, after_port):
                add_finding(
                    "High",
                    item["rule_id"],
                    f"Previously denied {after_protocol.upper()} traffic is now allowed on port {after_port} ({service_name})",
                    f"Rule {item['rule_id']} changed from deny to allow for {after_protocol.upper()} traffic from {after_source} to {after_destination} on port {after_port} ({service_name}).",
                    f"This change exposes a previously protected administrative service ({service_name}).",
                    "deny_to_allow"
                )

            elif is_sensitive_service(after_protocol, after_port):
                add_finding(
                    "Medium",
                    item["rule_id"],
                    f"Previously denied {after_protocol.upper()} traffic is now allowed on port {after_port} ({service_name})",
                    f"Rule {item['rule_id']} changed from deny to allow for {after_protocol.upper()} traffic from {after_source} to {after_destination} on port {after_port} ({service_name}).",
                    f"This exposes a previously restricted sensitive service ({service_name}).",
                    "deny_to_allow"
                )

            else:
                add_finding(
                    "Medium",
                    item["rule_id"],
                    "Previously denied traffic is now allowed",
                    f"Rule {item['rule_id']} changed from deny to allow.",
                    "A previously blocked path has been reopened and should be reviewed.",
                    "deny_to_allow"
                )

        if "source_widened" in change_flags:
            severity = "High" if is_admin_service(after_protocol, after_port) or is_broad_ip_rule(after_protocol) else "Medium"
            add_finding(
                severity,
                item["rule_id"],
                "Source scope widened",
                f"Rule {item['rule_id']} widened source scope for access to {after_destination}.",
                "This broadens who can reach the destination and increases attack surface.",
                "source_scope_widened"
            )

        if "destination_widened" in change_flags:
            add_finding(
                "Medium",
                item["rule_id"],
                "Destination scope widened",
                f"Rule {item['rule_id']} now applies to a broader destination scope.",
                "This increases the number of potentially reachable assets and expands blast radius.",
                "destination_scope_widened"
            )

        if "protocol_widened" in change_flags:
            add_finding(
                "High",
                item["rule_id"],
                "Protocol scope widened",
                f"Rule {item['rule_id']} broadened from a narrower protocol scope to a wider one.",
                "This converts a more precise access control into a broader one and increases reachable traffic types.",
                "protocol_scope_widened"
            )

        if "service_scope_widened" in change_flags:
            add_finding(
                "Medium",
                item["rule_id"],
                "Service scope widened",
                f"Rule {item['rule_id']} broadened from a narrower service scope to a wider one.",
                "This expands the exposed service surface and should be validated carefully.",
                "service_scope_widened"
            )

        if change_category == "broadened_access" and not any(
            f["rule_id"] == item["rule_id"] and f["finding_code"] in {
                "source_scope_widened",
                "destination_scope_widened",
                "protocol_scope_widened",
                "service_scope_widened",
                "deny_to_allow",
                "broad_ip_exposure",
                "any_to_any_ip_exposure",
            }
            for f in findings
        ):
            add_finding(
                "Medium",
                item["rule_id"],
                "Access scope broadened",
                f"Rule {item['rule_id']} was modified in a way that broadens access.",
                "Broader access usually increases attack surface and should be reviewed carefully.",
                "broadened_access"
            )

    return findings