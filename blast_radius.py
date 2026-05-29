from service_catalog import (
    get_service_name,
    is_admin_service,
    is_sensitive_service,
    is_broad_ip_rule,
)


def estimate_blast_radius(diff_result):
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

    def add_finding(rule_id, impact_level, affected_asset, exposure_type, blast_radius, summary, why_it_matters, exposure_code):
        findings.append({
            "rule_id": rule_id,
            "impact_level": impact_level,
            "affected_asset": affected_asset,
            "exposure_type": exposure_type,
            "blast_radius": blast_radius,
            "summary": summary,
            "why_it_matters": why_it_matters,
            "exposure_code": exposure_code,
        })

    # Added rules
    for rule in diff_result.get("added", []):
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
                    rule["rule_id"],
                    "High",
                    "multiple",
                    "Any-to-any IP exposure",
                    "Unrestricted layer-3 reachability across multiple paths",
                    "Traffic is allowed from any source to any destination over broad IP access.",
                    "This can collapse segmentation boundaries and create very large downstream impact.",
                    "any_to_any_ip_exposure"
                )
            elif source == "any":
                add_finding(
                    rule["rule_id"],
                    "High",
                    destination,
                    "Broad IP exposure",
                    "Destination reachable from any source over all IP traffic",
                    f"{destination} is reachable from any source over broad IP access.",
                    "This exposes the destination to a broad range of traffic and increases lateral movement potential.",
                    "broad_ip_exposure"
                )

        elif source == "any" and is_admin_service(protocol, port):
            add_finding(
                rule["rule_id"],
                "High",
                destination,
                f"Public {protocol.upper()} exposure ({service_name})",
                "Single destination directly exposed from any source",
                f"{destination} is exposed to public {protocol.upper()} access on port {port} ({service_name}).",
                "Administrative services exposed to broad sources are high-value attack targets.",
                "public_tcp_exposure" if protocol == "tcp" else "public_udp_exposure"
            )

        elif source == "any" and is_sensitive_service(protocol, port):
            add_finding(
                rule["rule_id"],
                "Medium",
                destination,
                f"Public {protocol.upper()} exposure ({service_name})",
                "Sensitive service reachable from broad source scope",
                f"{destination} is exposed to broad {protocol.upper()} access on port {port} ({service_name}).",
                "This increases the externally reachable service surface and may expose infrastructure-facing services.",
                "public_tcp_exposure" if protocol == "tcp" else "public_udp_exposure"
            )

        elif source == "any":
            add_finding(
                rule["rule_id"],
                "Medium",
                destination,
                f"Broad {protocol.upper()} exposure",
                "Destination reachable from any source for the specified service",
                f"{destination} is reachable from any source for {protocol.upper()} traffic on port {port}.",
                "This broadens who can reach the service and may expand the blast radius of compromise.",
                "broad_service_exposure"
            )

    # Modified rules
    for item in diff_result.get("modified", []):
        after = item.get("after", {})
        flags = {str(x).lower() for x in item.get("change_flags", [])}
        category = str(item.get("change_category", "")).lower()

        protocol = protocol_of(after)
        port = port_of(after)
        source = source_of(after)
        destination = destination_of(after)
        service_name = get_service_name(protocol, port)

        # Deny -> allow
        if "action_deny_to_allow" in flags:
            if is_broad_ip_rule(protocol):
                if source == "any" and destination == "any":
                    add_finding(
                        item["rule_id"],
                        "High",
                        "multiple",
                        "Any-to-any IP exposure",
                        "Previously blocked reachability is now broadly open",
                        "A previously blocked broad IP path is now open from any source to any destination.",
                        "This can remove segmentation boundaries and create environment-wide blast radius.",
                        "any_to_any_ip_exposure"
                    )
                else:
                    add_finding(
                        item["rule_id"],
                        "High",
                        destination,
                        "Previously protected destination now exposed over IP",
                        "Direct access path opened from broad source scope",
                        f"{destination} was previously protected but is now reachable over broad IP access.",
                        "This can expose the destination to a much larger range of traffic than before.",
                        "previous_protection_removed"
                    )

            elif is_admin_service(protocol, port):
                add_finding(
                    item["rule_id"],
                    "High",
                    destination,
                    f"Previously protected admin service now exposed ({service_name})",
                    "Direct access path opened from broad or wider source scope",
                    f"{destination} was previously protected but is now reachable on port {port} ({service_name}).",
                    "This exposes a sensitive management surface that was previously blocked.",
                    "previous_protection_removed"
                )

            elif is_sensitive_service(protocol, port):
                add_finding(
                    item["rule_id"],
                    "Medium",
                    destination,
                    f"Previously protected sensitive service now exposed ({service_name})",
                    "Service path opened where traffic was previously blocked",
                    f"{destination} was previously protected but is now reachable on port {port} ({service_name}).",
                    "This increases downstream exposure for a service that was intentionally restricted before.",
                    "previous_protection_removed"
                )

        # Source widened
        if "source_widened" in flags:
            if source == "any" and is_admin_service(protocol, port):
                add_finding(
                    item["rule_id"],
                    "High",
                    destination,
                    f"Public admin access widened ({service_name})",
                    "Administrative service now reachable from any source",
                    f"{destination} is now reachable from any source on port {port} ({service_name}).",
                    "This broadens the remote access surface for an administrative service.",
                    "public_tcp_exposure" if protocol == "tcp" else "public_udp_exposure"
                )
            elif source == "any" and is_sensitive_service(protocol, port):
                add_finding(
                    item["rule_id"],
                    "Medium",
                    destination,
                    f"Public sensitive service exposure widened ({service_name})",
                    "Sensitive service now reachable from broader source scope",
                    f"{destination} is now reachable from any source on port {port} ({service_name}).",
                    "This expands the number of systems that can reach a sensitive service.",
                    "public_tcp_exposure" if protocol == "tcp" else "public_udp_exposure"
                )
            elif source == "any" and is_broad_ip_rule(protocol):
                add_finding(
                    item["rule_id"],
                    "High",
                    destination,
                    "Broad IP exposure",
                    "Destination now reachable from any source over IP",
                    f"{destination} is now reachable from any source over broad IP access.",
                    "This materially increases the blast radius if that path is abused.",
                    "broad_ip_exposure"
                )
            else:
                add_finding(
                    item["rule_id"],
                    "Medium",
                    destination,
                    "Broader source scope exposure",
                    "Larger source population can now reach the destination",
                    f"{destination} is now reachable from a broader set of source addresses.",
                    "This expands who can reach the destination and increases potential downstream impact.",
                    "source_scope_widened"
                )

        if "destination_widened" in flags:
            add_finding(
                item["rule_id"],
                "Medium",
                destination,
                "Broader destination scope",
                "Rule now affects a larger destination scope",
                f"Rule {item['rule_id']} now applies to a broader destination scope that includes {destination}.",
                "This increases the number of assets potentially affected by misuse or misconfiguration.",
                "destination_scope_widened"
            )

        if "protocol_widened" in flags:
            if is_broad_ip_rule(protocol):
                add_finding(
                    item["rule_id"],
                    "High",
                    destination,
                    "Protocol widened to broad IP access",
                    "Traffic type broadened beyond a specific service",
                    f"{destination} is now reachable over broad IP access instead of a narrower protocol scope.",
                    "This increases the range of traffic that can reach the destination and expands blast radius significantly.",
                    "broad_ip_exposure"
                )
            else:
                add_finding(
                    item["rule_id"],
                    "Medium",
                    destination,
                    "Protocol scope widened",
                    "Rule now permits a broader class of traffic",
                    f"{destination} is now reachable over a broader protocol scope.",
                    "This can allow more traffic types than originally intended.",
                    "protocol_scope_widened"
                )

        if "service_scope_widened" in flags:
            add_finding(
                item["rule_id"],
                "Medium",
                destination,
                "Service scope widened",
                "Destination exposed to a broader service range",
                f"{destination} is now reachable across a broader service scope.",
                "This expands the exposed service surface and can increase downstream impact.",
                "service_scope_widened"
            )

        if category == "broadened_access" and not any(
            f["rule_id"] == item["rule_id"] and f["exposure_code"] in {
                "any_to_any_ip_exposure",
                "broad_ip_exposure",
                "public_tcp_exposure",
                "public_udp_exposure",
                "previous_protection_removed",
                "source_scope_widened",
                "destination_scope_widened",
                "protocol_scope_widened",
                "service_scope_widened",
            }
            for f in findings
        ):
            add_finding(
                item["rule_id"],
                "Medium",
                destination,
                "Broadened access exposure",
                "Access expansion may affect downstream reachability",
                f"Rule {item['rule_id']} broadens access to {destination}.",
                "Broader access usually increases downstream impact and the number of reachable paths.",
                "broadened_access"
            )

    return findings