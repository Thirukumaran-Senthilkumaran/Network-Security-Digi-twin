from service_catalog import is_admin_service, is_sensitive_service, is_broad_ip_rule


def calculate_dashboard_summary(diff_result, risk_findings, blast_radius_findings):
    added_rules = diff_result.get("added", [])
    modified_rules = diff_result.get("modified", [])
    removed_rules = diff_result.get("removed", [])

    added_count = len(added_rules)
    modified_count = len(modified_rules)
    removed_count = len(removed_rules)

    high_count = sum(1 for item in risk_findings if str(item.get("severity", "")).lower() == "high")
    medium_count = sum(1 for item in risk_findings if str(item.get("severity", "")).lower() == "medium")
    low_count = sum(1 for item in risk_findings if str(item.get("severity", "")).lower() == "low")

    high_blast_count = sum(1 for item in blast_radius_findings if str(item.get("impact_level", "")).lower() == "high")
    medium_blast_count = sum(1 for item in blast_radius_findings if str(item.get("impact_level", "")).lower() == "medium")
    low_blast_count = sum(1 for item in blast_radius_findings if str(item.get("impact_level", "")).lower() == "low")

    affected_assets = len({
        str(item.get("affected_asset", "")).lower()
        for item in blast_radius_findings
        if str(item.get("affected_asset", "")).strip()
    })

    score = 0
    score_drivers = {}
    seen_primary_events = set()

    def add_points(points, driver):
        nonlocal score
        score += points
        score_drivers[driver] = score_drivers.get(driver, 0) + points

    def get_rule_protocol(rule):
        return str(rule.get("protocol", "tcp")).lower()

    def get_rule_port(rule):
        return str(rule.get("port", "any")).lower()

    def get_rule_source(rule):
        return str(rule.get("source", "")).lower()

    def get_rule_destination(rule):
        return str(rule.get("destination", "")).lower()

    for rule in added_rules:
        action = str(rule.get("action", "")).lower()
        protocol = get_rule_protocol(rule)
        port = get_rule_port(rule)
        source = get_rule_source(rule)
        destination = get_rule_destination(rule)
        rule_id = str(rule.get("rule_id", ""))

        if action != "allow":
            continue

        event_key = None

        if is_broad_ip_rule(protocol) and source == "any" and destination == "any":
            event_key = ("any_to_any_ip_exposure", rule_id)
            if event_key not in seen_primary_events:
                add_points(50, "any_to_any_ip_exposure")
                seen_primary_events.add(event_key)

        elif is_broad_ip_rule(protocol) and source == "any":
            event_key = ("broad_ip_exposure", rule_id)
            if event_key not in seen_primary_events:
                add_points(35, "broad_ip_exposure")
                seen_primary_events.add(event_key)

        elif source == "any" and is_admin_service(protocol, port):
            if port == "3389":
                event_key = ("rdp_exposure", rule_id)
                if event_key not in seen_primary_events:
                    add_points(35, "rdp_exposure")
                    seen_primary_events.add(event_key)
            elif port == "22":
                event_key = ("ssh_exposure", rule_id)
                if event_key not in seen_primary_events:
                    add_points(30, "ssh_exposure")
                    seen_primary_events.add(event_key)
            else:
                event_key = ("public_admin_exposure", rule_id)
                if event_key not in seen_primary_events:
                    add_points(28, "public_admin_exposure")
                    seen_primary_events.add(event_key)

            add_points(5, "public_source_exposure")

        elif source == "any" and is_sensitive_service(protocol, port):
            event_key = ("public_sensitive_service", rule_id)
            if event_key not in seen_primary_events:
                add_points(24, "public_sensitive_service")
                seen_primary_events.add(event_key)
            add_points(4, "public_source_exposure")

        elif source == "any":
            event_key = ("broad_allow_rule", rule_id)
            if event_key not in seen_primary_events:
                add_points(14, "broad_allow_rule")
                seen_primary_events.add(event_key)

        else:
            event_key = ("new_rule_added", rule_id)
            if event_key not in seen_primary_events:
                add_points(4, "new_rule_added")
                seen_primary_events.add(event_key)

    for item in modified_rules:
        rule_id = str(item.get("rule_id", ""))
        before = item.get("before", {})
        after = item.get("after", {})

        protocol = get_rule_protocol(after)
        port = get_rule_port(after)
        source = get_rule_source(after)
        destination = get_rule_destination(after)

        flags = {str(x).lower() for x in item.get("change_flags", [])}
        category = str(item.get("change_category", "")).lower()

        if "action_deny_to_allow" in flags:
            if is_broad_ip_rule(protocol) and source == "any" and destination == "any":
                event_key = ("any_to_any_ip_exposure", rule_id)
                if event_key not in seen_primary_events:
                    add_points(50, "any_to_any_ip_exposure")
                    seen_primary_events.add(event_key)
            elif is_broad_ip_rule(protocol):
                event_key = ("deny_to_allow_broad_ip", rule_id)
                if event_key not in seen_primary_events:
                    add_points(35, "broad_ip_exposure")
                    seen_primary_events.add(event_key)
            elif is_admin_service(protocol, port):
                if port == "3389":
                    event_key = ("deny_to_allow_rdp", rule_id)
                    if event_key not in seen_primary_events:
                        add_points(35, "rdp_exposure")
                        seen_primary_events.add(event_key)
                elif port == "22":
                    event_key = ("deny_to_allow_ssh", rule_id)
                    if event_key not in seen_primary_events:
                        add_points(30, "ssh_exposure")
                        seen_primary_events.add(event_key)
                else:
                    event_key = ("deny_to_allow_admin", rule_id)
                    if event_key not in seen_primary_events:
                        add_points(28, "public_admin_exposure")
                        seen_primary_events.add(event_key)

                add_points(8, "deny_to_allow_transition")

            elif is_sensitive_service(protocol, port):
                event_key = ("deny_to_allow_sensitive_service", rule_id)
                if event_key not in seen_primary_events:
                    add_points(24, "deny_to_allow_transition")
                    seen_primary_events.add(event_key)
            else:
                event_key = ("deny_to_allow_general", rule_id)
                if event_key not in seen_primary_events:
                    add_points(16, "deny_to_allow_transition")
                    seen_primary_events.add(event_key)

        if "source_widened" in flags:
            if source == "any":
                add_points(14, "source_widened_to_any")
            else:
                add_points(8, "source_scope_widened")

        if "destination_widened" in flags:
            add_points(8, "destination_scope_widened")

        if "protocol_widened" in flags:
            if get_rule_protocol(before) in {"tcp", "udp"} and protocol == "ip":
                add_points(20, "protocol_widened")
            else:
                add_points(12, "protocol_widened")

        if "service_scope_widened" in flags:
            add_points(10, "service_scope_widened")

        if "source_narrowed" in flags:
            add_points(-4, "source_narrowed")
        if "destination_narrowed" in flags:
            add_points(-2, "destination_narrowed")
        if "protocol_narrowed" in flags:
            add_points(-5, "protocol_narrowed")
        if "service_scope_narrowed" in flags:
            add_points(-4, "service_scope_narrowed")

        if category == "broadened_access":
            add_points(6, "broadened_access_change")
        elif category == "restricted_access":
            add_points(-3, "restricted_access_change")

    if high_blast_count >= 3:
        add_points(10, "multiple_high_blast_radius")
    elif high_blast_count == 2:
        add_points(7, "multiple_high_blast_radius")
    elif high_blast_count == 1:
        add_points(4, "high_blast_radius")

    if medium_blast_count >= 2:
        add_points(4, "multiple_medium_blast_radius")
    elif medium_blast_count == 1:
        add_points(2, "medium_blast_radius")

    if affected_assets >= 4:
        add_points(10, "multiple_assets_affected")
    elif affected_assets == 3:
        add_points(7, "multiple_assets_affected")
    elif affected_assets == 2:
        add_points(4, "two_assets_affected")
    elif affected_assets == 1:
        add_points(1, "single_asset_affected")

    risky_change_volume = added_count + modified_count

    if risky_change_volume >= 6:
        add_points(8, "multiple_risky_changes")
    elif risky_change_volume >= 3:
        add_points(4, "multiple_risky_changes")
    elif risky_change_volume >= 1:
        add_points(1, "some_risky_changes")

    if removed_count >= 3:
        add_points(3, "rules_removed")
    elif removed_count >= 1:
        add_points(1, "rules_removed")

    if score < 0:
        score = 0
    if score > 100:
        score = 100

    # recalibrated bands
    if score >= 45:
        overall_risk = "High"
    elif score >= 15:
        overall_risk = "Medium"
    else:
        overall_risk = "Low"

    top_score_drivers = sorted(
        [{"driver": k, "points": v} for k, v in score_drivers.items()],
        key=lambda x: x["points"],
        reverse=True
    )[:8]

    return {
        "overall_risk": overall_risk,
        "score": score,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "high_blast_count": high_blast_count,
        "medium_blast_count": medium_blast_count,
        "low_blast_count": low_blast_count,
        "affected_assets": affected_assets,
        "added_count": added_count,
        "modified_count": modified_count,
        "removed_count": removed_count,
        "score_drivers": top_score_drivers,
    }