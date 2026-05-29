from network_utils import classify_change, explain_change


def rule_identity(rule):
    """
    Identity excludes action so deny -> allow becomes a modification.
    """
    return (
        str(rule.get("protocol", "tcp")).lower(),
        str(rule.get("source", "")).lower(),
        str(rule.get("destination", "")).lower(),
        str(rule.get("port", "any")).lower(),
    )


def rule_compare_view(rule):
    return {
        "action": str(rule.get("action", "")).lower(),
        "source": str(rule.get("source", "")).lower(),
        "destination": str(rule.get("destination", "")).lower(),
        "port": str(rule.get("port", "any")).lower(),
        "protocol": str(rule.get("protocol", "tcp")).lower(),
    }


def build_modified_record(rule_id, before_rule, after_rule):
    change_info = classify_change(before_rule, after_rule)
    change_reason = explain_change(before_rule, after_rule, change_info)

    return {
        "rule_id": rule_id,
        "before": before_rule,
        "after": after_rule,
        "change_reason": change_reason,
        "change_category": change_info["category"],
        "change_flags": change_info["flags"],
        "source_scope": change_info["source_scope"],
        "destination_scope": change_info["destination_scope"],
        "protocol_scope": change_info["protocol_scope"],
        "port_scope": change_info["port_scope"],
    }


def compare_rules(baseline_rules, changed_rules):
    added = []
    removed = []
    modified = []

    baseline_has_ids = all(rule.get("has_explicit_id", False) for rule in baseline_rules) if baseline_rules else False
    changed_has_ids = all(rule.get("has_explicit_id", False) for rule in changed_rules) if changed_rules else False

    # Case 1: true explicit IDs exist on both sides
    if baseline_has_ids and changed_has_ids:
        baseline_map = {rule["rule_id"]: rule for rule in baseline_rules}
        changed_map = {rule["rule_id"]: rule for rule in changed_rules}

        for rule_id, changed_rule in changed_map.items():
            if rule_id not in baseline_map:
                added.append(changed_rule)
            else:
                baseline_rule = baseline_map[rule_id]
                if rule_compare_view(baseline_rule) != rule_compare_view(changed_rule):
                    modified.append(build_modified_record(rule_id, baseline_rule, changed_rule))

        for rule_id, baseline_rule in baseline_map.items():
            if rule_id not in changed_map:
                removed.append(baseline_rule)

        return {
            "added": added,
            "removed": removed,
            "modified": modified
        }

    # Case 2: semantic matching for non-explicit-ID formats
    baseline_by_identity = {}
    changed_by_identity = {}

    for rule in baseline_rules:
        ident = rule_identity(rule)
        baseline_by_identity.setdefault(ident, []).append(rule)

    for rule in changed_rules:
        ident = rule_identity(rule)
        changed_by_identity.setdefault(ident, []).append(rule)

    all_identities = set(baseline_by_identity.keys()) | set(changed_by_identity.keys())

    for ident in all_identities:
        baseline_group = baseline_by_identity.get(ident, [])
        changed_group = changed_by_identity.get(ident, [])

        baseline_count = len(baseline_group)
        changed_count = len(changed_group)
        shared_count = min(baseline_count, changed_count)

        for i in range(shared_count):
            baseline_rule = baseline_group[i]
            changed_rule = changed_group[i]

            if rule_compare_view(baseline_rule) != rule_compare_view(changed_rule):
                modified.append(
                    build_modified_record(
                        changed_rule.get("rule_id", baseline_rule.get("rule_id", "unknown")),
                        baseline_rule,
                        changed_rule
                    )
                )

        if baseline_count > changed_count:
            for i in range(shared_count, baseline_count):
                removed.append(baseline_group[i])

        if changed_count > baseline_count:
            for i in range(shared_count, changed_count):
                added.append(changed_group[i])

    return {
        "added": added,
        "removed": removed,
        "modified": modified
    }