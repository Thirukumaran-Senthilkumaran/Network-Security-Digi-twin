import re

from parsers.cisco_ios import CiscoIOSParser, _looks_like_cisco_ios


def normalize_value(value):
    return value.strip().lower()


def _parse_with_cisco_ios(config_text):
    parser = CiscoIOSParser()
    rules = parser.parse(config_text)

    total_nonempty_lines = 0
    for raw_line in config_text.splitlines():
        line = raw_line.strip()
        if line and not line.startswith("!") and not line.startswith("#"):
            total_nonempty_lines += 1

    matched_lines = len(rules)
    if total_nonempty_lines == 0:
        confidence = "None"
    else:
        coverage = matched_lines / max(total_nonempty_lines, 1)
        # Cisco configs have lots of non-ACL lines (interfaces, VLANs, routing).
        # If we found multiple ACEs, that's still a high-confidence match.
        if matched_lines >= 3 and coverage >= 0.05:
            confidence = "High"
        elif matched_lines >= 1:
            confidence = "Medium"
        else:
            confidence = "Low"

    return {
        "rules": rules,
        "ignored_lines": [],
        "ignored_count": 0,
        "matched_lines": matched_lines,
        "total_nonempty_lines": total_nonempty_lines,
        "parser_confidence": confidence,
    }


def parse_config_text(config_text):
    if _looks_like_cisco_ios(config_text):
        cisco_result = _parse_with_cisco_ios(config_text)
        if cisco_result["rules"]:
            return cisco_result

    rules = []
    ignored_lines = []
    lines = config_text.splitlines()
    auto_rule_id = 1
    total_nonempty_lines = 0

    for raw_line in lines:
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        total_nonempty_lines += 1
        rule = None

        # FORMAT 3
        match = re.match(
            r"rule\s+(\S+)\s+(allow|deny)\s+src=(\S+)\s+dst=(\S+)\s+port=(\S+)",
            line,
            re.IGNORECASE
        )
        if match:
            rule = {
                "rule_id": match.group(1),
                "action": normalize_value(match.group(2)),
                "source": normalize_value(match.group(3)),
                "destination": normalize_value(match.group(4)),
                "port": match.group(5).strip(),
                "has_explicit_id": True,
                "format_type": "format_3",
                "protocol": "tcp"
            }

        else:
            parts = line.split()

            # FORMAT 1
            if len(parts) == 6 and parts[0].lower() == "rule":
                rule = {
                    "rule_id": parts[1],
                    "action": normalize_value(parts[2]),
                    "source": normalize_value(parts[3]),
                    "destination": normalize_value(parts[4]),
                    "port": parts[5].strip(),
                    "has_explicit_id": True,
                    "format_type": "format_1",
                    "protocol": "tcp"
                }

            # FORMAT 2
            elif len(parts) == 4 and parts[0].lower() in ["allow", "deny"]:
                rule = {
                    "rule_id": str(auto_rule_id),
                    "action": normalize_value(parts[0]),
                    "source": normalize_value(parts[1]),
                    "destination": normalize_value(parts[2]),
                    "port": parts[3].strip(),
                    "has_explicit_id": False,
                    "format_type": "format_2",
                    "protocol": "tcp"
                }
                auto_rule_id += 1

            # FORMAT 4 - Cisco ACL subset
            elif len(parts) >= 7 and parts[0].lower() == "access-list":
                acl_id = parts[1]
                action_word = parts[2].lower()
                protocol = parts[3].lower()

                if action_word in ["permit", "deny"] and protocol in ["tcp", "udp", "ip"]:
                    action = "allow" if action_word == "permit" else "deny"

                    source = None
                    destination = None
                    port = "any"

                    if len(parts) > 4:
                        if parts[4].lower() == "any":
                            source = "any"
                            src_end = 5
                        elif parts[4].lower() == "host" and len(parts) > 5:
                            source = normalize_value(parts[5])
                            src_end = 6
                        else:
                            source = normalize_value(parts[4])
                            src_end = 5
                    else:
                        src_end = 4

                    if len(parts) > src_end:
                        if parts[src_end].lower() == "any":
                            destination = "any"
                            dst_end = src_end + 1
                        elif parts[src_end].lower() == "host" and len(parts) > src_end + 1:
                            destination = normalize_value(parts[src_end + 1])
                            dst_end = src_end + 2
                        else:
                            destination = normalize_value(parts[src_end])
                            dst_end = src_end + 1
                    else:
                        dst_end = src_end

                    if protocol in ["tcp", "udp"]:
                        if len(parts) > dst_end + 1 and parts[dst_end].lower() == "eq":
                            port = parts[dst_end + 1].strip()
                        elif len(parts) > dst_end and parts[dst_end].isdigit():
                            port = parts[dst_end].strip()

                    if source and destination:
                        rule = {
                            "rule_id": f"{acl_id}_{auto_rule_id}",
                            "action": action,
                            "source": source,
                            "destination": destination,
                            "port": port,
                            "has_explicit_id": False,
                            "format_type": "cisco_acl",
                            "protocol": protocol
                        }
                        auto_rule_id += 1

        if rule:
            rules.append(rule)
        else:
            ignored_lines.append(raw_line)

    matched_lines = len(rules)
    ignored_count = len(ignored_lines)

    if total_nonempty_lines == 0:
        confidence = "None"
    else:
        ratio = matched_lines / total_nonempty_lines
        if ratio >= 0.9:
            confidence = "High"
        elif ratio >= 0.6:
            confidence = "Medium"
        else:
            confidence = "Low"

    return {
        "rules": rules,
        "ignored_lines": ignored_lines,
        "ignored_count": ignored_count,
        "matched_lines": matched_lines,
        "total_nonempty_lines": total_nonempty_lines,
        "parser_confidence": confidence,
    }


def detect_format_type(rules):
    if not rules:
        return "No supported format detected"

    formats = {rule.get("format_type", "unknown") for rule in rules}

    mapping = {
        "format_1": "Normalized Rule Format v1",
        "format_2": "Compact Rule Format",
        "format_3": "Key-Value Rule Format",
        "cisco_acl": "Cisco ACL Subset",
        "cisco_ios": "Cisco IOS / IOS-XE",
    }

    readable = sorted(mapping.get(fmt, fmt) for fmt in formats)

    if len(readable) == 1:
        return readable[0]

    return "Mixed: " + ", ".join(readable)