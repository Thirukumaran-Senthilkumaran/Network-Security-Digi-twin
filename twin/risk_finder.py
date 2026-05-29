def build_state_risk_findings(device, diff: dict) -> list[dict]:
    findings = []

    role = str(getattr(device, "role", "")).lower().strip()
    device_name = getattr(device, "name", "Unknown Device")

    if not diff or not diff.get("has_previous"):
        return [
            {
                "title": "No historical baseline for comparison",
                "severity": "info",
                "impact": "The device has only one baseline, so change-aware risk analysis is limited.",
                "recommendation": "Capture additional snapshots over time to build a reliable comparison history.",
            }
        ]

    if diff.get("hostname_changed"):
        findings.append(
            {
                "title": "Hostname changed",
                "severity": "medium",
                "impact": f"{device_name} changed hostname from {diff.get('previous_hostname', 'unknown')} to {diff.get('current_hostname', 'unknown')}. This can break monitoring, inventory matching, or automation assumptions.",
                "recommendation": "Confirm whether the rename was intentional and update monitoring, CMDB, and automation references.",
            }
        )

    if diff.get("os_changed"):
        findings.append(
            {
                "title": "Operating system metadata changed",
                "severity": "high",
                "impact": "The OS release information changed since the previous baseline. This could indicate an upgrade, patching event, or image replacement.",
                "recommendation": "Validate whether this was a planned maintenance change and confirm service compatibility after the OS update.",
            }
        )

    if diff.get("interfaces_removed"):
        findings.append(
            {
                "title": "Interface removed",
                "severity": "high",
                "impact": f"One or more interfaces disappeared from the device state: {', '.join(diff['interfaces_removed'][:6])}. This may indicate a network path loss, adapter removal, or VM NIC change.",
                "recommendation": "Check hypervisor NIC attachment, interface naming consistency, and upstream switch connectivity.",
            }
        )

    if diff.get("interfaces_added"):
        findings.append(
            {
                "title": "Interface added",
                "severity": "medium",
                "impact": f"New interfaces were detected: {', '.join(diff['interfaces_added'][:6])}. This can expand reachability or change routing behavior.",
                "recommendation": "Verify whether the interface addition was approved and review addressing, routes, and security exposure.",
            }
        )

    if diff.get("interfaces_changed"):
        findings.append(
            {
                "title": "Interface state changed",
                "severity": "medium",
                "impact": f"{len(diff['interfaces_changed'])} interface(s) changed operational state or addressing.",
                "recommendation": "Review interface state transitions and confirm whether link, IP, or role changes were expected.",
            }
        )

    if diff.get("routes_added"):
        severity = "medium" if role in {"server", "database"} else "high"
        findings.append(
            {
                "title": "Route added",
                "severity": severity,
                "impact": f"{len(diff['routes_added'])} route(s) were added. New routes can alter traffic paths and reachability.",
                "recommendation": "Confirm route intent, next-hop correctness, and whether the new path expands access beyond expected scope.",
            }
        )

    if diff.get("routes_removed"):
        findings.append(
            {
                "title": "Route removed",
                "severity": "high",
                "impact": f"{len(diff['routes_removed'])} route(s) were removed. This can break connectivity or fail over traffic unexpectedly.",
                "recommendation": "Verify whether route removal was planned and test application or management reachability after the change.",
            }
        )

    if diff.get("services_added"):
        findings.append(
            {
                "title": "Listening service added",
                "severity": "high",
                "impact": f"{len(diff['services_added'])} new listening service(s) were detected. This may increase attack surface or indicate configuration drift.",
                "recommendation": "Validate the business purpose of the newly listening service and check firewall or host-based access controls.",
            }
        )

    if diff.get("services_removed"):
        findings.append(
            {
                "title": "Listening service removed",
                "severity": "medium",
                "impact": f"{len(diff['services_removed'])} listening service(s) were removed. This may be harmless or may indicate an outage.",
                "recommendation": "Confirm whether service removal was intended and validate dependent applications or remote access paths.",
            }
        )

    if not findings:
        findings.append(
            {
                "title": "No material state risk found",
                "severity": "stable",
                "impact": "No meaningful state drift was detected compared with the previous baseline.",
                "recommendation": "Keep monitoring and capture additional baselines after future controlled changes.",
            }
        )

    return findings