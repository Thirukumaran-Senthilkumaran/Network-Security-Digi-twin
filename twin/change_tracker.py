def summarize_state_change(diff: dict) -> dict:
    if not diff or not diff.get("has_previous"):
        return {
            "severity": "info",
            "score": 0,
            "summary": "No previous baseline available.",
            "highlights": [],
        }

    score = 0
    highlights = []

    if diff.get("hostname_changed"):
        score += 25
        highlights.append(
            f"Hostname changed: {diff.get('previous_hostname', 'unknown')} → {diff.get('current_hostname', 'unknown')}"
        )

    if diff.get("os_changed"):
        score += 30
        highlights.append("OS release changed")

    interfaces_added = len(diff.get("interfaces_added", []))
    interfaces_removed = len(diff.get("interfaces_removed", []))
    interfaces_changed = len(diff.get("interfaces_changed", []))

    if interfaces_added:
        score += interfaces_added * 8
        highlights.append(f"{interfaces_added} interface(s) added")
    if interfaces_removed:
        score += interfaces_removed * 10
        highlights.append(f"{interfaces_removed} interface(s) removed")
    if interfaces_changed:
        score += interfaces_changed * 6
        highlights.append(f"{interfaces_changed} interface(s) changed")

    routes_added = len(diff.get("routes_added", []))
    routes_removed = len(diff.get("routes_removed", []))
    if routes_added:
        score += min(20, routes_added * 4)
        highlights.append(f"{routes_added} route(s) added")
    if routes_removed:
        score += min(25, routes_removed * 5)
        highlights.append(f"{routes_removed} route(s) removed")

    services_added = len(diff.get("services_added", []))
    services_removed = len(diff.get("services_removed", []))
    if services_added:
        score += min(20, services_added * 3)
        highlights.append(f"{services_added} listening service(s) added")
    if services_removed:
        score += min(25, services_removed * 4)
        highlights.append(f"{services_removed} listening service(s) removed")

    if score == 0:
        severity = "stable"
        summary = "No structured state changes detected."
    elif score < 15:
        severity = "low"
        summary = "Low-impact state change detected."
    elif score < 35:
        severity = "medium"
        summary = "Moderate state change detected."
    elif score < 60:
        severity = "high"
        summary = "High-impact state change detected."
    else:
        severity = "critical"
        summary = "Critical state change detected."

    return {
        "severity": severity,
        "score": score,
        "summary": summary,
        "highlights": highlights,
        "change_count": (
            len(diff.get("interfaces_added", []))
            + len(diff.get("interfaces_removed", []))
            + len(diff.get("interfaces_changed", []))
            + len(diff.get("routes_added", []))
            + len(diff.get("routes_removed", []))
            + len(diff.get("services_added", []))
            + len(diff.get("services_removed", []))
            + (1 if diff.get("hostname_changed") else 0)
            + (1 if diff.get("os_changed") else 0)
        ),
    }