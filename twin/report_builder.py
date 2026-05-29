from datetime import datetime


def _safe_text(value):
    return str(value or "").strip()


def _section(title: str) -> str:
    return f"\n## {title}\n"


def _bullet_lines(items):
    if not items:
        return "- None\n"
    return "".join(f"- {item}\n" for item in items)


def _code_block_lines(items):
    if not items:
        return "None\n"
    body = "\n".join(str(item) for item in items)
    return f"```text\n{body}\n```\n"


def build_device_change_report(
    snapshot,
    device,
    latest_baseline,
    approved_baseline,
    latest_decision,
    approved_change_summary,
    approved_findings,
    approved_diff,
):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    latest_payload = (latest_baseline or {}).get("payload", {})
    approved_payload = (approved_baseline or {}).get("payload", {})

    report = []
    report.append(f"# Change Report - {_safe_text(device.name)}\n")
    report.append(f"Generated: {now}\n")
    report.append(f"Tenant: {_safe_text(snapshot.tenant_name)}\n")
    report.append(f"Environment: {_safe_text(snapshot.environment_name)}\n")

    report.append(_section("Device Summary"))
    report.append(f"- Name: {_safe_text(device.name)}\n")
    report.append(f"- IP Address: {_safe_text(device.ip_address)}\n")
    report.append(f"- Role: {_safe_text(device.role)}\n")
    report.append(f"- Vendor: {_safe_text(device.vendor)}\n")
    report.append(f"- Status: {_safe_text(device.status)}\n")
    report.append(f"- OS / Version: {_safe_text(device.os_version)}\n")
    report.append(f"- Model: {_safe_text(device.model)}\n")
    report.append(f"- Labels: {', '.join(device.labels or []) if device.labels else 'None'}\n")

    report.append(_section("Baseline Status"))
    if latest_baseline:
        report.append(f"- Latest Baseline Time: {_safe_text(latest_baseline.get('captured_at'))}\n")
        report.append(f"- Latest Baseline Signature: {_safe_text(latest_baseline.get('signature'))}\n")
    else:
        report.append("- Latest Baseline Time: None\n")
        report.append("- Latest Baseline Signature: None\n")

    if approved_baseline:
        report.append(f"- Approved Baseline Time: {_safe_text(approved_baseline.get('captured_at'))}\n")
        report.append(f"- Approved Baseline Signature: {_safe_text(approved_baseline.get('signature'))}\n")
        report.append(f"- Approved Baseline Environment: {_safe_text(approved_payload.get('environment_name'))}\n")
    else:
        report.append("- Approved Baseline: None\n")

    report.append(_section("Latest Decision"))
    if latest_decision:
        report.append(f"- Time: {_safe_text(latest_decision.get('timestamp'))}\n")
        report.append(f"- Action: {_safe_text(latest_decision.get('action'))}\n")
        report.append(f"- Reason: {_safe_text(latest_decision.get('reason')) or 'None'}\n")
        report.append(f"- Baseline Index: {_safe_text(latest_decision.get('baseline_index'))}\n")
        report.append(f"- Baseline Signature: {_safe_text(latest_decision.get('baseline_signature'))}\n")
    else:
        report.append("- No decision recorded.\n")

    report.append(_section("Change Summary vs Approved Baseline"))
    report.append(f"- Severity: {_safe_text(approved_change_summary.get('severity'))}\n")
    report.append(f"- Score: {_safe_text(approved_change_summary.get('score'))}\n")
    report.append(f"- Summary: {_safe_text(approved_change_summary.get('summary'))}\n")
    report.append("- Highlights:\n")
    report.append(_bullet_lines(approved_change_summary.get("highlights", [])))

    report.append(_section("Risk Findings vs Approved Baseline"))
    findings = approved_findings or []
    if not findings:
        report.append("- None\n")
    else:
        for idx, finding in enumerate(findings, start=1):
            report.append(f"### Finding {idx}: {_safe_text(finding.get('title'))}\n")
            report.append(f"- Severity: {_safe_text(finding.get('severity'))}\n")
            report.append(f"- Impact: {_safe_text(finding.get('impact'))}\n")
            report.append(f"- Recommendation: {_safe_text(finding.get('recommendation'))}\n\n")

    report.append(_section("Raw Diff vs Approved Baseline"))

    if not approved_diff or not approved_diff.get("has_previous"):
        report.append("No approved baseline comparison available.\n")
    else:
        report.append("### Hostname / OS Changes\n")
        report.append(f"- Hostname Changed: {_safe_text(approved_diff.get('hostname_changed'))}\n")
        if approved_diff.get("hostname_changed"):
            report.append(
                f"- Hostname: {_safe_text(approved_diff.get('previous_hostname'))} -> {_safe_text(approved_diff.get('current_hostname'))}\n"
            )
        report.append(f"- OS Changed: {_safe_text(approved_diff.get('os_changed'))}\n")

        report.append("\n### Interfaces Added\n")
        report.append(_bullet_lines(approved_diff.get("interfaces_added", [])))

        report.append("\n### Interfaces Removed\n")
        report.append(_bullet_lines(approved_diff.get("interfaces_removed", [])))

        report.append("\n### Interfaces Changed\n")
        if approved_diff.get("interfaces_changed"):
            for item in approved_diff["interfaces_changed"]:
                report.append(
                    f"- {item.get('interface')}: previous={item.get('previous')} current={item.get('current')}\n"
                )
        else:
            report.append("- None\n")

        report.append("\n### Routes Added\n")
        report.append(_code_block_lines(approved_diff.get("routes_added", [])))

        report.append("\n### Routes Removed\n")
        report.append(_code_block_lines(approved_diff.get("routes_removed", [])))

        report.append("\n### Listening Services Added\n")
        report.append(_code_block_lines(approved_diff.get("services_added", [])))

        report.append("\n### Listening Services Removed\n")
        report.append(_code_block_lines(approved_diff.get("services_removed", [])))

    report.append(_section("Current Device Notes"))
    report.append(f"{_safe_text(device.notes) or 'None'}\n")

    return "".join(report)