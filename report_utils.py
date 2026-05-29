import pandas as pd


def summarize_protocols(baseline_rules, changed_rules):
    protocols = set()
    for rule in baseline_rules + changed_rules:
        protocol = str(rule.get("protocol", "tcp")).upper()
        protocols.add(protocol)
    return ", ".join(sorted(protocols)) if protocols else "None"


def get_highest_concern(risk_findings, blast_radius_findings, acl_sequence_warnings):
    if risk_findings:
        high_findings = [f for f in risk_findings if str(f.get("severity", "")).lower() == "high"]
        if high_findings:
            return str(high_findings[0].get("issue", "High-severity risk detected"))
        return str(risk_findings[0].get("issue", "Risk finding detected"))

    if blast_radius_findings:
        high_impacts = [b for b in blast_radius_findings if str(b.get("impact_level", "")).lower() == "high"]
        if high_impacts:
            return str(high_impacts[0].get("exposure_type", "High blast-radius exposure detected"))
        return str(blast_radius_findings[0].get("exposure_type", "Blast-radius concern detected"))

    if acl_sequence_warnings:
        high_warnings = [w for w in acl_sequence_warnings if str(w.get("severity", "")).lower() == "high"]
        if high_warnings:
            return str(high_warnings[0].get("warning", "High ACL sequence concern detected"))
        return str(acl_sequence_warnings[0].get("warning", "ACL sequence concern detected"))

    return "No major concern detected"


def get_decision_drivers(diff_result, risk_findings, blast_radius_findings, acl_sequence_warnings):
    drivers = []

    high_risks = [x for x in risk_findings if str(x.get("severity", "")).lower() == "high"]
    if high_risks:
        drivers.append(f"{len(high_risks)} high-risk finding(s) detected")

    sensitive_admin = [
        x for x in risk_findings
        if any(term in str(x.get("issue", "")).lower() for term in ["ssh", "rdp", "3389", "22"])
    ]
    if sensitive_admin:
        drivers.append("Sensitive admin/service exposure detected")

    broad_ip = [
        x for x in risk_findings
        if "ip" in str(x.get("issue", "")).lower()
        and any(term in str(x.get("issue", "")).lower() for term in ["broad", "any-to-any", "previously denied ip"])
    ]
    if broad_ip:
        drivers.append("Broad IP reachability introduced or expanded")

    high_blast = [x for x in blast_radius_findings if str(x.get("impact_level", "")).lower() == "high"]
    if high_blast:
        drivers.append(f"{len(high_blast)} high blast-radius impact(s) detected")

    if acl_sequence_warnings:
        high_acl = [x for x in acl_sequence_warnings if str(x.get("severity", "")).lower() == "high"]
        if high_acl:
            drivers.append("ACL order may weaken later controls")
        else:
            drivers.append("ACL overlap or redundancy detected")

    if diff_result.get("added"):
        drivers.append(f"{len(diff_result['added'])} new rule(s) added")

    if diff_result.get("modified"):
        drivers.append(f"{len(diff_result['modified'])} existing rule(s) modified")

    return drivers[:3]


def build_text_report(summary, risk_findings, blast_radius_findings, recommendations,
                      acl_sequence_warnings, rollout_decision, detected_format,
                      protocol_summary, highest_concern, parser_confidence, decision_drivers):
    lines = [
        "VISINET MVP REPORT",
        "=" * 50,
        "",
        "EXECUTIVE SUMMARY",
        "-" * 50,
        f"Detected Format: {detected_format}",
        f"Protocols Affected: {protocol_summary}",
        f"Parser Confidence: {parser_confidence}",
        f"Highest Concern: {highest_concern}",
        f"Overall Risk: {summary.get('overall_risk', 'Unknown')}",
        f"Risk Score: {summary.get('score', 0)}",
        f"High Findings: {summary.get('high_count', 0)}",
        f"Affected Assets: {summary.get('affected_assets', 0)}",
        "",
        "DECISION DRIVERS",
        "-" * 50,
    ]

    if decision_drivers:
        for item in decision_drivers:
            lines.append(f"- {item}")
    else:
        lines.append("- No major decision drivers identified")
    lines.append("")

    lines.extend([
        "ROLLOUT DECISION",
        "-" * 50,
        f"Decision: {rollout_decision.get('decision', 'Unknown')}",
        f"Reason: {rollout_decision.get('reason', '')}",
        "",
        "ACL SEQUENCE WARNINGS",
        "-" * 50,
    ])

    if acl_sequence_warnings:
        for item in acl_sequence_warnings:
            lines.extend([
                f"Rule Path: {item['rule_id']} | Severity: {item['severity']}",
                f"Warning: {item['warning']}",
                f"Details: {item['details']}",
                f"Why it matters: {item.get('why_it_matters', '')}",
                "",
            ])
    else:
        lines.extend(["No ACL sequence warnings.", ""])

    lines.extend(["RISK FINDINGS", "-" * 50])
    if risk_findings:
        for item in risk_findings:
            lines.extend([
                f"Rule {item['rule_id']} | Severity: {item['severity']}",
                f"Issue: {item['issue']}",
                f"Details: {item['details']}",
                f"Why it matters: {item.get('why_it_matters', '')}",
                "",
            ])
    else:
        lines.extend(["No risk findings.", ""])

    lines.extend(["BLAST RADIUS", "-" * 50])
    if blast_radius_findings:
        for item in blast_radius_findings:
            lines.extend([
                f"Rule {item['rule_id']} | Impact: {item['impact_level']}",
                f"Affected Asset: {item['affected_asset']}",
                f"Exposure Type: {item['exposure_type']}",
                f"Blast Radius: {item['blast_radius']}",
                f"Summary: {item['summary']}",
                f"Why it matters: {item.get('why_it_matters', '')}",
                "",
            ])
    else:
        lines.extend(["No blast radius findings.", ""])

    lines.extend(["RECOMMENDATIONS", "-" * 50])
    if recommendations:
        for item in recommendations:
            lines.extend([
                f"Rule {item['rule_id']} | Priority: {item['priority']}",
                f"Recommendation: {item['recommendation']}",
                f"Reason: {item['reason']}",
                f"Why it matters: {item.get('why_it_matters', '')}",
                "",
            ])
    else:
        lines.extend(["No recommendations.", ""])

    return "\n".join(lines)


def build_html_report(summary, risk_findings, blast_radius_findings, recommendations,
                      acl_sequence_warnings, rollout_decision, detected_format,
                      protocol_summary, highest_concern, parser_confidence, decision_drivers):
    def df_to_html_table(df, severity_col=None):
        if df.empty:
            return "<p>No data available.</p>"

        headers = "".join(f"<th>{col}</th>" for col in df.columns)
        rows = ""

        for _, row in df.iterrows():
            row_html = ""
            for col in df.columns:
                value = row[col]
                cell_style = ""

                if severity_col and col == severity_col:
                    val = str(value).lower()
                    if val == "high":
                        cell_style = 'style="background:#fde2e1;color:#b42318;font-weight:700;"'
                    elif val == "medium":
                        cell_style = 'style="background:#fef0c7;color:#b54708;font-weight:700;"'
                    elif val == "low":
                        cell_style = 'style="background:#dcfae6;color:#067647;font-weight:700;"'

                row_html += f"<td {cell_style}>{value}</td>"
            rows += f"<tr>{row_html}</tr>"

        return f"""
        <table>
            <thead><tr>{headers}</tr></thead>
            <tbody>{rows}</tbody>
        </table>
        """

    risk_df = pd.DataFrame(risk_findings) if risk_findings else pd.DataFrame()
    blast_df = pd.DataFrame(blast_radius_findings) if blast_radius_findings else pd.DataFrame()
    rec_df = pd.DataFrame(recommendations) if recommendations else pd.DataFrame()
    acl_df = pd.DataFrame(acl_sequence_warnings) if acl_sequence_warnings else pd.DataFrame()

    decision = rollout_decision.get("decision", "Unknown")
    reason = rollout_decision.get("reason", "")

    if decision == "Block Rollout":
        decision_class = "decision-block"
    elif decision == "Review Before Rollout":
        decision_class = "decision-review"
    else:
        decision_class = "decision-safe"

    drivers_html = "".join(f"<li>{item}</li>" for item in decision_drivers) if decision_drivers else "<li>No major decision drivers identified</li>"

    return f"""
    <html>
    <head>
        <meta charset="utf-8">
        <title>VisiNet Report</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                background: #0b1220;
                color: #f8fafc;
                margin: 0;
                padding: 32px;
            }}
            .container {{
                max-width: 1200px;
                margin: 0 auto;
            }}
            h1 {{ font-size: 38px; margin-bottom: 8px; }}
            h2 {{
                margin-top: 36px;
                margin-bottom: 12px;
                font-size: 28px;
                border-bottom: 1px solid #334155;
                padding-bottom: 8px;
            }}
            h3 {{ margin-top: 20px; margin-bottom: 10px; font-size: 22px; }}
            .subtitle {{ color: #cbd5e1; font-size: 20px; margin-bottom: 28px; }}
            .meta {{ color: #cbd5e1; margin-bottom: 18px; }}
            .card-grid {{
                display: grid;
                grid-template-columns: repeat(4, 1fr);
                gap: 16px;
                margin-top: 20px;
                margin-bottom: 24px;
            }}
            .card {{
                background: linear-gradient(180deg, #111827 0%, #0f172a 100%);
                border: 1px solid #334155;
                border-radius: 14px;
                padding: 18px;
            }}
            .card-label {{ font-size: 14px; color: #cbd5e1; margin-bottom: 8px; font-weight: 600; }}
            .card-value {{ font-size: 34px; font-weight: 700; color: #ffffff; }}
            .decision {{
                padding: 16px;
                border-radius: 12px;
                font-weight: 700;
                margin-top: 10px;
                margin-bottom: 20px;
            }}
            .decision small {{
                display: block;
                font-weight: 400;
                margin-top: 6px;
                font-size: 14px;
            }}
            .decision-block {{ background: #4c1d1d; border: 1px solid #b42318; color: #fecaca; }}
            .decision-review {{ background: #4a3414; border: 1px solid #b54708; color: #fde68a; }}
            .decision-safe {{ background: #113322; border: 1px solid #067647; color: #bbf7d0; }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 12px;
                background: #0f172a;
                border: 1px solid #334155;
            }}
            th, td {{
                text-align: left;
                padding: 12px;
                border: 1px solid #334155;
                vertical-align: top;
            }}
            th {{ background: #1e293b; color: #e2e8f0; }}
            td {{ color: #f8fafc; }}
            .section {{ margin-top: 28px; }}
            .footer {{ margin-top: 40px; color: #94a3b8; font-size: 13px; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>VisiNet MVP</h1>
            <div class="subtitle">Configuration Change Risk Analysis Report</div>
            <div class="meta">
                <strong>Detected Format:</strong> {detected_format}<br>
                <strong>Protocols Affected:</strong> {protocol_summary}<br>
                <strong>Parser Confidence:</strong> {parser_confidence}<br>
                <strong>Highest Concern:</strong> {highest_concern}
            </div>

            <h2>Executive Summary</h2>

            <div class="card-grid">
                <div class="card"><div class="card-label">Overall Risk</div><div class="card-value">{summary.get('overall_risk', 'Unknown')}</div></div>
                <div class="card"><div class="card-label">Risk Score</div><div class="card-value">{summary.get('score', 0)}</div></div>
                <div class="card"><div class="card-label">High Findings</div><div class="card-value">{summary.get('high_count', 0)}</div></div>
                <div class="card"><div class="card-label">Affected Assets</div><div class="card-value">{summary.get('affected_assets', 0)}</div></div>
            </div>

            <h3>Decision Drivers</h3>
            <ul>{drivers_html}</ul>

            <h3>Rollout Decision</h3>
            <div class="decision {decision_class}">
                {decision}
                <small>{reason}</small>
            </div>

            <div class="section"><h2>ACL Sequence Warnings</h2>{df_to_html_table(acl_df, severity_col="severity")}</div>
            <div class="section"><h2>Risk Findings</h2>{df_to_html_table(risk_df, severity_col="severity")}</div>
            <div class="section"><h2>Blast Radius</h2>{df_to_html_table(blast_df, severity_col="impact_level")}</div>
            <div class="section"><h2>Recommendations</h2>{df_to_html_table(rec_df, severity_col="priority")}</div>

            <div class="footer">Generated by VisiNet MVP</div>
        </div>
    </body>
    </html>
    """