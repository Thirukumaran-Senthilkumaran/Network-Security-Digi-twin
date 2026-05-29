def generate_recommendations(risk_findings, blast_radius_findings):
    recommendations = []

    def add_rec(rule_id, priority, recommendation, reason, why_it_matters):
        recommendations.append({
            "rule_id": rule_id,
            "priority": priority,
            "recommendation": recommendation,
            "reason": reason,
            "why_it_matters": why_it_matters,
        })

    for item in risk_findings:
        issue = str(item.get("issue", "")).lower()
        details = str(item.get("details", "")).lower()
        finding_code = str(item.get("finding_code", "")).lower()
        rule_id = item["rule_id"]

        if finding_code in {"rdp_public_exposure"} or "3389" in issue or "3389" in details or "rdp" in issue:
            add_rec(
                rule_id,
                "High",
                "Restrict RDP access to approved source IP ranges only or place it behind VPN access.",
                "RDP exposed to broad or public sources creates a high-risk remote administration surface.",
                "This helps prevent direct remote administration exposure to untrusted networks."
            )

        elif finding_code in {"ssh_public_exposure"} or "22" in issue or "22" in details or "ssh" in issue:
            add_rec(
                rule_id,
                "High",
                "Limit SSH access to management subnets or VPN-only entry points.",
                "SSH should not be reachable from unrestricted or public-facing networks.",
                "This reduces the risk of unauthorized shell access and credential-based attacks."
            )

        elif finding_code in {"dns_public_exposure"} or ("udp" in issue and ("53" in issue or "53" in details or "dns" in issue)):
            add_rec(
                rule_id,
                "Medium",
                "Confirm DNS service exposure is intentional and restrict source scope where possible.",
                "Broad DNS exposure can increase attack surface and support reconnaissance or abuse.",
                "This helps avoid unnecessary exposure of infrastructure-facing UDP services."
            )

        elif finding_code in {"snmp_public_exposure"} or ("udp" in issue and ("161" in issue or "snmp" in issue)):
            add_rec(
                rule_id,
                "High",
                "Restrict SNMP access to trusted monitoring systems only.",
                "SNMP exposure can leak sensitive infrastructure information.",
                "This reduces the chance of exposing device metadata and management signals."
            )

        elif finding_code in {"broad_ip_exposure", "any_to_any_ip_exposure"} or "any-to-any ip" in issue or "broad ip" in issue:
            add_rec(
                rule_id,
                "High",
                "Reduce broad IP access to service-specific and source-restricted rules.",
                "Broad IP access weakens segmentation and greatly expands network reachability.",
                "This helps preserve segmentation and contain lateral movement paths."
            )

        elif finding_code in {"deny_to_allow"} or "previously denied traffic is now allowed" in issue or "previously denied" in issue:
            add_rec(
                rule_id,
                "High",
                "Review whether this deny-to-allow change was intentional, justified, and change-approved.",
                "Previously blocked traffic becoming allowed can expose protected systems unexpectedly.",
                "This reduces the chance of unintentionally removing an important protection boundary."
            )

        elif finding_code in {"source_scope_widened"} or "scope widened" in issue or "broad allow rule" in issue:
            add_rec(
                rule_id,
                "Medium",
                "Reduce the source scope from 'any' to a narrower subnet or approved IP range.",
                "Broad source access expands attack surface and increases unintended exposure.",
                "This keeps access aligned to actual business need rather than maximum reachability."
            )

    for item in blast_radius_findings:
        rule_id = item["rule_id"]
        exposure_type = str(item.get("exposure_type", "")).lower()
        summary = str(item.get("summary", "")).lower()
        exposure_code = str(item.get("exposure_code", "")).lower()

        already_exists = any(r["rule_id"] == rule_id for r in recommendations)
        if already_exists:
            continue

        if exposure_code in {"public_tcp_exposure"} or "public tcp exposure" in exposure_type or "public admin" in exposure_type:
            add_rec(
                rule_id,
                "High",
                "Move administrative TCP services behind VPN or trusted source controls.",
                "Administrative services exposed broadly are frequent attack targets.",
                "This reduces the likelihood of direct attack on exposed management surfaces."
            )
        elif exposure_code in {"public_udp_exposure"} or "public udp exposure" in exposure_type:
            add_rec(
                rule_id,
                "Medium",
                "Restrict UDP service exposure to only required clients and approved source ranges.",
                "Public UDP exposure can increase abuse potential and reduce segmentation control.",
                "This reduces unnecessary exposure of UDP services that may be infrastructure-sensitive."
            )
        elif exposure_code in {"broad_ip_exposure", "any_to_any_ip_exposure"} or "broad ip exposure" in exposure_type or "any-to-any ip" in exposure_type:
            add_rec(
                rule_id,
                "High",
                "Replace broad IP exposure with tightly scoped service-specific rules.",
                "Wide IP reachability dramatically increases blast radius and lateral movement opportunities.",
                "This helps restore segmentation and reduce the range of reachable assets."
            )
        elif exposure_code in {"previous_protection_removed"} or "previously blocked" in exposure_type or "previously protected" in summary:
            add_rec(
                rule_id,
                "High",
                "Validate business need and change approval before exposing a previously protected destination.",
                "New exposure paths to protected assets should be explicitly justified.",
                "This reduces the risk of unintentionally weakening a previously enforced control."
            )
        else:
            add_rec(
                rule_id,
                "Medium",
                "Validate whether the exposed service truly needs broad accessibility.",
                "Broader reachability should be explicitly justified.",
                "This helps avoid unnecessary access expansion."
            )

    return recommendations