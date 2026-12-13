
from security_agent.models import Finding


def normalize_bandit(raw_findings):
    """Convert Bandit results into Finding objects."""

    findings = []

    for index, item in enumerate(raw_findings, start=1):
        cwe_data = item.get("issue_cwe") or {}

        cwe_id = cwe_data.get("id")
        cwe = f"CWE-{cwe_id}" if cwe_id else None

        finding = Finding(
            id=f"BANDIT-{item.get('test_id', 'UNKNOWN')}-{index}",
            scanner="Bandit",
            rule_id=item.get("test_id", "UNKNOWN"),
            title=item.get("issue_text", "Security issue"),
            file=item.get("filename", "unknown"),
            line=item.get("line_number"),
            severity=item.get("issue_severity", "UNKNOWN"),
            confidence=item.get("issue_confidence", "UNKNOWN"),
            description=item.get("issue_text", ""),
            evidence=item.get("code", ""),
            cwe=cwe
        )

        findings.append(finding)

    return findings


def normalize_pip_audit(raw_findings, requirements_file):
    """Convert pip-audit results into Finding objects."""

    findings = []

    for index, item in enumerate(raw_findings, start=1):
        vulnerability = item.get("vulnerability", {})

        vuln_id = vulnerability.get("id", "UNKNOWN")
        package = item.get("package", "unknown")
        version = item.get("version", "unknown")

        description = vulnerability.get(
            "description",
            "Known vulnerability in dependency"
        )

        fix_versions = vulnerability.get("fix_versions", [])

        evidence = (
            f"Package: {package}\n"
            f"Installed version: {version}\n"
            f"Vulnerability ID: {vuln_id}\n"
            f"Fix versions: {', '.join(fix_versions) if fix_versions else 'Not available'}"
        )

        finding = Finding(
            id=f"PIP-AUDIT-{vuln_id}-{index}",
            scanner="pip-audit",
            rule_id=vuln_id,
            title=f"Vulnerable dependency: {package}",
            file=str(requirements_file),
            line=None,
            severity="UNKNOWN",
            confidence="MEDIUM",
            description=description,
            evidence=evidence
        )

        findings.append(finding)

    return findings


def normalize_all(scanner_results, requirements_file):
    """Normalize and combine results from all scanners."""

    bandit_findings = normalize_bandit(
        scanner_results["bandit"]["findings"]
    )

    pip_audit_findings = normalize_pip_audit(
        scanner_results["pip_audit"]["findings"],
        requirements_file
    )

    return bandit_findings + pip_audit_findings
