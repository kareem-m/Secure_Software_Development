
def get_finding_key(finding):
    """
    Generate a key for identifying exact duplicate findings.
    """

    if finding.scanner == "pip-audit":
        evidence_lines = finding.evidence.splitlines()

        package = ""
        version = ""
        vulnerability_id = ""

        for line in evidence_lines:
            if line.startswith("Package:"):
                package = line.split(":", 1)[1].strip().lower()

            elif line.startswith("Installed version:"):
                version = line.split(":", 1)[1].strip()

            elif line.startswith("Vulnerability ID:"):
                vulnerability_id = line.split(":", 1)[1].strip().upper()

        return (
            "dependency",
            package,
            version,
            vulnerability_id
        )

    return (
        "code",
        finding.file.replace("\\", "/"),
        finding.line,
        finding.rule_id
    )


def get_correlation_key(finding):
    """
    Identify findings that may describe the same security issue.
    """

    if finding.scanner == "pip-audit":
        evidence_lines = finding.evidence.splitlines()

        package = ""
        version = ""
        vulnerability_id = ""

        for line in evidence_lines:
            if line.startswith("Package:"):
                package = line.split(":", 1)[1].strip().lower()

            elif line.startswith("Installed version:"):
                version = line.split(":", 1)[1].strip()

            elif line.startswith("Vulnerability ID:"):
                vulnerability_id = line.split(":", 1)[1].strip().upper()

        return (
            "dependency",
            package,
            version,
            vulnerability_id
        )

    # Group SQL injection findings even when different rules detect them.
    if (
        finding.rule_id == "B608"
        or finding.cwe == "CWE-89"
        or "sql injection" in finding.title.lower()
    ):
        return (
            "code",
            finding.file.replace("\\", "/"),
            finding.line,
            "SQL_INJECTION"
        )

    # Other code findings remain separate unless their rules match.
    return (
        "code",
        finding.file.replace("\\", "/"),
        finding.line,
        finding.rule_id
    )


def correlate_findings(findings):
    """
    Remove duplicate and closely related findings.
    Preserve information about every correlation decision.
    """

    unique_findings = []
    exact_seen = {}
    related_seen = {}
    duplicate_groups = []
    related_groups = []

    for finding in findings:

        exact_key = get_finding_key(finding)

        if exact_key in exact_seen:
            duplicate_groups.append({
                "original_id": exact_seen[exact_key].id,
                "duplicate_id": finding.id,
                "reason": "Exact duplicate finding"
            })
            continue

        exact_seen[exact_key] = finding

        correlation_key = get_correlation_key(finding)

        if correlation_key in related_seen:
            related_groups.append({
                "original_id": related_seen[correlation_key].id,
                "related_id": finding.id,
                "reason": (
                    "Same security issue detected by different rules "
                    "at the same file and line"
                )
            })
            continue

        related_seen[correlation_key] = finding
        unique_findings.append(finding)

    return {
        "findings": unique_findings,
        "duplicate_groups": duplicate_groups,
        "related_groups": related_groups,
        "original_count": len(findings),
        "unique_count": len(unique_findings),
        "duplicates_removed": len(duplicate_groups),
        "related_findings_merged": len(related_groups)
    }
