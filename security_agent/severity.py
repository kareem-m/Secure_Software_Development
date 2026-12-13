
SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0
}


def assess_severity(finding):
    """Assign a preliminary severity based on security evidence."""

    rule_id = (finding.rule_id or "").upper()
    title = (finding.title or "").lower()

    if rule_id == "B201" or "debug" in title:
        severity = "HIGH"
        reason = (
            "An exposed Flask debugger can potentially allow "
            "arbitrary code execution."
        )

    elif rule_id == "B608" or finding.cwe == "CWE-89":
        severity = "HIGH"
        reason = (
            "SQL injection may compromise database confidentiality "
            "or integrity. Exploitability needs contextual review."
        )

    elif rule_id == "B106" or "hardcoded password" in title:
        severity = "MEDIUM"
        reason = (
            "Hardcoded credentials may expose authentication secrets. "
            "The actual impact depends on whether the credential is used."
        )

    elif finding.scanner == "pip-audit":
        severity = "UNKNOWN"
        reason = (
            "Dependency vulnerability severity has not been established "
            "from the available scanner data."
        )

    else:
        severity = finding.severity or "UNKNOWN"
        reason = "Severity retained from scanner output."

    return {
        "severity": severity,
        "reason": reason
    }


def assess_confidence(finding, validation_status):
    """Assess confidence without modifying scanner confidence."""

    if validation_status != "needs_human_review":
        return "LOW"

    if finding.scanner == "Bandit":
        confidence = (finding.confidence or "LOW").upper()

        if confidence in ("HIGH", "MEDIUM", "LOW"):
            return confidence

    if finding.scanner == "pip-audit":
        return "MEDIUM"

    return "LOW"


def apply_severity_assessment(assessments):
    """Preserve scanner values and add independent agent assessments."""

    results = []

    for assessment in assessments:
        finding = assessment["finding"]

        # Keep the original scanner values.
        scanner_severity = finding.severity or "UNKNOWN"
        scanner_confidence = finding.confidence or "UNKNOWN"

        # Calculate the agent's assessment separately.
        severity_result = assess_severity(finding)

        assessed_confidence = assess_confidence(
            finding,
            assessment["status"]
        )

        results.append({
            "finding": finding,

            "scanner_severity": scanner_severity,
            "scanner_confidence": scanner_confidence,

            "assessed_severity": severity_result["severity"],
            "assessed_confidence": assessed_confidence,

            "severity_reason": severity_result["reason"],

            "validation_status": assessment["status"],
            "reason": assessment["reason"],
            "context": assessment["context"],
            "changed_line": assessment["changed_line"]
        })

    return results
