
def classify_stride(finding):
    """
    Assign a preliminary STRIDE category with an explanation.
    """

    rule_id = (finding.rule_id or "").upper()
    title = (finding.title or "").lower()
    description = (finding.description or "").lower()
    cwe = (finding.cwe or "").upper()

    # SQL Injection
    if rule_id == "B608" or cwe == "CWE-89":
        return {
            "category": "Tampering",
            "reason": (
                "SQL injection may allow an attacker to alter the "
                "intended database query by injecting SQL input. "
                "The actual impact depends on the query and context."
            )
        }

    # Flask debug mode
    if rule_id == "B201" or "debug" in title:
        return {
            "category": "Elevation of Privilege",
            "reason": (
                "An exposed interactive debugger may allow an attacker "
                "to execute code with the application's privileges."
            )
        }

    # Hardcoded passwords
    if rule_id == "B106" or "hardcoded password" in title:
        return {
            "category": "Spoofing",
            "reason": (
                "A hardcoded password may allow an attacker to "
                "authenticate using a known or exposed credential. "
                "The surrounding context must be reviewed."
            )
        }

    # Dependency vulnerabilities
    if finding.scanner == "pip-audit":
        return {
            "category": "UNKNOWN",
            "reason": (
                "The dependency advisory alone is not enough to "
                "determine its STRIDE impact. The vulnerability "
                "details and application usage need review."
            )
        }

    # No reliable mapping
    return {
        "category": "UNKNOWN",
        "reason": (
            "There is not enough evidence to assign a reliable "
            "STRIDE category automatically."
        )
    }


def apply_stride_classification(findings):
    """
    Apply STRIDE classification to all findings.
    """

    results = []

    for finding in findings:
        classification = classify_stride(finding)

        finding.stride_category = classification["category"]

        results.append({
            "finding": finding,
            "stride_category": classification["category"],
            "reason": classification["reason"]
        })

    return results
