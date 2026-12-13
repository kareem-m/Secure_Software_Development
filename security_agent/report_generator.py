
import json
from pathlib import Path
from datetime import datetime, timezone


def get_impact_and_remediation(finding):
    """Provide preliminary impact and remediation guidance."""

    rule_id = (finding.get("rule_id") or "").upper()
    title = (finding.get("title") or "").lower()
    cwe = finding.get("cwe") or ""
    scanner = finding.get("scanner")

    if rule_id == "B608" or cwe == "CWE-89" or "sql injection" in title:
        return {
            "impact": (
                "An attacker may manipulate database queries, potentially "
                "accessing, modifying, or deleting unauthorized data."
            ),
            "remediation": (
                "Use parameterized queries or prepared statements instead "
                "of building SQL queries through string concatenation. "
                "Validate input and apply least-privilege database access."
            )
        }

    if rule_id == "B201" or "debug" in title:
        return {
            "impact": (
                "An exposed interactive debugger may allow unauthorized "
                "code execution with the application's privileges."
            ),
            "remediation": (
                "Disable Flask debug mode in production. Use a production "
                "WSGI server and keep debugging tools inaccessible publicly."
            )
        }

    if rule_id == "B106" or "password" in title:
        return {
            "impact": (
                "Hardcoded credentials may be exposed through source code "
                "and could allow unauthorized authentication."
            ),
            "remediation": (
                "Remove hardcoded credentials, rotate exposed secrets, "
                "and load secrets from environment variables or a secure "
                "secret manager."
            )
        }

    if scanner == "pip-audit":
        return {
            "impact": (
                "A vulnerable dependency may expose the application to "
                "security issues. The actual impact depends on the advisory "
                "and how the application uses the affected package."
            ),
            "remediation": (
                "Review the vulnerability advisory, upgrade the affected "
                "package to a fixed version when available, and run the "
                "security scanners again."
            )
        }

    return {
        "impact": (
            "The potential security impact cannot be determined reliably "
            "from the available finding information."
        ),
        "remediation": (
            "Review the finding and its source context manually, consult "
            "the relevant security advisory, and apply an appropriate fix."
        )
    }


def generate_json_report(review_result, output_dir):
    """Generate a JSON security review report."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    findings_with_guidance = []

    for item in review_result["findings"]:
        report_item = dict(item)
        finding = dict(item["finding"])

        guidance = get_impact_and_remediation(finding)

        report_item["finding"] = finding
        report_item["impact"] = guidance["impact"]
        report_item["remediation"] = guidance["remediation"]

        findings_with_guidance.append(report_item)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": review_result["summary"],
        "scanner_summary": review_result["scanner_results"]["summary"],
        "changed_files": review_result["changed_files"],
        "correlation": review_result["correlation"],
        "scanner_results": review_result["scanner_results"],
        "findings": findings_with_guidance
    }

    report_path = output_dir / "security_report.json"

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    return report_path


def generate_markdown_report(review_result, output_dir):
    """Generate a readable Markdown security review report."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    summary = review_result["summary"]
    scanner_summary = review_result["scanner_results"]["summary"]

    lines = [
        "# Security Review Report",
        "",
        f"Generated at: {datetime.now(timezone.utc).isoformat()}",
        "",
        "## Summary",
        "",
        f"- Total findings: {summary['total_findings']}",
        f"- In-scope findings: {summary['in_scope']}",
        f"- Out-of-scope findings: {summary['out_of_scope']}",
        f"- Reviewed false positives: {summary['reviewed_false_positives']}",
        "",
        "## Scanner Execution",
        "",
        f"- Total scanners: {scanner_summary['total_scanners']}",
        f"- Completed: {scanner_summary['completed']}",
        f"- Failed: {scanner_summary['failed']}",
        f"- Skipped: {scanner_summary.get('skipped', 0)}",
        ""
    ]

    for scanner_key in ("bandit", "pip_audit"):
        scanner = review_result["scanner_results"][scanner_key]

        lines.extend([
            f"### {scanner['scanner']}",
            "",
            f"- Status: {scanner['status']}"
        ])

        if scanner.get("error"):
            lines.append(f"- Error: {scanner['error']}")

        if scanner.get("reason"):
            lines.append(f"- Reason: {scanner['reason']}")

        lines.append("")

    lines.extend([
        "## Changed Files",
        ""
    ])

    changed_files = review_result["changed_files"]

    if changed_files:
        for file_path, changed_lines in changed_files.items():
            lines.append(
                f"- `{file_path}`: lines {', '.join(map(str, changed_lines))}"
            )
    else:
        lines.append("- No changed files detected.")

    lines.extend([
        "",
        "## Findings",
        ""
    ])

    findings = review_result["findings"]

    if not findings:
        lines.append("No findings were reported.")

    else:
        for index, item in enumerate(findings, start=1):
            finding = item["finding"]
            guidance = get_impact_and_remediation(finding)

            lines.extend([
                f"### {index}. {finding['title']}",
                "",
                f"- **ID:** {finding['id']}",
                f"- **Scanner:** {finding['scanner']}",
                f"- **Rule:** {finding['rule_id']}",
                f"- **File:** `{finding['file']}`",
                f"- **Line:** {finding['line'] if finding['line'] is not None else 'N/A'}",
                "",
                "#### Scanner Assessment",
                "",
                f"- **Original Severity:** {item['scanner_severity']}",
                f"- **Original Confidence:** {item['scanner_confidence']}",
                "",
                "#### Agent Assessment",
                "",
                f"- **Assessed Severity:** {item['assessed_severity']}",
                f"- **Assessed Confidence:** {item['assessed_confidence']}",
                f"- **Status:** {item['status']}",
                f"- **STRIDE:** {item['stride_category']}",
                "",
                "**Description:**",
                "",
                finding["description"] or "No description available.",
                "",
                "**Potential Impact:**",
                "",
                guidance["impact"],
                "",
                "**Recommended Remediation:**",
                "",
                guidance["remediation"],
                "",
                "**Evidence:**",
                "",
                "```text",
                finding["evidence"] or "No evidence available.",
                "```",
                "",
                "**Source Context:**",
                "",
                "```text",
                item["context"] or "No source context available.",
                "```",
                "",
                "**STRIDE Reason:**",
                "",
                item["stride_reason"],
                "",
                "**Severity Reason:**",
                "",
                item["severity_reason"],
                "",
                "**Validation:**",
                "",
                item["validation_reason"],
                "",
                f"**Human review required:** {finding['human_review_required']}",
                ""
            ])

            if item.get("false_positive_reason"):
                lines.extend([
                    "**False-positive decision:**",
                    "",
                    f"- Reviewer: {item['reviewer']}",
                    f"- Reason: {item['false_positive_reason']}",
                    ""
                ])

            lines.extend([
                "---",
                ""
            ])

    lines.extend([
        "## Correlation",
        "",
        f"- Original findings: {review_result['correlation']['original_count']}",
        f"- Unique findings: {review_result['correlation']['unique_count']}",
        f"- Duplicates removed: {review_result['correlation']['duplicates_removed']}",
        f"- Related findings merged: {review_result['correlation']['related_findings_merged']}",
        "",
        "## Review Notice",
        "",
        "This report is an automated security review. "
        "Impact and remediation are preliminary guidance. "
        "Findings require human verification before being treated as confirmed vulnerabilities.",
        ""
    ])

    report_path = output_dir / "security_report.md"

    report_path.write_text(
        "\n".join(lines),
        encoding="utf-8"
    )

    return report_path


def generate_reports(review_result, output_dir):
    """Generate both JSON and Markdown reports."""

    json_path = generate_json_report(
        review_result,
        output_dir
    )

    markdown_path = generate_markdown_report(
        review_result,
        output_dir
    )

    return {
        "json": json_path,
        "markdown": markdown_path
    }
