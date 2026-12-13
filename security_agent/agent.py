
from pathlib import Path

from security_agent.scanner import run_all_scanners
from security_agent.normalizer import normalize_all
from security_agent.correlator import correlate_findings
from security_agent.diff_parser import parse_unified_diff
from security_agent.validator import validate_findings
from security_agent.stride import apply_stride_classification
from security_agent.severity import apply_severity_assessment
from security_agent.false_positive_manager import (
    is_reviewed_false_positive
)
from security_agent.report_generator import generate_reports


def review_changes(
    project_dir,
    requirements_file,
    diff_text,
    repo_root=None,
    false_positive_store=None
):
    """Run the security review pipeline on files changed in a PR."""

    project_dir = Path(project_dir).resolve()
    requirements_file = Path(requirements_file).resolve()
    repo_root = Path(repo_root or project_dir.parent).resolve()

    # 1. Parse the PR diff.
    changed_files = parse_unified_diff(diff_text)

    # 2. Select changed Python files inside the target project.
    changed_python_files = []

    for relative_path in changed_files:
        if not relative_path.lower().endswith(".py"):
            continue

        candidate = (repo_root / relative_path).resolve()

        if not candidate.is_relative_to(project_dir):
            continue

        if candidate.is_file():
            changed_python_files.append(candidate)

    # 3. Check whether requirements.txt changed.
    try:
        requirements_relative_path = (
            requirements_file.relative_to(repo_root).as_posix()
        )
    except ValueError:
        requirements_relative_path = None

    requirements_changed = (
        requirements_relative_path in changed_files
        if requirements_relative_path
        else False
    )

    # 4. Run the scanners.
    # Bandit reviews the changed files; pip-audit always audits the dependency
    # set so every PR is covered by at least two scanners.
    scanner_results = run_all_scanners(
        changed_python_files,
        requirements_file,
        True
    )

    # 5. Normalize scanner results.
    findings = normalize_all(
        scanner_results,
        requirements_file
    )

    # 6. Correlate duplicate and related findings.
    correlation = correlate_findings(findings)
    unique_findings = correlation["findings"]

    # 7. Validate findings against changed PR lines.
    assessments = validate_findings(
        unique_findings,
        changed_files,
        repo_root
    )

    # 8. Apply STRIDE classification.
    stride_results = apply_stride_classification(
        unique_findings
    )

    stride_by_id = {
        item["finding"].id: item
        for item in stride_results
    }

    # 9. Assess severity and confidence.
    severity_results = apply_severity_assessment(
        assessments
    )

    # 10. Check previously approved false positives.
    final_findings = []

    store_path = (
        false_positive_store
        if false_positive_store is not None
        else Path(__file__).with_name("false_positives.json")
    )

    for assessment in severity_results:
        finding = assessment["finding"]
        validation_status = assessment["validation_status"]

        false_positive = {
            "suppressed": False,
            "reason": None,
            "reviewer": None
        }

        if validation_status == "needs_human_review":
            false_positive = is_reviewed_false_positive(
                finding,
                store_path
            )

        status = validation_status

        if false_positive["suppressed"]:
            status = "reviewed_false_positive"

        stride = stride_by_id[finding.id]

        final_findings.append({
            # Original scanner finding, unchanged.
            "finding": finding.to_dict(),

            "status": status,

            # Separate scanner and agent assessments.
            "scanner_severity": assessment["scanner_severity"],
            "scanner_confidence": assessment["scanner_confidence"],
            "assessed_severity": assessment["assessed_severity"],
            "assessed_confidence": assessment["assessed_confidence"],

            "validation_reason": assessment["reason"],
            "context": assessment["context"],
            "changed_line": assessment["changed_line"],

            "stride_category": stride["stride_category"],
            "stride_reason": stride["reason"],

            "severity_reason": assessment["severity_reason"],

            "false_positive_reason": false_positive["reason"],
            "reviewer": false_positive["reviewer"]
        })

    # 11. Prepare the final review result.
    review_result = {
        "scanner_results": scanner_results,

        "changed_files": {
            file: sorted(lines)
            for file, lines in changed_files.items()
        },

        "correlation": {
            "original_count": correlation["original_count"],
            "unique_count": correlation["unique_count"],
            "duplicates_removed": correlation["duplicates_removed"],
            "related_findings_merged": correlation["related_findings_merged"],
            "duplicate_groups": correlation["duplicate_groups"],
            "related_groups": correlation["related_groups"]
        },

        "findings": final_findings,

        "summary": {
            "total_findings": len(final_findings),

            "in_scope": sum(
                1 for item in final_findings
                if item["status"] == "needs_human_review"
            ),

            "out_of_scope": sum(
                1 for item in final_findings
                if item["status"] == "out_of_scope"
            ),

            "reviewed_false_positives": sum(
                1 for item in final_findings
                if item["status"] == "reviewed_false_positive"
            )
        }
    }

    # 12. Generate JSON and Markdown reports.
    reports = generate_reports(
        review_result,
        repo_root / "security_reports"
    )

    review_result["reports"] = {
        "json": str(reports["json"]),
        "markdown": str(reports["markdown"])
    }

    return review_result
