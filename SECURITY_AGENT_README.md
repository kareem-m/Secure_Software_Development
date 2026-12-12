# Secure Code Review Agent

## Overview

The Secure Code Review Agent is an automated security analysis tool designed to review changes introduced in Pull Requests for the CyberRange Flask application.

It analyzes only changed Python files and dependency changes within the target project, runs security scanners, normalizes and correlates findings, validates them against the Pull Request diff, assigns preliminary STRIDE categories and severity assessments, and generates JSON and Markdown reports.

The agent does not modify source code, create commits, or merge Pull Requests. Findings requiring review must be evaluated by a human.

## Features

- Pull Request changed-line analysis using unified Git diffs.
- Static security analysis using Bandit.
- Dependency vulnerability scanning using pip-audit.
- Common finding format for scanner results.
- Duplicate detection and correlation of related findings.
- Validation against changed files and lines.
- Preliminary STRIDE classification.
- Severity and confidence assessment.
- Human-approved false-positive tracking.
- JSON and Markdown report generation.
- Graceful handling of unavailable scanners and scanner errors.

## Project Structure

```text
security_agent/
├── agent.py
├── scanner.py
├── diff_parser.py
├── models.py
├── normalizer.py
├── correlator.py
├── validator.py
├── stride.py
├── severity.py
├── false_positive_manager.py
├── false_positives.json
└── report_generator.py

security_reports/
├── security_report.json
└── security_report.md

.github/
└── workflows/
    └── security-review.yml
```

## Components

| Module | Responsibility |
|---|---|
| agent.py | Coordinates the complete review pipeline. |
| scanner.py | Executes Bandit and pip-audit. |
| diff_parser.py | Extracts changed files and added line numbers. |
| models.py | Defines the common Finding data model. |
| normalizer.py | Converts scanner results into Finding objects. |
| correlator.py | Removes duplicates and groups related findings. |
| validator.py | Checks findings against repository paths and changed lines. |
| stride.py | Assigns preliminary STRIDE categories. |
| severity.py | Assesses severity and confidence. |
| false_positive_manager.py | Stores and checks human-approved false positives. |
| report_generator.py | Generates JSON and Markdown reports. |

## Requirements

- Python 3.11
- Bandit
- pip-audit

Install the scanners:

```bash
python -m pip install bandit pip-audit
```

## Running the Agent

The main entry point is the `review_changes()` function in `security_agent/agent.py`.

It accepts:

- `project_dir`: Target application directory.
- `requirements_file`: Dependency requirements file.
- `diff_text`: Unified Git diff containing Pull Request changes.
- `repo_root`: Repository root directory.
- `false_positive_store`: Optional path to the reviewed false-positive store.

Example:

```python
from pathlib import Path
from security_agent.agent import review_changes

root = Path.cwd()

result = review_changes(
    project_dir=root / "CyberRange_Vulnerable_Starter_Project",
    requirements_file=root / "CyberRange_Vulnerable_Starter_Project" / "requirements.txt",
    diff_text=Path("pr.diff").read_text(encoding="utf-8"),
    repo_root=root
)

print(result["summary"])
print(result["reports"])
```

## Review Pipeline

1. Parse the Pull Request diff.
2. Identify changed Python files inside the target project.
3. Check whether the requirements file changed.
4. Run the available security scanners.
5. Normalize scanner output.
6. Correlate duplicate and related findings.
7. Validate findings against changed lines and repository paths.
8. Apply preliminary STRIDE classification.
9. Assess severity and confidence.
10. Check previously approved false positives.
11. Prepare the final review result.
12. Generate JSON and Markdown reports.

## False Positive Management

Reviewed false positives are stored in:

`security_agent/false_positives.json`

A finding is suppressed only when a matching decision has been explicitly approved by a human reviewer and includes a reason and reviewer identity.

False-positive decisions are scoped to the finding identity. They are not automatically applied to unrelated findings.

## Reports

The agent generates:

- `security_reports/security_report.json`
- `security_reports/security_report.md`

Reports include scanner execution status, findings, evidence, source context, validation status, STRIDE classification, severity and confidence assessments, potential impact, remediation guidance, and false-positive review information when applicable.

## GitHub Actions Integration

The workflow in `.github/workflows/security-review.yml` runs when a Pull Request is opened, synchronized, reopened, or marked ready for review.

It checks out the repository, installs Python dependencies, retrieves the Pull Request diff, runs the security review agent, and uploads the generated reports as a GitHub Actions artifact.

## Limitations

- The current diff parser focuses on added lines and does not provide complete semantic analysis of deleted or renamed code.
- Findings are validated using changed-line information; vulnerabilities involving unchanged lines may be classified as out of scope.
- STRIDE, severity, confidence, impact, and remediation assessments are preliminary and may require human verification.
- Dependency vulnerability impact depends on the advisory and how the application uses the affected package.
- The agent provides review assistance and does not automatically fix vulnerabilities or approve Pull Requests.

## Human Review

All actionable findings require human verification before being treated as confirmed vulnerabilities.

The agent does not automatically modify application source code, commit changes, or merge Pull Requests.