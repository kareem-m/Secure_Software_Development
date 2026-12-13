# CyberRange — Security Review Agent&nbsp;

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues—not replace human review.

## Requirements

- Review only files and lines changed in the PR.  
- Run at least two security scanners, such as Bandit, Semgrep, and `pip-audit`.  
- Normalize scanner results into a common finding format and correlate duplicate or related findings.  
- Validate findings using code context; distinguish actionable issues from likely false positives.  
- Map validated findings to STRIDE categories and explain the reasoning.  
- Assign severity and confidence, with supporting evidence.  
- Keep a record of reviewed false positives so they can be recognized in future reviews. False-positive decisions must be human-approved and scoped appropriately.  
- Handle scanner errors or unavailable tools gracefully and report what was not scanned.  
- Generate both Markdown and JSON reports.  
- Integrate with GitHub Actions to run on PR events and upload the report as an artifact. A PR comment or summary may also be provided.  
- Require human review and approval. The agent must not automatically modify, commit, or merge source code.

## Report Contents

Each finding should include:

- Finding ID and title  
- File and line number(s)  
- Severity and confidence  
- Security category / STRIDE mapping  
- Evidence and explanation  
- Potential impact  
- Recommended remediation  
- Human-review status

## Deliverables

- Agent implementation under `security_agent/`  
- GitHub Actions workflow under `.github/workflows/security-review.yml`  
- Generated reports under `security_reports/`  
- Completed `AGENT_CHALLENGE.md`  
- README documentation describing setup, execution, limitations, and how reviewers use the results

## Evaluation Focus

The solution should demonstrate meaningful scanner integration, PR-change awareness, finding correlation, contextual validation, explainable STRIDE mapping, false-positive handling, useful reports, graceful failure handling, and a clear human-in-the-loop workflow.

## Task 3 - Secure Code Review Agent

**Implementation status:** Implemented; local integration tests passed and the GitHub Actions workflow has been executed on a real Pull Request (PR #32). The run produced JSON and Markdown reports and uploaded the `security-review-reports` artifact.

### Implemented Features

- PR changed-file and changed-line analysis.
- Bandit and pip-audit scanner integration.
- Common finding normalization.
- Duplicate and related finding correlation.
- Context-based finding validation and scope classification.
- STRIDE mapping with explanations.
- Severity and confidence assessment.
- Human-approved, scoped false-positive records.
- Graceful handling of unavailable scanners and execution errors.
- JSON and Markdown security reports.
- GitHub Actions workflow triggered by Pull Request events.
- Security report artifact upload.

### Project Files

- security_agent/ - Agent implementation.
- .github/workflows/security-review.yml - Pull Request workflow.
- security_reports/ - Generated security reports.
- SECURITY_AGENT_README.md - Setup, usage, and limitations documentation.

### Local Verification

- Diff parser and finding correlation tests passed.
- Context validation tests passed.
- False-positive storage and Agent integration tests passed.
- Scanner failure handling test passed.
- JSON report parsing and Markdown report generation checks passed.
- GitHub Actions run on a real Pull Request completed and uploaded the reports artifact.
- Workflow paths were updated for the root project layout (`app.py` and `requirements.txt` at the repository root).
- Bandit reviews changed Python files; pip-audit audits the dependency set on every PR, so at least two scanners always run.

### Known Limitations

- Diff parsing focuses on added lines.
- Line-based validation may miss issues where the vulnerable line was not directly changed.
- STRIDE, severity, and remediation assessments are preliminary and require human verification.
- Dependency scanning is skipped when the requirements file is not changed.
- Scanner findings require human review before being treated as confirmed vulnerabilities.

### Human Review

The Agent provides security findings and recommendations only. It does not automatically modify, commit, or merge application source code.
