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

**Implementation status:** Implemented and verified end to end. The GitHub Actions workflow ran on the real Pull Request #32 (run 49161596417): both scanners completed (Bandit and pip-audit), JSON and Markdown reports were generated, and the `security-review-reports` artifact was uploaded.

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

- Local pipeline run on the current repository layout: diff parsed, 2/2 scanners completed, findings normalized and correlated, 7 dependency findings classified as out of scope, JSON and Markdown reports written.
- GitHub Actions run on Pull Request #32 completed successfully and uploaded the `security-review-reports` artifact (artifact 16696450595).
- Workflow paths were updated for the root project layout (`app.py` and `requirements.txt` at the repository root).
- Bandit reviews changed Python files; pip-audit audits the dependency set on every PR, so at least two scanners always run.
- Findings require human review; the agent never treats scanner output as a confirmed vulnerability on its own.

### Known Limitations

- Diff parsing focuses on added lines.
- Line-based validation may miss issues where the vulnerable line was not directly changed.
- STRIDE, severity, and remediation assessments are preliminary and require human verification.
- Bandit only inspects changed Python files; pip-audit always audits the full dependency set, so dependency results are not limited to PR changes.
- Scanner findings require human review before being treated as confirmed vulnerabilities.

### Human Review

The Agent provides security findings and recommendations only. It does not automatically modify, commit, or merge application source code.
