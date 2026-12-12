
import json
import subprocess
import sys
from pathlib import Path


def run_command(command, timeout=300):
    """Run an external scanner and capture its output."""

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )

        return {
            "return_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "error": None
        }

    except subprocess.TimeoutExpired:
        return {
            "return_code": None,
            "stdout": "",
            "stderr": "",
            "error": f"Scanner timed out after {timeout} seconds"
        }

    except FileNotFoundError as exc:
        return {
            "return_code": None,
            "stdout": "",
            "stderr": "",
            "error": str(exc)
        }

    except Exception as exc:
        return {
            "return_code": None,
            "stdout": "",
            "stderr": "",
            "error": str(exc)
        }


def run_bandit(changed_python_files):
    """Run Bandit only on Python files changed in the PR."""

    if not changed_python_files:
        return {
            "scanner": "Bandit",
            "status": "skipped",
            "findings": [],
            "error": None,
            "reason": "No changed Python files were found in the PR."
        }

    command = [
        sys.executable,
        "-m", "bandit",
        "-f", "json",
        "-q",
        *[str(path) for path in changed_python_files]
    ]

    result = run_command(command)

    if result["error"]:
        return {
            "scanner": "Bandit",
            "status": "failed",
            "findings": [],
            "error": result["error"]
        }

    try:
        data = json.loads(result["stdout"])

        return {
            "scanner": "Bandit",
            "status": "completed",
            "findings": data.get("results", []),
            "metrics": data.get("metrics", {}),
            "error": None
        }

    except json.JSONDecodeError:
        return {
            "scanner": "Bandit",
            "status": "failed",
            "findings": [],
            "error": (
                result["stderr"]
                or "Could not parse Bandit JSON output"
            )
        }


def run_pip_audit(requirements_file, requirements_changed):
    """Run pip-audit only when requirements.txt changed in the PR."""

    if not requirements_changed:
        return {
            "scanner": "pip-audit",
            "status": "skipped",
            "findings": [],
            "error": None,
            "reason": "The requirements file was not changed in the PR."
        }

    if not requirements_file.exists():
        return {
            "scanner": "pip-audit",
            "status": "failed",
            "findings": [],
            "error": f"Requirements file not found: {requirements_file}"
        }

    command = [
        sys.executable,
        "-m", "pip_audit",
        "-r", str(requirements_file),
        "--format", "json"
    ]

    result = run_command(command)

    if result["error"]:
        return {
            "scanner": "pip-audit",
            "status": "failed",
            "findings": [],
            "error": result["error"]
        }

    try:
        data = json.loads(result["stdout"])

        findings = []

        for dependency in data.get("dependencies", []):
            for vulnerability in dependency.get("vulns", []):
                findings.append({
                    "package": dependency.get("name"),
                    "version": dependency.get("version"),
                    "vulnerability": vulnerability
                })

        return {
            "scanner": "pip-audit",
            "status": "completed",
            "findings": findings,
            "error": None
        }

    except json.JSONDecodeError:
        return {
            "scanner": "pip-audit",
            "status": "failed",
            "findings": [],
            "error": (
                result["stderr"]
                or "Could not parse pip-audit JSON output"
            )
        }


def run_all_scanners(
    changed_python_files,
    requirements_file,
    requirements_changed
):
    """Run scanners according to the files changed in the PR."""

    requirements_file = Path(requirements_file).resolve()

    bandit_result = run_bandit(changed_python_files)

    audit_result = run_pip_audit(
        requirements_file,
        requirements_changed
    )

    scanner_results = [bandit_result, audit_result]

    results = {
        "bandit": bandit_result,
        "pip_audit": audit_result
    }

    results["summary"] = {
        "total_scanners": len(scanner_results),
        "completed": sum(
            1 for scanner in scanner_results
            if scanner["status"] == "completed"
        ),
        "failed": sum(
            1 for scanner in scanner_results
            if scanner["status"] == "failed"
        ),
        "skipped": sum(
            1 for scanner in scanner_results
            if scanner["status"] == "skipped"
        )
    }

    return results
