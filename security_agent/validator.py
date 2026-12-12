
import re
from pathlib import Path


def normalize_package_name(name):
    """Normalize package names for comparison."""

    return re.sub(r"[-_.]+", "-", name).lower()




def get_relative_path(file_path, repo_root):
    """Convert a file path into a safe repository-relative path."""

    root = Path(repo_root).resolve()
    path = Path(file_path)

    try:
        if not path.is_absolute():
            path = root / path

        path = path.resolve()
        relative_path = path.relative_to(root)

        return relative_path.as_posix()

    except (ValueError, OSError):
        return None




def get_file_context(file_path, line_number, context_lines=3):
    """Read the lines surrounding a finding."""

    path = Path(file_path)

    if not path.exists() or line_number is None:
        return ""

    try:
        lines = path.read_text(encoding="utf-8").splitlines()

        start = max(0, line_number - context_lines - 1)
        end = min(len(lines), line_number + context_lines)

        return "\n".join(
            f"{index + 1}: {lines[index]}"
            for index in range(start, end)
        )

    except (OSError, UnicodeDecodeError):
        return ""


def find_changed_requirement(package, requirements_path, changed_lines):
    """Find the package's requirement line if it was added or changed."""

    if not requirements_path.exists():
        return None

    target = normalize_package_name(package)

    try:
        lines = requirements_path.read_text(
            encoding="utf-8"
        ).splitlines()

        for line_number, line in enumerate(lines, start=1):
            line = line.strip()

            if not line or line.startswith("#") or line.startswith("-"):
                continue

            match = re.match(r"([A-Za-z0-9_.-]+)", line)

            if not match:
                continue

            current_package = normalize_package_name(match.group(1))

            if (
                current_package == target
                and line_number in changed_lines
            ):
                return line_number

    except (OSError, UnicodeDecodeError):
        return None

    return None


def validate_findings(findings, changed_files, repo_root):
    """
    Check whether findings belong to changed PR lines
    and collect their surrounding source context.

    This function does not automatically approve vulnerabilities.
    """

    repo_root = Path(repo_root).resolve()
    assessments = []

    for finding in findings:

        relative_path = get_relative_path(
            finding.file,
            repo_root
        )

        if relative_path is None:
            assessments.append({
                "finding": finding,
                "status": "out_of_scope",
                "reason": "File is outside the repository",
                "context": "",
                "changed_line": None
            })
            continue

        changed_lines = changed_files.get(relative_path, set())

        source_path = repo_root / relative_path

        changed_line = None

        # Dependency findings do not have a source-code line.
        # Locate the changed package entry in requirements.txt.
        if finding.scanner == "pip-audit":

            package = None

            for line in finding.evidence.splitlines():
                if line.startswith("Package:"):
                    package = line.split(":", 1)[1].strip()
                    break

            if package:
                changed_line = find_changed_requirement(
                    package,
                    source_path,
                    changed_lines
                )

            if changed_line is None:
                assessments.append({
                    "finding": finding,
                    "status": "out_of_scope",
                    "reason": (
                        "The dependency requirement was not "
                        "added or changed in this PR"
                    ),
                    "context": "",
                    "changed_line": None
                })
                continue

        else:
            # Code findings must point to an added PR line.
            if finding.line not in changed_lines:
                assessments.append({
                    "finding": finding,
                    "status": "out_of_scope",
                    "reason": (
                        "The finding line was not added or changed "
                        "in this PR"
                    ),
                    "context": "",
                    "changed_line": None
                })
                continue

            changed_line = finding.line

        context = get_file_context(
            source_path,
            changed_line
        )

        # A finding in the changed scope still requires
        # human verification.
        assessments.append({
            "finding": finding,
            "status": "needs_human_review",
            "reason": (
                "Finding is located in changed PR content. "
                "Review the source context before confirming it."
            ),
            "context": context,
            "changed_line": changed_line
        })

        finding.validated = False
        finding.human_review_required = True

    return assessments
