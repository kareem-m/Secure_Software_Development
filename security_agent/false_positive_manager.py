
import json
from datetime import datetime, timezone
from pathlib import Path


DEFAULT_STORE = Path(__file__).with_name("false_positives.json")


def load_false_positives(store_path=DEFAULT_STORE):
    """Load previously reviewed false-positive decisions."""

    path = Path(store_path)

    if not path.exists():
        return {
            "version": 1,
            "reviewed_false_positives": []
        }

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if data.get("version") != 1:
        raise ValueError("Unsupported false-positive store version")

    if not isinstance(data.get("reviewed_false_positives"), list):
        raise ValueError("Invalid false-positive records")

    return data


def get_finding_identity(finding):
    """Build a stable identity for code and dependency findings."""

    if finding.scanner == "pip-audit":
        package = None
        vulnerability_id = finding.rule_id

        for line in finding.evidence.splitlines():
            if line.startswith("Package:"):
                package = line.split(":", 1)[1].strip().lower()

            elif line.startswith("Vulnerability ID:"):
                vulnerability_id = line.split(":", 1)[1].strip().upper()

        return {
            "scanner": finding.scanner,
            "rule_id": finding.rule_id,
            "package": package,
            "vulnerability_id": vulnerability_id
        }

    return {
        "scanner": finding.scanner,
        "rule_id": finding.rule_id,
        "file": finding.file.replace("\\", "/"),
        "line": finding.line
    }


def save_false_positive(
    finding,
    reason,
    reviewer,
    approved,
    store_path=DEFAULT_STORE
):
    """Save a false-positive decision after explicit human approval."""

    if approved is not True:
        raise ValueError("Human approval is required")

    if not reason or not reason.strip():
        raise ValueError("Reason is required")

    if not reviewer or not reviewer.strip():
        raise ValueError("Reviewer is required")

    identity = get_finding_identity(finding)

    if finding.scanner == "pip-audit" and not identity["package"]:
        raise ValueError("Dependency package information is required")

    if finding.scanner != "pip-audit" and finding.line is None:
        raise ValueError("A code finding must have a specific line")

    data = load_false_positives(store_path)

    record = {
        **identity,
        "reason": reason.strip(),
        "reviewer": reviewer.strip(),
        "approved_at": datetime.now(timezone.utc).isoformat()
    }

    data["reviewed_false_positives"].append(record)

    path = Path(store_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, ensure_ascii=False)

    return record


def is_reviewed_false_positive(finding, store_path=DEFAULT_STORE):
    """Check whether an exact finding has a human-approved decision."""

    data = load_false_positives(store_path)
    identity = get_finding_identity(finding)

    for record in data["reviewed_false_positives"]:
        if all(
            record.get(key) == value
            for key, value in identity.items()
        ):
            return {
                "suppressed": True,
                "reason": record["reason"],
                "reviewer": record["reviewer"]
            }

    return {
        "suppressed": False,
        "reason": None,
        "reviewer": None
    }
