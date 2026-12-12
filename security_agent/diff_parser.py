
import re


def parse_unified_diff(diff_text):
    """
    Parse a Git unified diff and collect added line numbers
    for each changed file.
    """

    changed_files = {}
    current_file = None
    new_line_number = None

    for line in diff_text.splitlines():

        # Identify the new file path.
        if line.startswith("+++ "):
            file_path = line[4:].strip()

            if file_path == "/dev/null":
                current_file = None
                continue

            if file_path.startswith("b/"):
                file_path = file_path[2:]

            current_file = file_path
            changed_files.setdefault(current_file, set())

            continue

        # Identify the starting line number in the new file.
        if line.startswith("@@ "):
            match = re.search(r"\+(\d+)(?:,(\d+))?", line)

            if match:
                new_line_number = int(match.group(1))

            continue

        if current_file is None or new_line_number is None:
            continue

        # Ignore diff metadata.
        if line.startswith("\\"):
            continue

        # Added line: record its new line number.
        if line.startswith("+"):
            changed_files[current_file].add(new_line_number)
            new_line_number += 1

        # Deleted line: it does not exist in the new file.
        elif line.startswith("-"):
            continue

        # Context line: exists in both versions.
        else:
            new_line_number += 1

    return changed_files


def is_line_changed(changed_files, file_path, line_number):
    """
    Check whether a specific line was added or changed in the PR.
    """

    normalized_path = file_path.replace("\\", "/")

    return line_number in changed_files.get(normalized_path, set())


def get_changed_files(changed_files):
    """
    Return the list of files containing added lines.
    """

    return list(changed_files.keys())
