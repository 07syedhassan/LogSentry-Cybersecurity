
import re


LOG_PATTERN = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) sshd\[\d+\]: "
    r"(?P<event>Failed password|Accepted password) for "
    r"(?:(?:invalid user) )?"
    r"(?P<user>\S+) from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+ ssh2$"
)


def parse_linux_log(file_path):
    records = []
    skipped_lines = 0

    try:
        with open(file_path, "r", encoding="utf-8") as file:

            for line_number, line in enumerate(file, start=1):
                line = line.strip()

                if not line:
                    continue

                match = LOG_PATTERN.fullmatch(line)

                if match:
                    records.append(match.groupdict())
                else:
                    skipped_lines += 1
                    print(
                        f"[SKIPPED] Invalid Linux log line: {line_number}"
                    )

    except FileNotFoundError:
        print(f"ERROR: File not found: {file_path}")
        return None

    except PermissionError:
        print(f"ERROR: Permission denied: {file_path}")
        return None

    except UnicodeDecodeError:
        print(f"ERROR: Invalid text encoding: {file_path}")
        return None

    except OSError as error:
        print(f"ERROR: Unable to read file: {error}")
        return None

    print("\n========== LINUX LOG SUMMARY ==========")
    print(f"Valid records: {len(records)}")
    print(f"Skipped lines: {skipped_lines}")

    if not records:
        print("WARNING: No valid records found.")

    return records
