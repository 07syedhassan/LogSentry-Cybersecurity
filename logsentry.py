
# =====================================================
# Project: LogSentry - Authentication Log Analyzer
# Internship: SkillMe Cybersecurity - Week 1
# Author: Hassan Mustafa Syed
# =====================================================

import re
import argparse


# Regular expression for authentication log records
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[a-zA-Z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"result=(?P<status>SUCCESS|FAILED)$"
)


def analyze_logs(file_path):

    parsed_logs = []

    total_lines = 0
    malformed_lines = 0
    successful_logins = 0
    failed_logins = 0

    print("\n========== LOGSENTRY ANALYZER ==========\n")

    try:
        with open(file_path, "r", encoding="utf-8") as file:

            # Read the file line by line
            for line in file:

                total_lines += 1
                line = line.strip()

                if not line:
                    continue

                # Match the log line using regex
                match = LOG_PATTERN.fullmatch(line)

                if match:

                    # Store extracted information in a dictionary
                    log_entry = match.groupdict()

                    parsed_logs.append(log_entry)

                    if log_entry["status"] == "SUCCESS":
                        successful_logins += 1

                    elif log_entry["status"] == "FAILED":
                        failed_logins += 1

                    print(
                        f"{log_entry['timestamp']} | "
                        f"{log_entry['username']} | "
                        f"{log_entry['ip']} | "
                        f"{log_entry['status']}"
                    )

                else:
                    malformed_lines += 1
                    print(f"[SKIPPED] Invalid log entry: {line}")

    except FileNotFoundError:
        print(f"ERROR: File not found: {file_path}")
        return

    except OSError as error:
        print(f"ERROR: Unable to read file: {error}")
        return

    # Generate summary
    print("\n========== SECURITY SUMMARY ==========")

    print(f"Total lines read: {total_lines}")
    print(f"Valid records parsed: {len(parsed_logs)}")
    print(f"Successful logins: {successful_logins}")
    print(f"Failed logins: {failed_logins}")
    print(f"Malformed lines skipped: {malformed_lines}")

    print("\n========== ANALYSIS COMPLETED ==========")


if __name__ == "__main__":

    # Accept log file path from command line
    parser = argparse.ArgumentParser(
        description="LogSentry Authentication Log Analyzer"
    )

    parser.add_argument(
        "file",
        nargs="?",
        default="sample_auth.log",
        help="Path to authentication log file"
    )

    args = parser.parse_args()

    analyze_logs(args.file)
