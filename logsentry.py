
# =====================================================
# Project: LogSentry - Authentication Log Analyzer
# Internship: Cybersecurity - Week 3
# =====================================================

import re
import csv
import argparse
from datetime import datetime, timedelta

from linux_parser import parse_linux_log
from report_generator import export_alerts


# =====================================================
# CONFIGURATION
# =====================================================

THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=2)

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[a-zA-Z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"result=(?P<status>SUCCESS|FAILED)$"
)


# =====================================================
# PARSER 1: ORIGINAL WEEK 2 LOG FORMAT
# =====================================================

def parse_text_log(file_path):

    records = []
    skipped = 0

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
                    skipped += 1
                    print(f"[SKIPPED] Invalid line: {line_number}")

    except FileNotFoundError:
        print(f"ERROR: File not found: {file_path}")
        return None

    except PermissionError:
        print(f"ERROR: Permission denied: {file_path}")
        return None

    except (OSError, UnicodeDecodeError) as error:
        print(f"ERROR: Unable to read file: {error}")
        return None

    print(f"Valid records: {len(records)}")
    print(f"Malformed lines: {skipped}")

    return records


# =====================================================
# PARSER 2: ACTUAL CSV FORMAT
# =====================================================

def parse_csv_log(file_path):

    records = []

    required_columns = {
        "timestamp", "username", "ip", "status"
    }

    try:
        with open(
            file_path,
            "r",
            newline="",
            encoding="utf-8"
        ) as file:

            reader = csv.DictReader(file)

            if not reader.fieldnames or not required_columns.issubset(
                set(reader.fieldnames)
            ):
                print("ERROR: CSV has missing or invalid headers.")
                return None

            for line_number, row in enumerate(reader, start=2):

                try:
                    datetime.strptime(
                        row["timestamp"],
                        "%Y-%m-%d %H:%M:%S"
                    )

                    if row["status"].upper() not in (
                        "SUCCESS", "FAILED"
                    ):
                        raise ValueError("Invalid status")

                    record = {
                        "timestamp": row["timestamp"],
                        "username": row["username"],
                        "ip": row["ip"],
                        "status": row["status"].upper()
                    }

                    if not all(record.values()):
                        raise ValueError("Empty field")

                    records.append(record)

                except (ValueError, TypeError, KeyError):
                    print(f"[SKIPPED] Invalid CSV row: {line_number}")

    except FileNotFoundError:
        print(f"ERROR: File not found: {file_path}")
        return None

    except PermissionError:
        print(f"ERROR: Permission denied: {file_path}")
        return None

    except (OSError, UnicodeDecodeError) as error:
        print(f"ERROR: Unable to read CSV: {error}")
        return None

    print(f"Valid CSV records: {len(records)}")

    return records


# =====================================================
# NORMALIZE LINUX RECORDS
# =====================================================


def normalize_linux_records(records):

    normalized = []

    current_year = datetime.now().year

    for record in records:

        # Add year before parsing Linux timestamp
        timestamp_string = (
            f"{current_year} {record['time']}"
        )

        timestamp = datetime.strptime(
            timestamp_string,
            "%Y %b %d %H:%M:%S"
        )

        normalized.append({
            "timestamp": timestamp.strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "username": record["user"],
            "ip": record["ip"],
            "status": (
                "FAILED"
                if record["event"] == "Failed password"
                else "SUCCESS"
            )
        })

    return normalized


# =====================================================
# SECURITY DETECTION ENGINE
# =====================================================

def detect_alerts(records):

    ip_failures = {}

    for record in records:

        if record["status"] != "FAILED":
            continue

        ip = record["ip"]

        timestamp = datetime.strptime(
            record["timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

        ip_failures.setdefault(ip, []).append({
            "time": timestamp,
            "user": record["username"]
        })

    alerts = []

    for ip, failures in ip_failures.items():

        failures.sort(key=lambda item: item["time"])

        left = 0

        for right in range(len(failures)):

            while (
                failures[right]["time"] -
                failures[left]["time"] >= TIME_WINDOW
            ):
                left += 1

            count = right - left + 1

            if count >= THRESHOLD:

                alerts.append({
                    "time": failures[right]["time"].strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                    "ip": ip,
                    "user": failures[right]["user"],
                    "count": count,
                    "rule_name": "BRUTE_FORCE_DETECTED"
                })

                break

    return alerts


# =====================================================
# TERMINAL SUMMARY
# =====================================================

def print_summary(records):

    successful = sum(
        1 for record in records
        if record["status"] == "SUCCESS"
    )

    failed = sum(
        1 for record in records
        if record["status"] == "FAILED"
    )

    unique_ips = len({
        record["ip"] for record in records
    })

    print("\n========== LOGSENTRY SECURITY SUMMARY ==========")

    print(f"Total valid records: {len(records)}")
    print(f"Successful logins: {successful}")
    print(f"Failed logins: {failed}")
    print(f"Unique IP addresses: {unique_ips}")


# =====================================================
# MAIN APPLICATION
# =====================================================

def main():

    parser = argparse.ArgumentParser(
        description="LogSentry Authentication Log Analyzer"
    )

    parser.add_argument(
        "file",
        help="Authentication log file path"
    )

    parser.add_argument(
        "--format",
        choices=["text", "csv", "linux"],
        required=True,
        help="Choose text, csv or linux format"
    )

    args = parser.parse_args()

    print("\n========== LOGSENTRY ANALYZER ==========")

    # Select parser

    if args.format == "text":

        records = parse_text_log(args.file)

    elif args.format == "csv":

        records = parse_csv_log(args.file)

    else:

        linux_records = parse_linux_log(args.file)

        if linux_records is None:
            return

        records = normalize_linux_records(linux_records)

    # Stop if parsing failed

    if records is None:
        return

    if not records:
        print("WARNING: No valid records available.")
        export_alerts([])
        return

    # Print login summary

    print_summary(records)

    # Detect suspicious activity

    alerts = detect_alerts(records)

    print("\n========== SECURITY ALERTS ==========")

    if alerts:

        for alert in alerts:

            print(
                f"ALERT: {alert['ip']} | "
                f"User: {alert['user']} | "
                f"Attempts: {alert['count']} | "
                f"Rule: {alert['rule_name']}"
            )

    else:

        print("No brute-force activity detected.")

    # Export reports

    export_alerts(alerts)

    print("\n========== ANALYSIS COMPLETED ==========")


# =====================================================
# PROGRAM ENTRY POINT
# =====================================================

if __name__ == "__main__":
    main()
