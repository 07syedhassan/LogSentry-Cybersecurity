import csv
from datetime import datetime, timedelta
from collections import Counter, defaultdict

# Configuration
THRESHOLD = 2
TIME_WINDOW = timedelta(minutes=5)

DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


def load_logs(filename):
    events = []

    with open(filename, "r", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            row["timestamp"] = datetime.strptime(
                row["timestamp"], DATE_FORMAT
            )
            events.append(row)

    return events


def analyze_logs(events):
    ip_counts = Counter()
    user_counts = Counter()
    ip_failures = defaultdict(list)

    for event in events:
        if event["status"].lower() != "failed":
            continue

        ip = event["ip"]
        username = event["username"]

        ip_counts[ip] += 1
        user_counts[username] += 1

        ip_failures[ip].append(event["timestamp"])

    suspicious_ips = []

    for ip, timestamps in ip_failures.items():
        timestamps.sort()

        left = 0

        for right in range(len(timestamps)):
            while (
                timestamps[right] - timestamps[left]
                >= TIME_WINDOW
            ):
                left += 1

            if right - left + 1 >= THRESHOLD:
                suspicious_ips.append(ip)
                break

    return ip_counts, user_counts, suspicious_ips


def main():
    events = load_logs("sample_auth.csv")

    ip_counts, user_counts, suspicious_ips = analyze_logs(events)

    print("\n===== TOP 5 FAILED LOGINS BY IP =====")

    for ip, count in ip_counts.most_common(5):
        print(f"{ip}: {count} failures")

    print("\n===== FAILED LOGINS BY USER =====")

    for user, count in user_counts.most_common():
        print(f"{user}: {count} failures")

    print("\n===== BRUTE FORCE DETECTION =====")

    if suspicious_ips:
        for ip in suspicious_ips:
            print(f"ALERT: Suspicious IP detected: {ip}")
    else:
        print("No suspicious IPs detected.")


if __name__ == "__main__":
    main()