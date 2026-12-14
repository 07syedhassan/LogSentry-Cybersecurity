
from datetime import datetime, timedelta
from collections import Counter, defaultdict

# Configuration
THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=2)


def analyze_logs(events, log_format="csv"):

    ip_counts = Counter()
    user_counts = Counter()
    ip_failures = defaultdict(list)

    for event in events:

        if log_format == "linux":

            status = event["event"].lower()
            ip = event["ip"]
            username = event["user"]

            # Linux timestamp includes year in this format
            timestamp = datetime.strptime(
                event["time"],
                "%Y %b %d %H:%M:%S"
            )

        else:

            status = event["status"].lower()
            ip = event["ip"]
            username = event["username"]

            timestamp = event["timestamp"]

            # Support both datetime objects and strings
            if isinstance(timestamp, str):
                timestamp = datetime.strptime(
                    timestamp,
                    "%Y-%m-%d %H:%M:%S"
                )

        if status not in ["failed", "failed password"]:
            continue

        ip_counts[ip] += 1
        user_counts[username] += 1

        ip_failures[ip].append(timestamp)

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

            count = right - left + 1

            if count >= THRESHOLD:
                suspicious_ips.append(ip)
                break

    return ip_counts, user_counts, suspicious_ips


if __name__ == "__main__":
    print("LogSentry Detection Engine Ready")
