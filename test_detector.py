from datetime import datetime
from detector import analyze_logs


def create_event(time, ip, user="admin", status="failed"):
    return {
        "timestamp": datetime.strptime(
            time, "%Y-%m-%d %H:%M:%S"
        ),
        "ip": ip,
        "username": user,
        "status": status
    }


def test_five_failures_within_two_minutes():
    events = [
        create_event(f"2026-12-13 10:00:{seconds:02d}",
                     "192.168.1.10")
        for seconds in [0, 15, 30, 45]
    ]

    events.append(
        create_event("2026-12-13 10:01:00", "192.168.1.10")
    )

    _, _, suspicious = analyze_logs(events)

    assert "192.168.1.10" in suspicious


def test_five_failures_spread_over_one_hour():
    events = [
        create_event(f"2026-12-13 {hour:02d}:00:00",
                     "192.168.1.20")
        for hour in [1, 2, 3, 4, 5]
    ]

    _, _, suspicious = analyze_logs(events)

    assert "192.168.1.20" not in suspicious


def test_successful_logins_are_not_counted():
    events = [
        create_event(timestamp, "192.168.1.30", status="success")
        for timestamp in [
            "2026-12-13 10:00:00",
            "2026-12-13 10:00:15",
            "2026-12-13 10:00:30",
            "2026-12-13 10:00:45",
            "2026-12-13 10:01:00"
        ]
    ]

    _, _, suspicious = analyze_logs(events)

    assert "192.168.1.30" not in suspicious