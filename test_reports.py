
import json
import csv
import os
from report_generator import export_alerts


sample_alerts = [
    {
        "time": "Dec 14 10:16:25",
        "ip": "192.168.1.50",
        "user": "admin",
        "count": 5,
        "rule_name": "BRUTE_FORCE_DETECTED"
    }
]


export_alerts(sample_alerts)


# Verify JSON
with open("alerts.json", "r", encoding="utf-8") as file:
    json_data = json.load(file)

assert len(json_data) == 1
assert json_data[0]["count"] == 5


# Verify CSV
with open("alerts.csv", "r", encoding="utf-8") as file:
    csv_data = list(csv.DictReader(file))

assert len(csv_data) == 1
assert csv_data[0]["ip"] == "192.168.1.50"

print("\nAll report tests passed!")
