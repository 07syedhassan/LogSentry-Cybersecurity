
import csv
import json


def export_alerts(alerts):

    fields = [
        "time",
        "ip",
        "user",
        "count",
        "rule_name"
    ]

    try:
        with open(
            "alerts.csv",
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=fields
            )

            writer.writeheader()
            writer.writerows(alerts)

        with open(
            "alerts.json",
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(alerts, file, indent=4)

        print("\nReports generated successfully!")
        print("Created: alerts.csv")
        print("Created: alerts.json")

    except OSError as error:
        print(f"ERROR: Unable to generate reports: {error}")
