
import json
from pathlib import Path
from datetime import datetime, timedelta, timezone

from detector import detect_brute_force

REPORT_FILE = Path("reports/brute_force_report.json")


def create_events(attempts, username):
    start_time = datetime.now(timezone.utc)
    events = []

    for i in range(attempts):
        events.append({
            "username": username,
            "ip_address": "192.168.1.10",
            "time": start_time + timedelta(seconds=i * 10)
        })

    return events


test_cases = [
    (5, "medium_user"),
    (8, "high_user"),
    (11, "critical_user")
]

all_alerts = []
total_events = 0

for attempts, username in test_cases:
    events = create_events(attempts, username)
    total_events += len(events)

    alerts = detect_brute_force(
        events,
        threshold=5,
        time_window_minutes=5
    )

    all_alerts.extend(alerts)


report = {
    "report_generated_at": datetime.now(timezone.utc).isoformat(),
    "scan_status": "COMPLETED",
    "summary": {
        "total_failed_login_events": total_events,
        "detected_incidents": len(all_alerts),
        "medium_severity_alerts": sum(
            a["severity"] == "MEDIUM" for a in all_alerts
        ),
        "high_severity_alerts": sum(
            a["severity"] == "HIGH" for a in all_alerts
        ),
        "critical_severity_alerts": sum(
            a["severity"] == "CRITICAL" for a in all_alerts
        ),
        "unique_targeted_accounts": len(test_cases),
        "unique_source_ips": 1
    },
    "detection_configuration": {
        "threshold": 5,
        "time_window_minutes": 5,
        "grouping": "username_and_ip_address",
        "event_id_monitored": 4625
    },
    "alerts": all_alerts
}

REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)

with open(REPORT_FILE, "w", encoding="utf-8") as file:
    json.dump(report, file, indent=4)

print("\nDashboard test report generated successfully.")
print("\n========== TEST RESULTS ==========")

for alert in all_alerts:
    print(
        alert["username"],
        "->",
        alert["failed_attempts"],
        "attempts ->",
        alert["severity"]
    )

print("\nTotal test events:", total_events)
print("Total incidents:", len(all_alerts))
print("JSON report saved:", REPORT_FILE)
