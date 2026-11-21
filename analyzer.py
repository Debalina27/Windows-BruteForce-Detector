
import json
import os
from datetime import datetime, timezone
from collections import Counter

from parser import parse_events
from detector import detect_brute_force


# Detection configuration
THRESHOLD = 5
TIME_WINDOW_MINUTES = 5

REPORT_FILE = "reports/brute_force_report.json"


def save_report(report_data):

    os.makedirs("reports", exist_ok=True)

    with open(REPORT_FILE, "w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4)

    print(f"\nReport saved successfully: {REPORT_FILE}")


def main():

    print("=" * 55)
    print("       WINDOWS BRUTE-FORCE DETECTOR")
    print("=" * 55)

    # Step 1: Read Windows Security Logs
    print("\n[1] Reading Windows Security Logs...\n")

    events = parse_events()
    total_events = len(events)

    print("\nTotal failed login events:", total_events)

    # Step 2: Detect brute-force activity
    print("\n[2] Analyzing login activity...\n")

    alerts = detect_brute_force(
        events,
        threshold=THRESHOLD,
        time_window_minutes=TIME_WINDOW_MINUTES
    )

    # Step 3: Display detected incidents
    if alerts:

        print("\n[!] BRUTE-FORCE ACTIVITY DETECTED")

        for alert in alerts:

            print("\nUsername:", alert["username"])
            print("IP Address:", alert["ip_address"])
            print("Failed Attempts:", alert["failed_attempts"])
            print("Start Time:", alert["start_time"])
            print("End Time:", alert["end_time"])
            print("Severity:", alert["severity"])

    else:
        print("\nNo brute-force attack detected.")

    # Step 4: Calculate severity distribution
    severity_counts = Counter(
        alert.get("severity", "UNKNOWN").upper()
        for alert in alerts
    )

    # Step 5: Prepare structured security report

    report_data = {

        "report_generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "scan_status": "COMPLETED",

        "summary": {
            "total_failed_login_events": total_events,
            "detected_incidents": len(alerts),

            "medium_severity_alerts": severity_counts["MEDIUM"],
            "high_severity_alerts": severity_counts["HIGH"],
            "critical_severity_alerts": severity_counts["CRITICAL"],

            # Calculate from all collected failed login events
            
            "unique_targeted_accounts": len({
                str(event.get("username", "")).strip()
                for event in events
                if event.get("username")
                and str(event.get("username")).strip().lower() not in ("unknown", "none")
            }),

            "unique_source_ips": len({
                str(event.get("ip_address", "")).strip()
                for event in events
                if event.get("ip_address")
                and str(event.get("ip_address")).strip().lower() not in ("unknown", "none")
            })
        },

        "detection_configuration": {
            "threshold": THRESHOLD,
            "time_window_minutes": TIME_WINDOW_MINUTES,
            "grouping": "username_and_ip_address",
            "event_id_monitored": 4625
        },

        "alerts": alerts
    }

    

    # Step 6: Save JSON report
    print("\n[3] Generating Security Report...")

    save_report(report_data)

    print("\n========== SCAN SUMMARY ==========")
    print("Failed login events:", total_events)
    print("Detected incidents:", len(alerts))
    print("MEDIUM alerts:", severity_counts["MEDIUM"])
    print("HIGH alerts:", severity_counts["HIGH"])
    print("CRITICAL alerts:", severity_counts["CRITICAL"])

    print("\nAnalysis completed successfully.")


if __name__ == "__main__":
    main()
